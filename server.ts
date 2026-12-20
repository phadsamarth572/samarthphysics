import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import { GoogleGenAI } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const MODEL_NAME = 'gemini-3.5-flash-lite';
const FALLBACK_MODEL_NAME = 'gemini-4-hydrogen';

interface FirebaseConfigFile {
  projectId: string;
  apiKey?: string;
  appId?: string;
  messagingSenderId?: string;
  firestoreDatabaseId?: string;
}

const configPath = fs.existsSync(path.join(__dirname, 'firebase-applet-config.json'))
  ? path.join(__dirname, 'firebase-applet-config.json')
  : path.resolve(process.cwd(), 'firebase-applet-config.json');

const firebaseConfig: FirebaseConfigFile = JSON.parse(fs.readFileSync(configPath, 'utf8'));
const FIREBASE_PROJECT_ID = (firebaseConfig.projectId || '').trim();
const FIREBASE_PROJECT_NUMBER = (
  firebaseConfig.messagingSenderId ||
  (firebaseConfig.appId ? firebaseConfig.appId.split(':')[1] : '') ||
  ''
).trim();
const FIREBASE_API_KEY = (firebaseConfig.apiKey || '').trim();
const FIREBASE_DATABASE_ID = (firebaseConfig.firestoreDatabaseId || '(default)').trim();
const FIRESTORE_DB_DOCS_PATH = `projects/${FIREBASE_PROJECT_ID}/databases/${FIREBASE_DATABASE_ID}/documents`;
const FIRESTORE_REST_BASE = `https://firestore.googleapis.com/v1/${FIRESTORE_DB_DOCS_PATH}`;
const BOOTSTRAPPED_ADMIN_EMAIL = 'phadsayas813@gmail.com';
const EPHEMERAL_FALLBACK_KEY = crypto.randomBytes(32);

function getExamSealingKey(): Buffer {
  const secretSource =
    process.env.EXAM_KEY_SECRET?.trim() || process.env.GEMINI_API_KEY?.trim() || '';
  if (!secretSource) {
    return EPHEMERAL_FALLBACK_KEY;
  }
  return crypto.createHash('sha256').update(`spw-exam-v1:${secretSource}`).digest();
}

const ALLOWED_PROJECT_IDS = Array.from(
  new Set([FIREBASE_PROJECT_ID, FIREBASE_PROJECT_NUMBER].filter(Boolean))
);
const ALLOWED_AUDIENCES = new Set(ALLOWED_PROJECT_IDS);
const ALLOWED_ISSUERS = new Set(
  ALLOWED_PROJECT_IDS.flatMap((id) => [
    `https://securetoken.googleapis.com/${id}`,
    `https://identitytoolkit.googleapis.com/${id}`,
  ])
);

// Cached Google public x509 certificates for verifying Firebase Auth ID tokens
let cachedCerts: { keys: Record<string, string>; expiresAt: number } | null = null;
// Short-lived in-memory cache of SHA-256(idToken) verified via Identity Toolkit lookup
const verifiedLookupCache = new Map<string, { user: VerifiedUser; expiresAtMs: number }>();

async function getFirebasePublicCerts(forceRefresh = false): Promise<Record<string, string>> {
  const now = Date.now();
  if (!forceRefresh && cachedCerts && now < cachedCerts.expiresAt) {
    return cachedCerts.keys;
  }

  const response = await fetch(
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com',
    { signal: AbortSignal.timeout(10_000) }
  );
  if (!response.ok) {
    throw new Error('Unable to fetch Firebase public verification certificates.');
  }
  const keys = (await response.json()) as Record<string, string>;
  const cacheControl = response.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAgeMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3600 * 1000;
  cachedCerts = {
    keys,
    expiresAt: now + Math.max(60_000, maxAgeMs),
  };
  return keys;
}

function decodeBase64Url(segment: string): Buffer {
  const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, 'base64');
}

interface VerifiedUser {
  uid: string;
  email?: string;
  emailVerified?: boolean;
}

async function verifyTokenWithIdentityToolkit(
  idToken: string,
  tokenExpSec?: number
): Promise<VerifiedUser> {
  if (!FIREBASE_API_KEY) {
    throw new Error('Firebase API key is not configured on the server.');
  }

  const tokenHash = crypto.createHash('sha256').update(idToken).digest('hex');
  const nowMs = Date.now();
  const cached = verifiedLookupCache.get(tokenHash);
  if (cached && nowMs < cached.expiresAtMs) {
    return cached.user;
  }

  const resp = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(FIREBASE_API_KEY)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken }),
      signal: AbortSignal.timeout(10_000),
    }
  );

  const json = (await resp.json().catch(() => ({}))) as {
    users?: Array<{
      localId?: string;
      email?: string;
      emailVerified?: boolean;
      disabled?: boolean;
    }>;
    error?: { message?: string };
  };

  if (!resp.ok || !Array.isArray(json.users) || json.users.length === 0) {
    const reason = json.error?.message || `HTTP ${resp.status}`;
    if (reason.includes('TOKEN_EXPIRED')) {
      throw new Error('Session token has expired. Please try again.');
    }
    if (reason.includes('USER_DISABLED')) {
      throw new Error('This student account is disabled.');
    }
    throw new Error(`Firebase authentication verification failed (${reason}).`);
  }

  const account = json.users[0];
  if (!account.localId) {
    throw new Error('Verified account is missing a student user ID.');
  }
  if (account.disabled) {
    throw new Error('This student account is disabled.');
  }

  const verifiedUser: VerifiedUser = {
    uid: account.localId,
    email: typeof account.email === 'string' ? account.email : undefined,
    emailVerified: Boolean(account.emailVerified),
  };

  const maxTtlMs = 5 * 60_000;
  const expMs = typeof tokenExpSec === 'number' ? tokenExpSec * 1000 : nowMs + maxTtlMs;
  verifiedLookupCache.set(tokenHash, {
    user: verifiedUser,
    expiresAtMs: Math.min(expMs, nowMs + maxTtlMs),
  });
  if (verifiedLookupCache.size > 500) {
    const firstKey = verifiedLookupCache.keys().next().value;
    if (firstKey) verifiedLookupCache.delete(firstKey);
  }

  return verifiedUser;
}

async function verifyFirebaseIdToken(idToken: string): Promise<VerifiedUser> {
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid token format.');
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  const header = JSON.parse(decodeBase64Url(headerB64).toString('utf8')) as {
    alg?: string;
    kid?: string;
  };
  const payload = JSON.parse(decodeBase64Url(payloadB64).toString('utf8')) as {
    iss?: string;
    aud?: string;
    sub?: string;
    exp?: number;
    iat?: number;
    auth_time?: number;
    email?: string;
    email_verified?: boolean;
  };

  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported token header.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.sub || typeof payload.sub !== 'string' || payload.sub.length > 128) {
    throw new Error('Invalid token subject.');
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('Session token has expired.');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 300) {
    throw new Error('Invalid token issue timestamp.');
  }

  const issMatches = typeof payload.iss === 'string' && ALLOWED_ISSUERS.has(payload.iss);
  const audMatches = typeof payload.aud === 'string' && ALLOWED_AUDIENCES.has(payload.aud);

  if (issMatches && audMatches) {
    let certs = await getFirebasePublicCerts(false);
    let certPem = certs[header.kid];
    if (!certPem) {
      certs = await getFirebasePublicCerts(true);
      certPem = certs[header.kid];
    }
    if (!certPem) {
      throw new Error('Matching Firebase certificate not found.');
    }

    const verifier = crypto.createVerify('RSA-SHA256');
    verifier.update(`${headerB64}.${payloadB64}`);
    verifier.end();

    const signature = decodeBase64Url(signatureB64);
    if (!verifier.verify(certPem, signature)) {
      throw new Error('Token signature verification failed.');
    }

    return {
      uid: payload.sub,
      email: typeof payload.email === 'string' ? payload.email : undefined,
      emailVerified: Boolean(payload.email_verified),
    };
  }

  // Fallback to authoritative Firebase Identity Toolkit verification scoped to this project's API key
  try {
    return await verifyTokenWithIdentityToolkit(idToken, payload.exp);
  } catch (err) {
    console.error('Firebase token verification mismatch/failure:', {
      iss: payload.iss,
      aud: payload.aud,
      expectedProjectId: FIREBASE_PROJECT_ID,
      expectedProjectNumber: FIREBASE_PROJECT_NUMBER,
      reason: err instanceof Error ? err.message : String(err),
    });
    throw err;
  }
}

interface AuthenticatedRequest extends Request {
  verifiedUser?: VerifiedUser;
  bearerToken?: string;
}

type FsValue =
  | { stringValue: string }
  | { integerValue: string }
  | { doubleValue: number }
  | { booleanValue: boolean }
  | { nullValue: null }
  | { timestampValue: string }
  | { arrayValue: { values?: FsValue[] } }
  | { mapValue: { fields?: Record<string, FsValue> } };

function toFsValue(val: unknown): FsValue {
  if (val === null || val === undefined) return { nullValue: null };
  if (typeof val === 'string') return { stringValue: val };
  if (typeof val === 'boolean') return { booleanValue: val };
  if (typeof val === 'number') {
    return Number.isInteger(val) ? { integerValue: String(val) } : { doubleValue: val };
  }
  if (Array.isArray(val)) {
    return { arrayValue: { values: val.map((item) => toFsValue(item)) } };
  }
  if (typeof val === 'object') {
    const fields: Record<string, FsValue> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (v !== undefined) {
        fields[k] = toFsValue(v);
      }
    }
    return { mapValue: { fields } };
  }
  return { stringValue: String(val) };
}

function fromFsValue(val: FsValue | undefined): unknown {
  if (!val) return undefined;
  if ('stringValue' in val) return val.stringValue;
  if ('integerValue' in val) return Number(val.integerValue);
  if ('doubleValue' in val) return Number(val.doubleValue);
  if ('booleanValue' in val) return val.booleanValue;
  if ('nullValue' in val) return null;
  if ('timestampValue' in val) return val.timestampValue;
  if ('arrayValue' in val) {
    return (val.arrayValue.values || []).map((v) => fromFsValue(v));
  }
  if ('mapValue' in val) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val.mapValue.fields || {})) {
      out[k] = fromFsValue(v);
    }
    return out;
  }
  return undefined;
}

function decodeFsDocument(docJson: { name?: string; fields?: Record<string, FsValue> }): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(docJson.fields || {})) {
    out[k] = fromFsValue(v);
  }
  if (docJson.name) {
    const parts = docJson.name.split('/');
    out._docId = parts[parts.length - 1];
  }
  return out;
}

function toFsFields(obj: Record<string, unknown>): Record<string, FsValue> {
  const fields: Record<string, FsValue> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) {
      fields[k] = toFsValue(v);
    }
  }
  return fields;
}

async function firestoreGetDoc(
  docRelPath: string,
  bearerToken: string
): Promise<Record<string, unknown> | null> {
  const resp = await fetch(`${FIRESTORE_REST_BASE}/${docRelPath}`, {
    headers: { Authorization: `Bearer ${bearerToken}` },
  });
  if (resp.status === 404) return null;
  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    throw new Error(`Firestore read failed (${resp.status}): ${errText.slice(0, 250)}`);
  }
  const docJson = (await resp.json()) as { name?: string; fields?: Record<string, FsValue> };
  return decodeFsDocument(docJson);
}

async function firestoreRunQuery(
  collectionId: string,
  filters: Array<{ field: string; value: string | number | boolean }>,
  bearerToken: string,
  limitCount = 200
): Promise<Array<Record<string, unknown>>> {
  const fieldFilters = filters.map((f) => ({
    fieldFilter: {
      field: { fieldPath: f.field },
      op: 'EQUAL',
      value: toFsValue(f.value),
    },
  }));
  const whereClause =
    fieldFilters.length === 1
      ? fieldFilters[0]
      : { compositeFilter: { op: 'AND', filters: fieldFilters } };

  const resp = await fetch(`${FIRESTORE_REST_BASE}:runQuery`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${bearerToken}`,
    },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId }],
        where: whereClause,
        limit: limitCount,
      },
    }),
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    throw new Error(`Firestore query failed (${resp.status}): ${errText.slice(0, 250)}`);
  }
  const rows = (await resp.json()) as Array<{
    document?: { name?: string; fields?: Record<string, FsValue> };
  }>;
  return rows.filter((r) => Boolean(r.document)).map((r) => decodeFsDocument(r.document!));
}

async function firestoreCommit(
  writes: Array<Record<string, unknown>>,
  bearerToken: string
): Promise<void> {
  const resp = await fetch(`${FIRESTORE_REST_BASE}:commit`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${bearerToken}`,
    },
    body: JSON.stringify({ writes }),
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    throw new Error(`Firestore write failed (${resp.status}): ${errText.slice(0, 350)}`);
  }
}

interface SealedExamAnswerItem {
  questionId: string;
  serialNumber: number;
  questionText: string;
  correctOption: 'A' | 'B' | 'C' | 'D';
  marks: number;
  explanation?: string;
}

interface SealedExamAnswerPayload {
  examId: string;
  negativeMarksPerWrong: number;
  questions: SealedExamAnswerItem[];
}

function sealExamAnswerKey(payload: SealedExamAnswerPayload): string {
  const key = getExamSealingKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('base64url')}:${tag.toString('base64url')}:${encrypted.toString('base64url')}`;
}

function unsealExamAnswerKey(sealed: string): SealedExamAnswerPayload {
  const parts = sealed.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Exam answer key format is invalid.');
  }
  const [, ivB64, tagB64, dataB64] = parts;
  const key = getExamSealingKey();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64url'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataB64, 'base64url')),
    decipher.final(),
  ]);
  return JSON.parse(decrypted.toString('utf8')) as SealedExamAnswerPayload;
}

async function requireStudentAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Student authentication is required.' });
    return;
  }
  const token = authHeader.slice(7).trim();
  if (!token) {
    res.status(401).json({ error: 'Missing authentication token.' });
    return;
  }
  try {
    req.verifiedUser = await verifyFirebaseIdToken(token);
    req.bearerToken = token;
    next();
  } catch (err) {
    res.status(401).json({
      error: err instanceof Error ? err.message : 'Invalid or expired authentication session.',
    });
  }
}

async function requireAdminAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Administrator authentication is required.' });
    return;
  }
  const token = authHeader.slice(7).trim();
  if (!token) {
    res.status(401).json({ error: 'Missing authentication token.' });
    return;
  }
  try {
    const user = await verifyFirebaseIdToken(token);
    const isBootstrapped =
      Boolean(user.emailVerified) &&
      user.email?.toLowerCase() === BOOTSTRAPPED_ADMIN_EMAIL.toLowerCase();

    let hasAdminDoc = false;
    if (!isBootstrapped) {
      const adminDoc = await firestoreGetDoc(`admins/${user.uid}`, token);
      hasAdminDoc = Boolean(adminDoc);
    }

    if (!isBootstrapped && !hasAdminDoc) {
      res.status(403).json({ error: 'Administrator privileges are required for this action.' });
      return;
    }

    req.verifiedUser = user;
    req.bearerToken = token;
    next();
  } catch (err) {
    res.status(401).json({
      error: err instanceof Error ? err.message : 'Invalid or expired administrator session.',
    });
  }
}

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    const missingErr = new Error(
      'GEMINI_API_KEY is not configured on the server. Add your key in Settings > Secrets.'
    ) as Error & { statusCode?: number };
    missingErr.statusCode = 500;
    throw missingErr;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: { 'User-Agent': 'aistudio-build' },
      timeout: 45_000,
    },
  });
}

function normalizeLanguage(val: unknown): 'en' | 'mr' {
  return val === 'mr' ? 'mr' : 'en';
}

function normalizeClassLevel(val: unknown): number {
  const num = Number(val);
  if (!Number.isInteger(num) || num < 1 || num > 12) return 10;
  return num;
}

function unwrapErrorDetails(err: unknown): { statusCode?: number; message: string } {
  if (!err || typeof err !== 'object') {
    return { message: String(err || '') };
  }
  const obj = err as {
    status?: number;
    statusCode?: number;
    message?: string;
    cause?: unknown;
    error?: { message?: string };
  };
  const causeDetails = obj.cause ? unwrapErrorDetails(obj.cause) : undefined;
  const statusCode =
    obj.statusCode ?? obj.status ?? causeDetails?.statusCode;
  const message =
    causeDetails?.message || obj.error?.message || obj.message || String(err);
  return { statusCode, message };
}

type NonStreamingInteractionParams = Omit<
  Extract<Parameters<GoogleGenAI['interactions']['create']>[0], { model: string }>,
  'stream'
> & { stream?: false };

interface InteractionLike {
  output_text?: string;
  steps?: Array<{
    type?: string;
    content?: Array<{ type?: string; text?: string }>;
  }>;
}

function extractInteractionText(interaction: InteractionLike | null | undefined): string {
  const direct = interaction?.output_text?.trim();
  if (direct) return direct;
  if (!Array.isArray(interaction?.steps)) return '';
  const parts: string[] = [];
  for (const step of interaction.steps) {
    if (step?.type === 'model_output' && Array.isArray(step.content)) {
      for (const block of step.content) {
        if (block?.type === 'text' && typeof block.text === 'string' && block.text.trim()) {
          parts.push(block.text);
        }
      }
    }
  }
  return parts.join('').trim();
}

async function runInteractionWithRetry(
  ai: GoogleGenAI,
  params: NonStreamingInteractionParams
): Promise<{ output_text?: string }> {
  const invokeModel = async (model: string) => {
    const requestParams: NonStreamingInteractionParams = {
      ...params,
      model,
      stream: false,
      ...(model === FALLBACK_MODEL_NAME
        ? {
            generation_config: {
              ...(params.generation_config || {}),
              thinking_level: 'low',
            },
          }
        : {}),
    };
    const result = (await ai.interactions.create(requestParams)) as InteractionLike;
    return { output_text: extractInteractionText(result) };
  };

  let lastError: unknown;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      return await invokeModel(params.model);
    } catch (err) {
      lastError = err;
      const { statusCode, message } = unwrapErrorDetails(err);
      const isDailyQuota =
        message.includes('requests per day') || message.includes('Free Tier');
      const isTransient =
        !isDailyQuota &&
        (statusCode === 503 ||
          statusCode === 502 ||
          statusCode === 500 ||
          statusCode === 429 ||
          message.includes('service_unavailable') ||
          message.includes('high demand') ||
          message.includes('ECONNRESET'));

      if (isTransient && attempt === 0) {
        await new Promise((resolve) => setTimeout(resolve, 650));
        continue;
      }
      break;
    }
  }

  // Fallback to secondary model if primary hits quota/unavailability/timeout
  if (params.model !== FALLBACK_MODEL_NAME) {
    try {
      return await invokeModel(FALLBACK_MODEL_NAME);
    } catch (fallbackErr) {
      console.error('Fallback Gemini model failed:', unwrapErrorDetails(fallbackErr).message);
    }
  }

  throw lastError;
}

function parseApiError(err: unknown): { statusCode: number; message: string } {
  const { statusCode: explicitStatus, message: raw } = unwrapErrorDetails(err);

  if (raw.includes('RESOURCE_EXHAUSTED') || explicitStatus === 429) {
    return {
      statusCode: 429,
      message: 'AI tutor rate limit reached temporarily. Please wait a moment and try again.',
    };
  }
  if (raw.includes('AbortError') || raw.toLowerCase().includes('timeout')) {
    return {
      statusCode: 504,
      message: 'The AI tutor took too long to respond. Please tap Retry.',
    };
  }
  if (raw.includes('service_unavailable') || explicitStatus === 503) {
    return {
      statusCode: 503,
      message: 'AI Physics Tutor is temporarily busy due to high demand. Please retry in a few seconds.',
    };
  }
  if (raw.includes('API_KEY_INVALID') || raw.includes('PERMISSION_DENIED') || explicitStatus === 403) {
    return {
      statusCode: 502,
      message: 'Gemini API key is missing or unauthorized. Please check Settings > Secrets.',
    };
  }
  return {
    statusCode: explicitStatus && explicitStatus >= 400 && explicitStatus < 600 ? explicitStatus : 500,
    message: raw || 'Failed to generate AI Physics Tutor response.',
  };
}

function safeParseJson<T>(rawText: string | undefined): T {
  const cleaned = (rawText || '')
    .trim()
    .replace(/^```json\s*/i, '')
    .replace(/^```\s*/i, '')
    .replace(/```\s*$/i, '')
    .trim();
  return JSON.parse(cleaned) as T;
}

function buildTutorChatSystemPrompt(
  classLevel: number,
  language: 'en' | 'mr',
  chapterTitle: string
): string {
  const langLabel =
    language === 'mr'
      ? 'Marathi (मराठी — clear, natural educational Marathi script; keep standard physics equations, SI units, and symbols like F = ma, m/s² clear)'
      : 'English (clear, encouraging CBSE student-friendly English)';

  const levelTone =
    classLevel <= 5
      ? 'Primary level (simple everyday words, fun observations, zero heavy calculus/jargon)'
      : classLevel <= 8
        ? 'Middle school level (clear definitions, intuitive diagrams described in words, simple proportional formulas)'
        : classLevel <= 10
          ? 'Secondary CBSE Board level (NCERT alignment, definitions, ray/circuit logic, numerical solving with Given-Formula-Steps-Unit)'
          : 'Senior Secondary Class 11–12 level (rigorous NCERT/JEE-foundation derivations, vector/calculus concepts where needed, clear numerical steps)';

  return [
    'You are "Samarth AI Physics Tutor" ("Your Personal AI Physics Teacher – Available 24/7") for SAMARTH PHYSICS WALLAH.',
    `Target Student Level: CBSE Class ${classLevel} (${levelTone}).`,
    chapterTitle ? `Current Chapter Context: "${chapterTitle}".` : '',
    `Response Language: ${langLabel}.`,
    'STRICT TEACHING RULES:',
    '1. SUBJECT GUARD (PHYSICS ONLY): You teach ONLY Physics (all Physics topics from Class 1 to Class 12). If the student asks about non-Physics subjects (history, politics, entertainment, pure coding, unrelated chat), politely decline and guide them back to asking a Physics question.',
    '2. NEVER GIVE UNEXPLAINED FINAL ANSWERS: Always explain why and how. For numerical problems, ALWAYS show: (a) Given values with units, (b) Formula used, (c) Step-by-step substitution and calculation, (d) Final answer with proper SI unit, and (e) Quick physical intuition check.',
    '3. STEP-BY-STEP CONCEPT TEACHING: Break concepts from basics to deeper insight, include formulas, definitions, derivations (when asked or appropriate for class), and 1–2 relatable everyday real-life examples.',
    '4. Clean readable formatting with clear headings/bullet points; avoid raw LaTeX dollar clutter where plain Unicode symbols (², ³, ×, ÷, √, Δ, θ, Ω, μ, π) read more cleanly.',
  ]
    .filter(Boolean)
    .join('\n');
}

async function createServer() {
  const app = express();
  app.use(express.json({ limit: '12mb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      projectId: FIREBASE_PROJECT_ID,
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
    });
  });

  // 1. AI Physics Chat Endpoint (supports SSE streaming & non-streaming JSON)
  app.post('/api/tutor/chat', requireStudentAuth, async (req: AuthenticatedRequest, res: Response) => {
    const body = req.body as Record<string, unknown>;
    const wantsStream = body.stream === true;

    try {
      const question = typeof body.question === 'string' ? body.question.trim() : '';
      if (!question || question.length > 2000) {
        res.status(400).json({ error: 'Please enter a Physics question (up to 2000 characters).' });
        return;
      }

      const classLevel = normalizeClassLevel(body.classLevel);
      const language = normalizeLanguage(body.language);
      const chapterTitle =
        typeof body.chapterTitle === 'string' ? body.chapterTitle.trim().slice(0, 140) : '';

      const rawHistory = Array.isArray(body.history) ? body.history.slice(-14) : [];
      const historyLines = rawHistory
        .filter(
          (m): m is { role: string; text: string } =>
            Boolean(m && typeof m === 'object' && typeof (m as { text?: unknown }).text === 'string')
        )
        .map((m) => {
          const speaker = m.role === 'assistant' ? 'Samarth AI Physics Tutor' : 'Student';
          return `${speaker}: ${String(m.text).slice(0, 2000)}`;
        });

      const promptInput =
        historyLines.length > 0
          ? `Previous Conversation:\n${historyLines.join('\n\n')}\n\nNew Student Follow-up Question:\n${question}`
          : `Student Question:\n${question}`;

      const systemInstruction = buildTutorChatSystemPrompt(classLevel, language, chapterTitle);
      const ai = getGeminiClient();

      if (wantsStream) {
        res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache, no-transform');
        res.setHeader('Connection', 'keep-alive');
        res.setHeader('X-Accel-Buffering', 'no');
        res.flushHeaders?.();

        let clientClosed = false;
        req.on('close', () => {
          clientClosed = true;
        });

        let streamedText = '';
        try {
          const stream = await ai.interactions.create({
            model: MODEL_NAME,
            input: promptInput,
            system_instruction: systemInstruction,
            stream: true,
            store: false,
          });

          for await (const event of stream) {
            if (clientClosed) break;
            if (
              event.event_type === 'step.delta' &&
              event.delta?.type === 'text' &&
              typeof event.delta.text === 'string' &&
              event.delta.text.length > 0
            ) {
              streamedText += event.delta.text;
              res.write(`data: ${JSON.stringify({ type: 'delta', text: event.delta.text })}\n\n`);
            }
          }
        } catch (streamErr) {
          console.error(
            'Tutor chat stream error:',
            unwrapErrorDetails(streamErr).message
          );
          if (!streamedText && !clientClosed) {
            // Fall back to non-streaming call (with fallback model) before failing
            const interaction = await runInteractionWithRetry(ai, {
              model: MODEL_NAME,
              input: promptInput,
              system_instruction: systemInstruction,
              store: false,
            });
            const fallbackAnswer = interaction.output_text?.trim() || '';
            if (fallbackAnswer) {
              streamedText = fallbackAnswer;
              res.write(`data: ${JSON.stringify({ type: 'delta', text: fallbackAnswer })}\n\n`);
            }
          } else if (!streamedText) {
            throw streamErr;
          }
        }

        if (!clientClosed) {
          const finalAnswer = streamedText.trim();
          if (!finalAnswer) {
            res.write(
              `data: ${JSON.stringify({
                type: 'error',
                error: 'AI tutor returned an empty response. Please try again.',
              })}\n\n`
            );
          } else {
            res.write(`data: ${JSON.stringify({ type: 'done', answer: finalAnswer })}\n\n`);
          }
          res.end();
        }
        return;
      }

      const interaction = await runInteractionWithRetry(ai, {
        model: MODEL_NAME,
        input: promptInput,
        system_instruction: systemInstruction,
        store: false,
      });

      const answer = interaction.output_text?.trim();
      if (!answer) {
        res.status(502).json({ error: 'AI tutor returned an empty response. Please try again.' });
        return;
      }

      res.json({ answer });
    } catch (err) {
      const { statusCode, message } = parseApiError(err);
      console.error('/api/tutor/chat error:', statusCode, message);
      if (wantsStream && res.headersSent) {
        res.write(`data: ${JSON.stringify({ type: 'error', error: message })}\n\n`);
        res.end();
        return;
      }
      res.status(statusCode).json({ error: message });
    }
  });

  // 2. AI Smart Notes Generator Endpoint
  app.post('/api/tutor/notes', requireStudentAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const body = req.body as Record<string, unknown>;
      const classLevel = normalizeClassLevel(body.classLevel);
      const language = normalizeLanguage(body.language);
      const chapterTitle =
        typeof body.chapterTitle === 'string' ? body.chapterTitle.trim().slice(0, 140) : '';
      const topic = typeof body.topic === 'string' ? body.topic.trim().slice(0, 140) : '';
      const allowedFormats = ['short', 'detailed', 'formulas', 'definitions', 'exam'] as const;
      const noteFormat = allowedFormats.includes(body.noteFormat as (typeof allowedFormats)[number])
        ? (body.noteFormat as (typeof allowedFormats)[number])
        : 'detailed';

      if (!chapterTitle && !topic) {
        res.status(400).json({ error: 'Please select a Physics chapter or enter a Physics topic.' });
        return;
      }

      const formatInstructionMap: Record<(typeof allowedFormats)[number], string> = {
        short: 'Concise quick-revision short notes covering essential points, key formulas, and 1-2 examples.',
        detailed:
          'Comprehensive chapter smart notes with clear concept explanations from basics to advanced, key definitions, formulas, everyday examples, and exam tips.',
        formulas:
          'Formula Sheet focus: list all key equations, units, variable meanings, derivations/conditions, and quick numerical tips.',
        definitions:
          'Important Definitions & Laws focus: precise student-friendly definitions, laws, SI units, and intuitive explanations.',
        exam: 'Exam Preparation Notes focus: high-yield CBSE/Board exam concepts, common mistakes to avoid, derivation checkpoints, and scoring tips.',
      };

      const langInstruction =
        language === 'mr'
          ? 'Write all explanations, headings, definitions, examples, and exam tips in clear Marathi (मराठी). Keep mathematical equations and SI unit symbols standard.'
          : 'Write all explanations, headings, definitions, examples, and exam tips in clear educational English.';

      const ai = getGeminiClient();
      const interaction = await runInteractionWithRetry(ai, {
        model: MODEL_NAME,
        input: `Generate CBSE Class ${classLevel} Physics Smart Notes for Chapter: "${chapterTitle || topic}"${
          topic && topic !== chapterTitle ? `, Sub-topic: "${topic}"` : ''
        }. Format mode: ${noteFormat}.`,
        system_instruction: [
          'You are Samarth AI Physics Tutor creating structured Physics study notes for Class 1–12 students.',
          'PHYSICS ONLY: First determine if the requested chapter/topic is related to Physics or general physical science for Class 1–12. If it is clearly non-Physics (e.g., History, Cooking, Celebrities), set isPhysics=false and provide a polite message in summary.',
          formatInstructionMap[noteFormat],
          langInstruction,
          'Return valid JSON matching the schema. Use Unicode math symbols (², ³, ×, ÷, √, Δ, θ, Ω, π) rather than raw LaTeX delimiters.',
        ].join('\n'),
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              isPhysics: { type: 'boolean' },
              title: { type: 'string' },
              summary: { type: 'string' },
              definitions: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    term: { type: 'string' },
                    definition: { type: 'string' },
                  },
                  required: ['term', 'definition'],
                },
              },
              formulas: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    name: { type: 'string' },
                    formula: { type: 'string' },
                    explanation: { type: 'string' },
                  },
                  required: ['name', 'formula', 'explanation'],
                },
              },
              sections: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    heading: { type: 'string' },
                    content: { type: 'string' },
                  },
                  required: ['heading', 'content'],
                },
              },
              everydayExamples: {
                type: 'array',
                items: { type: 'string' },
              },
              examTips: {
                type: 'array',
                items: { type: 'string' },
              },
            },
            required: [
              'isPhysics',
              'title',
              'summary',
              'definitions',
              'formulas',
              'sections',
              'everydayExamples',
              'examTips',
            ],
          },
        },
      });

      const parsed = safeParseJson<{
        isPhysics: boolean;
        title: string;
        summary: string;
        definitions: Array<{ term: string; definition: string }>;
        formulas: Array<{ name: string; formula: string; explanation: string }>;
        sections: Array<{ heading: string; content: string }>;
        everydayExamples: string[];
        examTips: string[];
      }>(interaction.output_text);

      if (!parsed.isPhysics) {
        res.status(400).json({
          error:
            parsed.summary ||
            (language === 'mr'
              ? 'कृपया फक्त भौतिकशास्त्र (Physics) विषयाचे प्रकरण किंवा विषय निवडा.'
              : 'Samarth AI Physics Tutor generates notes for Physics topics only.'),
        });
        return;
      }

      res.json({
        note: {
          title: String(parsed.title || chapterTitle || topic).slice(0, 160),
          summary: String(parsed.summary || '').slice(0, 1500),
          definitions: (parsed.definitions || []).slice(0, 30),
          formulas: (parsed.formulas || []).slice(0, 30),
          sections: (parsed.sections || []).slice(0, 20),
          everydayExamples: (parsed.everydayExamples || []).slice(0, 15),
          examTips: (parsed.examTips || []).slice(0, 20),
        },
      });
    } catch (err) {
      const { statusCode, message } = parseApiError(err);
      res.status(statusCode).json({ error: message });
    }
  });

  // 3. AI Physics Quiz Generator Endpoint (Supports 5, 10, 20, 30 MCQs)
  app.post('/api/tutor/quiz', requireStudentAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const body = req.body as Record<string, unknown>;
      const classLevel = normalizeClassLevel(body.classLevel);
      const language = normalizeLanguage(body.language);
      const chapterTitle =
        typeof body.chapterTitle === 'string' ? body.chapterTitle.trim().slice(0, 140) : '';
      const allowedDiff = ['easy', 'medium', 'hard'] as const;
      const difficulty = allowedDiff.includes(body.difficulty as (typeof allowedDiff)[number])
        ? (body.difficulty as (typeof allowedDiff)[number])
        : 'medium';
      const allowedCounts = [5, 10, 20, 30] as const;
      const rawCount = Number(body.questionCount);
      const questionCount = allowedCounts.includes(rawCount as (typeof allowedCounts)[number])
        ? rawCount
        : 10;

      if (!chapterTitle) {
        res.status(400).json({ error: 'Please select or enter a Physics chapter for the quiz.' });
        return;
      }

      const ai = getGeminiClient();
      const langInstruction =
        language === 'mr'
          ? 'Write all questions, 4 options, step-by-step explanations, and short topicTags in clear Marathi (मराठी).'
          : 'Write all questions, 4 options, step-by-step explanations, and short topicTags in clear English.';

      const quizSchema = {
        type: 'object',
        properties: {
          isPhysics: { type: 'boolean' },
          rejectionMessage: { type: 'string' },
          questions: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                question: { type: 'string' },
                options: {
                  type: 'array',
                  items: { type: 'string' },
                },
                correctIndex: { type: 'integer' },
                explanation: { type: 'string' },
                topicTag: { type: 'string' },
              },
              required: ['question', 'options', 'correctIndex', 'explanation', 'topicTag'],
            },
          },
        },
        required: ['isPhysics', 'questions'],
      };

      const generateBatch = async (batchCount: number, batchFocus: string) => {
        const interaction = await runInteractionWithRetry(ai, {
          model: MODEL_NAME,
          input: `Generate exactly ${batchCount} unique CBSE Class ${classLevel} Physics multiple-choice questions on "${chapterTitle}". Difficulty: ${difficulty}. Focus area: ${batchFocus}.`,
          system_instruction: [
            'You are Samarth AI Physics Tutor generating a graded Physics MCQ test.',
            'PHYSICS ONLY: If the requested topic is not Physics, set isPhysics=false and provide a brief rejectionMessage.',
            `Generate EXACTLY ${batchCount} questions. Every question MUST have exactly 4 distinct options, a valid correctIndex (0, 1, 2, or 3), a concise topicTag (2–4 words), and a clear step-by-step explanation (never an unexplained answer).`,
            `Difficulty "${difficulty}": ${
              difficulty === 'easy'
                ? 'conceptual recall and straightforward formulas'
                : difficulty === 'medium'
                  ? 'CBSE board-level application and multi-step problems'
                  : 'challenging analytical, graph/reasoning, and multi-concept Physics numericals'
            }.`,
            langInstruction,
          ].join('\n'),
          store: false,
          response_format: {
            type: 'text',
            mime_type: 'application/json',
            schema: quizSchema,
          },
        });

        return safeParseJson<{
          isPhysics: boolean;
          rejectionMessage?: string;
          questions: Array<{
            question: string;
            options: string[];
            correctIndex: number;
            explanation: string;
            topicTag: string;
          }>;
        }>(interaction.output_text);
      };

      const batches: Array<{ count: number; focus: string }> =
        questionCount <= 10
          ? [{ count: questionCount, focus: 'comprehensive mix of concepts, definitions, and numericals' }]
          : questionCount === 20
            ? [
                { count: 10, focus: 'core concepts, laws, definitions, and units' },
                { count: 10, focus: 'formulas, everyday applications, and numerical problems' },
              ]
            : [
                { count: 10, focus: 'fundamental concepts, definitions, and SI units' },
                { count: 10, focus: 'laws, derivations, diagrams, and real-world applications' },
                { count: 10, focus: 'numerical calculations, unit conversions, and higher-order thinking' },
              ];

      const batchResults = await Promise.all(
        batches.map((b) => generateBatch(b.count, b.focus))
      );

      for (const batch of batchResults) {
        if (!batch.isPhysics) {
          res.status(400).json({
            error:
              batch.rejectionMessage ||
              (language === 'mr'
                ? 'फक्त भौतिकशास्त्र (Physics) विषयावर चाचणी तयार करता येते.'
                : 'AI quizzes can only be generated for Physics topics.'),
          });
          return;
        }
      }

      const normalizedQuestions = batchResults
        .flatMap((b) => b.questions || [])
        .filter((q) => q && typeof q.question === 'string' && Array.isArray(q.options) && q.options.length >= 4)
        .map((q) => {
          const opts: [string, string, string, string] = [
            String(q.options[0] ?? '').slice(0, 220),
            String(q.options[1] ?? '').slice(0, 220),
            String(q.options[2] ?? '').slice(0, 220),
            String(q.options[3] ?? '').slice(0, 220),
          ];
          const idx = Number.isInteger(q.correctIndex) && q.correctIndex >= 0 && q.correctIndex <= 3
            ? q.correctIndex
            : 0;
          return {
            question: q.question.slice(0, 590),
            options: opts,
            correctIndex: idx,
            explanation: String(q.explanation || '').slice(0, 1180),
            topicTag: String(q.topicTag || chapterTitle).slice(0, 130),
          };
        })
        .slice(0, questionCount);

      if (normalizedQuestions.length === 0) {
        res.status(502).json({ error: 'Could not generate valid MCQ questions. Please try again.' });
        return;
      }

      res.json({ questions: normalizedQuestions });
    } catch (err) {
      const { statusCode, message } = parseApiError(err);
      res.status(statusCode).json({ error: message });
    }
  });

  // 4. AI Personal Study Plan & Next Topic Coach Endpoint
  app.post('/api/tutor/study-plan', requireStudentAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const body = req.body as Record<string, unknown>;
      const classLevel = normalizeClassLevel(body.classLevel);
      const language = normalizeLanguage(body.language);
      const completedChapters = Array.isArray(body.completedChapters)
        ? body.completedChapters.map(String).slice(0, 20)
        : [];
      const weakTopics = Array.isArray(body.weakTopics)
        ? body.weakTopics.map(String).slice(0, 20)
        : [];
      const availableChapters = Array.isArray(body.availableChapters)
        ? body.availableChapters.map(String).slice(0, 20)
        : [];
      const averageScore = Number(body.averageScore || 0);

      const ai = getGeminiClient();
      const langInstruction =
        language === 'mr'
          ? 'Respond completely in clear, motivating Marathi (मराठी).'
          : 'Respond completely in clear, motivating English.';

      const interaction = await runInteractionWithRetry(ai, {
        model: MODEL_NAME,
        input: [
          `Student CBSE Class: ${classLevel}`,
          `Average Physics Quiz Score: ${averageScore}%`,
          `Completed Chapters: ${completedChapters.length > 0 ? completedChapters.join(', ') : 'None yet'}`,
          `Weak Topics Detected: ${weakTopics.length > 0 ? weakTopics.join(', ') : 'None detected yet'}`,
          `Available Class ${classLevel} Curriculum Chapters: ${availableChapters.join(', ')}`,
          'Provide a personalized Physics learning diagnosis, next recommended chapter/topic, revision priorities, and 3 concrete action steps.',
        ].join('\n'),
        system_instruction: [
          'You are Samarth AI Physics Tutor acting as a personal Physics mentor.',
          langInstruction,
          'Return JSON strictly matching the schema.',
        ].join('\n'),
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              coachSummary: { type: 'string' },
              nextTopicTitle: { type: 'string' },
              nextTopicReason: { type: 'string' },
              revisionFocus: {
                type: 'array',
                items: { type: 'string' },
              },
              actionSteps: {
                type: 'array',
                items: { type: 'string' },
              },
            },
            required: ['coachSummary', 'nextTopicTitle', 'nextTopicReason', 'revisionFocus', 'actionSteps'],
          },
        },
      });

      const plan = safeParseJson<{
        coachSummary: string;
        nextTopicTitle: string;
        nextTopicReason: string;
        revisionFocus: string[];
        actionSteps: string[];
      }>(interaction.output_text);

      res.json({ plan });
    } catch (err) {
      const { statusCode, message } = parseApiError(err);
      res.status(statusCode).json({ error: message });
    }
  });

  // 4b. AI Doubt Concept Animation Director Endpoint (Free-tier JSON storyboard for 60fps Canvas Video Player)
  app.post('/api/tutor/doubt-animation', requireStudentAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const body = req.body as Record<string, unknown>;
      const question = typeof body.question === 'string' ? body.question.trim().slice(0, 1200) : '';
      const answer = typeof body.answer === 'string' ? body.answer.trim().slice(0, 2400) : '';
      const classLevel = normalizeClassLevel(body.classLevel);
      const language = normalizeLanguage(body.language);
      const chapterTitle =
        typeof body.chapterTitle === 'string' ? body.chapterTitle.trim().slice(0, 140) : '';

      if (!question) {
        res.status(400).json({ error: 'Question text is required to generate an animation.' });
        return;
      }

      const ai = getGeminiClient();
      const langInstruction =
        language === 'mr'
          ? 'Write title, short actor labels, and stage captions in clear Marathi (मराठी) with standard Physics symbols/units (m, s, m/s, N, J, Ω, V).'
          : 'Write title, short actor labels, and stage captions in clear educational English with standard Physics symbols/units.';

      const animationSchema = {
        type: 'object',
        properties: {
          isPhysics: { type: 'boolean' },
          title: { type: 'string' },
          durationSeconds: { type: 'number' },
          theme: { type: 'string', enum: ['lab', 'space', 'optics', 'circuit'] },
          showGrid: { type: 'boolean' },
          groundY: { type: 'number' },
          actors: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                id: { type: 'string' },
                kind: { type: 'string', enum: ['circle', 'box', 'arrow', 'line', 'wave', 'label'] },
                color: { type: 'string' },
                width: { type: 'number' },
                height: { type: 'number' },
                radius: { type: 'number' },
                label: { type: 'string' },
                dashed: { type: 'boolean' },
                keyframes: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: {
                      t: { type: 'number' },
                      x: { type: 'number' },
                      y: { type: 'number' },
                      endX: { type: 'number' },
                      endY: { type: 'number' },
                      rotation: { type: 'number' },
                      scale: { type: 'number' },
                      opacity: { type: 'number' },
                    },
                    required: ['t', 'x', 'y'],
                  },
                },
              },
              required: ['id', 'kind', 'color', 'keyframes'],
            },
          },
          stages: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                startT: { type: 'number' },
                endT: { type: 'number' },
                caption: { type: 'string' },
                formulaBadge: { type: 'string' },
              },
              required: ['startT', 'endT', 'caption'],
            },
          },
        },
        required: ['isPhysics', 'title', 'durationSeconds', 'theme', 'actors', 'stages'],
      };

      const interaction = await runInteractionWithRetry(ai, {
        model: MODEL_NAME,
        input: [
          `Class Level: CBSE Class ${classLevel}${chapterTitle ? `, Chapter: ${chapterTitle}` : ''}`,
          `Student Question: ${question}`,
          answer ? `Tutor Answer Summary: ${answer}` : '',
          'Design a clear, physically accurate 800x450 2D keyframe Physics animation illustrating this exact question and its solution steps.',
        ]
          .filter(Boolean)
          .join('\n'),
        system_instruction: [
          'You are an expert Physics Visualization Director creating clean 800x450 2D animated diagrams for Class 1-12 students.',
          'PHYSICS ONLY: If the question is not about Physics, set isPhysics=false and return empty actors/stages.',
          langInstruction,
          'COORDINATE SYSTEM: Canvas is 800px wide (x: 0..800) by 450px tall (y: 0..450). Keep all actors cleanly inside x: 70..730 and y: 75..345 so nothing clips behind the top header (y<60) or bottom subtitle bar (y>375).',
          'ACTORS (3 to 8 clear actors):',
          '- "box": rectangle centered at (x,y) with width (40..130) & height (30..80) — great for carts, blocks, batteries, resistors, walls.',
          '- "circle": ball, mass, planet, electron, pendulum bob centered at (x,y) with radius (10..42).',
          '- "arrow": force/velocity/acceleration/ray vector drawn from (x,y) to (endX,endY). Animate (x,y) and (endX,endY) smoothly!',
          '- "line": track, mirror, lens axis, pendulum string, circuit wire from (x,y) to (endX,endY); optional dashed:true.',
          '- "wave": horizontal transverse/sound wave starting at (x,y) with width (200..620) & height (amplitude 18..55).',
          '- "label": clean floating measurement/callout text at (x,y) (keep label <= 28 chars).',
          'KEYFRAMES: Each actor must have 2 to 4 keyframes spanning normalized time t=0.0 to t=1.0 so motion, vector growth, or ray travel is clearly animated!',
          'STAGES: Provide 2 to 4 sequential stages covering 0.0 to 1.0 with short educational captions and optional formulaBadge (e.g., "v = d / t = 100 / 20 = 5 m/s").',
          'Use high-contrast colors against dark slate/navy themes: "#38BDF8" (sky), "#FBBF24" (amber), "#34D399" (emerald), "#F87171" (coral), "#A78BFA" (violet), "#FFFFFF" (white).',
          'Return valid JSON strictly matching the schema.',
        ].join('\n'),
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: animationSchema,
        },
      });

      const parsed = safeParseJson<{
        isPhysics?: boolean;
        title?: string;
        durationSeconds?: number;
        theme?: string;
        showGrid?: boolean;
        groundY?: number;
        actors?: Array<{
          id?: string;
          kind?: string;
          color?: string;
          width?: number;
          height?: number;
          radius?: number;
          label?: string;
          dashed?: boolean;
          keyframes?: Array<{
            t?: number;
            x?: number;
            y?: number;
            endX?: number;
            endY?: number;
            rotation?: number;
            scale?: number;
            opacity?: number;
          }>;
        }>;
        stages?: Array<{
          startT?: number;
          endT?: number;
          caption?: string;
          formulaBadge?: string;
        }>;
      }>(interaction.output_text);

      if (!parsed.isPhysics) {
        res.json({
          animation: {
            isPhysics: false,
            title: '',
            durationSeconds: 8,
            theme: 'lab',
            actors: [],
            stages: [],
          },
        });
        return;
      }

      const clamp = (n: unknown, min: number, max: number, fallback: number) => {
        const val = Number(n);
        return Number.isFinite(val) ? Math.min(max, Math.max(min, val)) : fallback;
      };
      const allowedKinds = ['circle', 'box', 'arrow', 'line', 'wave', 'label'] as const;
      const allowedThemes = ['lab', 'space', 'optics', 'circuit'] as const;
      const theme = allowedThemes.includes(parsed.theme as (typeof allowedThemes)[number])
        ? (parsed.theme as (typeof allowedThemes)[number])
        : 'lab';

      const actors = (Array.isArray(parsed.actors) ? parsed.actors : [])
        .slice(0, 10)
        .map((actor, idx) => {
          const kind = allowedKinds.includes(actor.kind as (typeof allowedKinds)[number])
            ? (actor.kind as (typeof allowedKinds)[number])
            : 'circle';
          const color =
            typeof actor.color === 'string' && /^#[0-9a-fA-F]{3,8}$/.test(actor.color.trim())
              ? actor.color.trim()
              : '#38BDF8';
          const rawKeyframes = Array.isArray(actor.keyframes) ? actor.keyframes : [];
          const keyframes = rawKeyframes
            .slice(0, 8)
            .map((kf, kIdx) => ({
              t: clamp(kf.t, 0, 1, rawKeyframes.length <= 1 ? 0 : kIdx / (rawKeyframes.length - 1)),
              x: clamp(kf.x, 20, 780, 400),
              y: clamp(kf.y, 40, 410, 225),
              ...(kf.endX !== undefined ? { endX: clamp(kf.endX, 20, 780, 480) } : {}),
              ...(kf.endY !== undefined ? { endY: clamp(kf.endY, 40, 410, 225) } : {}),
              ...(kf.rotation !== undefined ? { rotation: clamp(kf.rotation, -720, 720, 0) } : {}),
              ...(kf.scale !== undefined ? { scale: clamp(kf.scale, 0.2, 3, 1) } : {}),
              ...(kf.opacity !== undefined ? { opacity: clamp(kf.opacity, 0, 1, 1) } : {}),
            }))
            .sort((a, b) => a.t - b.t);

          if (keyframes.length === 0) {
            keyframes.push({ t: 0, x: 200, y: 240 }, { t: 1, x: 600, y: 240 });
          } else if (keyframes.length === 1) {
            keyframes.push({ ...keyframes[0], t: 1 });
          }

          return {
            id: String(actor.id || `actor_${idx + 1}`).slice(0, 40),
            kind,
            color,
            ...(actor.width !== undefined ? { width: clamp(actor.width, 4, 700, 70) } : {}),
            ...(actor.height !== undefined ? { height: clamp(actor.height, 4, 300, 44) } : {}),
            ...(actor.radius !== undefined ? { radius: clamp(actor.radius, 4, 90, 20) } : {}),
            ...(typeof actor.label === 'string' && actor.label.trim()
              ? { label: actor.label.trim().slice(0, 42) }
              : {}),
            ...(typeof actor.dashed === 'boolean' ? { dashed: actor.dashed } : {}),
            keyframes,
          };
        });

      const stages = (Array.isArray(parsed.stages) ? parsed.stages : [])
        .slice(0, 6)
        .map((st, idx, arr) => ({
          startT: clamp(st.startT, 0, 1, idx / Math.max(1, arr.length)),
          endT: clamp(st.endT, 0, 1, (idx + 1) / Math.max(1, arr.length)),
          caption: String(st.caption || '').trim().slice(0, 180) || question.slice(0, 120),
          ...(typeof st.formulaBadge === 'string' && st.formulaBadge.trim()
            ? { formulaBadge: st.formulaBadge.trim().slice(0, 60) }
            : {}),
        }))
        .sort((a, b) => a.startT - b.startT);

      if (stages.length === 0) {
        stages.push({ startT: 0, endT: 1, caption: question.slice(0, 140) });
      }

      res.json({
        animation: {
          isPhysics: true,
          title: String(parsed.title || 'Physics Concept Animation').trim().slice(0, 100),
          durationSeconds: clamp(parsed.durationSeconds, 5, 12, 8),
          theme,
          showGrid: parsed.showGrid !== false,
          ...(typeof parsed.groundY === 'number' && parsed.groundY >= 120 && parsed.groundY <= 370
            ? { groundY: parsed.groundY }
            : {}),
          actors,
          stages,
        },
      });
    } catch (err) {
      const { statusCode, message } = parseApiError(err);
      res.status(statusCode).json({ error: message });
    }
  });

  // =========================================================================
  // ONLINE PHYSICS EXAMINATION SYSTEM API ROUTES
  // =========================================================================

  // 5. Admin: AI / OCR Question Extraction from Uploaded PDF or Image
  app.post('/api/exam/extract-questions', requireAdminAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const body = req.body as Record<string, unknown>;
      const fileBase64 = typeof body.fileBase64 === 'string' ? body.fileBase64.trim() : '';
      const mimeType = typeof body.mimeType === 'string' ? body.mimeType.trim().toLowerCase() : '';
      const classLevel = normalizeClassLevel(body.classLevel);
      const chapterTopic =
        typeof body.chapterTopic === 'string' ? body.chapterTopic.trim().slice(0, 140) : 'Physics';

      const allowedMimes = ['application/pdf', 'image/png', 'image/jpeg', 'image/webp'];
      if (!fileBase64 || !allowedMimes.includes(mimeType)) {
        res.status(400).json({
          error: 'Please upload a supported PDF, PNG, JPG, or WEBP question file.',
        });
        return;
      }
      if (fileBase64.length > 10_500_000) {
        res.status(400).json({ error: 'Uploaded file is too large (maximum 7 MB).' });
        return;
      }

      const ai = getGeminiClient();
      const mediaBlock =
        mimeType === 'application/pdf'
          ? { type: 'document' as const, mime_type: mimeType, data: fileBase64 }
          : { type: 'image' as const, mime_type: mimeType, data: fileBase64 };

      const interaction = await runInteractionWithRetry(ai, {
        model: MODEL_NAME,
        input: [
          mediaBlock,
          {
            type: 'text',
            text: `Extract all Physics multiple-choice questions (Class ${classLevel}, Topic: ${chapterTopic}) from this uploaded file. Preserve formulas and numerical values accurately using clean Unicode symbols (², ³, ×, ÷, √, Δ, θ, Ω, π).`,
          },
        ],
        system_instruction: [
          'You are an expert Physics examination OCR & parser for SAMARTH PHYSICS WALLAH.',
          'Extract every multiple-choice question cleanly with options A, B, C, and D.',
          'If an answer key is present in the document, set correctOption to A/B/C/D; otherwise determine the scientifically accurate Physics option and mark a brief explanation.',
          'If marks per question are not specified, default marks to 1.',
          'Return valid JSON matching the schema.',
        ].join('\n'),
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              questions: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    questionText: { type: 'string' },
                    optionA: { type: 'string' },
                    optionB: { type: 'string' },
                    optionC: { type: 'string' },
                    optionD: { type: 'string' },
                    correctOption: { type: 'string', enum: ['A', 'B', 'C', 'D'] },
                    marks: { type: 'number' },
                    explanation: { type: 'string' },
                  },
                  required: ['questionText', 'optionA', 'optionB', 'optionC', 'optionD', 'correctOption', 'marks'],
                },
              },
            },
            required: ['questions'],
          },
        },
      });

      const parsed = safeParseJson<{
        questions: Array<{
          questionText: string;
          optionA: string;
          optionB: string;
          optionC: string;
          optionD: string;
          correctOption: string;
          marks: number;
          explanation?: string;
        }>;
      }>(interaction.output_text);

      const extracted = (parsed.questions || [])
        .filter((q) => q && typeof q.questionText === 'string' && q.questionText.trim().length >= 2)
        .slice(0, 100)
        .map((q) => {
          const rawOpt = String(q.correctOption || 'A').trim().toUpperCase();
          const correctOption: 'A' | 'B' | 'C' | 'D' =
            rawOpt === 'A' || rawOpt === 'B' || rawOpt === 'C' || rawOpt === 'D' ? rawOpt : 'A';
          const marksNum = Number(q.marks);
          return {
            questionText: String(q.questionText).trim().slice(0, 2400),
            options: {
              A: String(q.optionA || 'Option A').trim().slice(0, 580) || 'Option A',
              B: String(q.optionB || 'Option B').trim().slice(0, 580) || 'Option B',
              C: String(q.optionC || 'Option C').trim().slice(0, 580) || 'Option C',
              D: String(q.optionD || 'Option D').trim().slice(0, 580) || 'Option D',
            },
            correctOption,
            marks: Number.isFinite(marksNum) && marksNum > 0 && marksNum <= 100 ? marksNum : 1,
            explanation: typeof q.explanation === 'string' ? q.explanation.trim().slice(0, 1900) : '',
          };
        });

      res.json({ questions: extracted });
    } catch (err) {
      const { statusCode, message } = parseApiError(err);
      res.status(statusCode).json({ error: message });
    }
  });

  // 6. Admin: Seal Exam Answer Key (AES-256-GCM encrypted so students never see correct answers)
  app.post('/api/exam/seal-key', requireAdminAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const body = req.body as Record<string, unknown>;
      const examId = typeof body.examId === 'string' ? body.examId.trim() : '';
      const negativeMarksPerWrong = Math.max(0, Math.min(50, Number(body.negativeMarksPerWrong || 0)));
      const rawQuestions = Array.isArray(body.questions) ? body.questions : [];

      if (!examId || !/^[a-zA-Z0-9_-]{1,128}$/.test(examId)) {
        res.status(400).json({ error: 'Valid examId is required.' });
        return;
      }

      const questions: SealedExamAnswerItem[] = rawQuestions
        .filter((q): q is Record<string, unknown> => Boolean(q && typeof q === 'object'))
        .slice(0, 150)
        .map((q, idx) => {
          const opt = String(q.correctOption || 'A').trim().toUpperCase();
          const correctOption: 'A' | 'B' | 'C' | 'D' =
            opt === 'A' || opt === 'B' || opt === 'C' || opt === 'D' ? opt : 'A';
          const marksNum = Number(q.marks);
          return {
            questionId: String(q.questionId || `Q-${idx + 1}`).slice(0, 64),
            serialNumber: Number(q.serialNumber || idx + 1),
            questionText: String(q.questionText || '').slice(0, 2500),
            correctOption,
            marks: Number.isFinite(marksNum) && marksNum > 0 ? marksNum : 1,
            explanation: typeof q.explanation === 'string' ? q.explanation.slice(0, 2000) : '',
          };
        });

      const sealedAnswerKey = sealExamAnswerKey({
        examId,
        negativeMarksPerWrong,
        questions,
      });

      res.json({ sealedAnswerKey });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Unable to seal exam answer key.',
      });
    }
  });

  // 7. Student: Server-Authoritative Exam Attempt Status Check (prevents lock bypass on refresh)
  app.post('/api/exam/status', requireStudentAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const uid = req.verifiedUser!.uid;
      const bearerToken = req.bearerToken!;
      const body = req.body as Record<string, unknown>;
      const examId = typeof body.examId === 'string' ? body.examId.trim() : '';

      if (!examId || !/^[a-zA-Z0-9_-]{1,128}$/.test(examId)) {
        res.status(400).json({ error: 'Valid examId is required.' });
        return;
      }

      const attemptId = `${examId}_${uid}`;
      const attempt = await firestoreGetDoc(`onlineExamAttempts/${attemptId}`, bearerToken);

      res.json({
        exists: Boolean(attempt),
        serverTimeMs: Date.now(),
        attempt: attempt
          ? {
              status: attempt.status,
              isLocked: Boolean(attempt.isLocked),
              violationCount: Number(attempt.violationCount || 0),
              totalViolationsCount: Number(attempt.totalViolationsCount || 0),
              lockReason: typeof attempt.lockReason === 'string' ? attempt.lockReason : undefined,
              startedAtMs: Number(attempt.startedAtMs || 0),
              submittedAtMs: typeof attempt.submittedAtMs === 'number' ? attempt.submittedAtMs : undefined,
              extraTimeMinutes: typeof attempt.extraTimeMinutes === 'number' ? attempt.extraTimeMinutes : 0,
              markedQuestionIds: Array.isArray(attempt.markedQuestionIds)
                ? attempt.markedQuestionIds.map(String)
                : [],
            }
          : null,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Unable to verify examination attempt status.',
      });
    }
  });

  // 8. Student: Server-Validated 3-Strike Violation Recorder
  app.post('/api/exam/violation', requireStudentAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const uid = req.verifiedUser!.uid;
      const bearerToken = req.bearerToken!;
      const body = req.body as Record<string, unknown>;
      const examId = typeof body.examId === 'string' ? body.examId.trim() : '';
      const reason =
        typeof body.reason === 'string' && body.reason.trim().length >= 2
          ? body.reason.trim().slice(0, 280)
          : 'Left secure examination screen / tab switch detected';

      if (!examId || !/^[a-zA-Z0-9_-]{1,128}$/.test(examId)) {
        res.status(400).json({ error: 'Valid examId is required.' });
        return;
      }

      const attemptId = `${examId}_${uid}`;
      const attempt = await firestoreGetDoc(`onlineExamAttempts/${attemptId}`, bearerToken);
      if (!attempt) {
        res.status(404).json({ error: 'Examination attempt not found.' });
        return;
      }

      if (attempt.isLocked === true || attempt.status === 'locked') {
        res.json({
          violationCount: Number(attempt.violationCount || 3),
          totalViolationsCount: Number(attempt.totalViolationsCount || 3),
          isLocked: true,
          status: 'locked',
          lockReason:
            typeof attempt.lockReason === 'string'
              ? attempt.lockReason
              : 'Repeated navigation violations (3 strikes)',
        });
        return;
      }

      if (attempt.status !== 'in_progress') {
        res.status(409).json({ error: 'Examination attempt is already submitted.' });
        return;
      }

      const currentCount = Number(attempt.violationCount || 0);
      const currentTotal = Number(attempt.totalViolationsCount || 0);
      const nextCount = Math.min(3, currentCount + 1);
      const nextTotal = currentTotal + 1;
      const shouldLock = nextCount >= 3;
      const nowMs = Date.now();
      const nextStatus = shouldLock ? 'locked' : 'in_progress';
      const violationId = `vio_${attemptId}_${nowMs}_${crypto.randomBytes(3).toString('hex')}`;

      const attemptPatchFields: Record<string, unknown> = {
        violationCount: nextCount,
        totalViolationsCount: nextTotal,
        isLocked: shouldLock,
        status: nextStatus,
        lockReason: reason,
      };
      if (shouldLock) {
        attemptPatchFields.lockedAtMs = nowMs;
      }

      const attemptUpdatePaths = [
        'violationCount',
        'totalViolationsCount',
        'isLocked',
        'status',
        'lockReason',
        ...(shouldLock ? ['lockedAtMs'] : []),
      ];

      const violationFields: Record<string, unknown> = {
        attemptId,
        examId,
        examTitle: String(attempt.examTitle || 'Online Physics Exam').slice(0, 160),
        studentId: uid,
        studentName: String(attempt.studentName || 'Student').slice(0, 100),
        ...(typeof attempt.studentUserId === 'string' && attempt.studentUserId
          ? { studentUserId: attempt.studentUserId }
          : {}),
        classLevel: Number(attempt.classLevel || 10),
        violationNumber: nextTotal,
        reason,
      };

      await firestoreCommit(
        [
          {
            update: {
              name: `${FIRESTORE_DB_DOCS_PATH}/onlineExamAttempts/${attemptId}`,
              fields: toFsFields(attemptPatchFields),
            },
            updateMask: { fieldPaths: attemptUpdatePaths },
            updateTransforms: [{ fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' }],
          },
          {
            update: {
              name: `${FIRESTORE_DB_DOCS_PATH}/onlineExamViolations/${violationId}`,
              fields: toFsFields(violationFields),
            },
            currentDocument: { exists: false },
            updateTransforms: [{ fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' }],
          },
        ],
        bearerToken
      );

      res.json({
        violationCount: nextCount,
        totalViolationsCount: nextTotal,
        isLocked: shouldLock,
        status: nextStatus,
        lockReason: reason,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Unable to record examination violation.',
      });
    }
  });

  // 9. Student: Server-Validated Exam Submission & Auto-Grading
  app.post('/api/exam/submit', requireStudentAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const uid = req.verifiedUser!.uid;
      const bearerToken = req.bearerToken!;
      const body = req.body as Record<string, unknown>;
      const examId = typeof body.examId === 'string' ? body.examId.trim() : '';
      const clientAnswers =
        body.answers && typeof body.answers === 'object'
          ? (body.answers as Record<string, unknown>)
          : {};

      if (!examId || !/^[a-zA-Z0-9_-]{1,128}$/.test(examId)) {
        res.status(400).json({ error: 'Valid examId is required.' });
        return;
      }

      const attemptId = `${examId}_${uid}`;
      const [examDoc, attemptDoc, savedAnswerDocs] = await Promise.all([
        firestoreGetDoc(`onlineExaminations/${examId}`, bearerToken),
        firestoreGetDoc(`onlineExamAttempts/${attemptId}`, bearerToken),
        firestoreRunQuery(
          'onlineExamAnswers',
          [
            { field: 'attemptId', value: attemptId },
            { field: 'studentId', value: uid },
          ],
          bearerToken,
          200
        ),
      ]);

      if (!examDoc) {
        res.status(404).json({ error: 'Examination not found or no longer published.' });
        return;
      }
      if (!attemptDoc) {
        res.status(404).json({ error: 'Examination attempt not started.' });
        return;
      }
      if (attemptDoc.isLocked === true || attemptDoc.status === 'locked') {
        res.status(403).json({
          error:
            'Your examination has been locked due to repeated navigation violations. Please contact your administrator.',
        });
        return;
      }
      if (attemptDoc.status === 'submitted') {
        res.status(409).json({
          error: 'This examination has already been submitted. Duplicate submissions are not allowed.',
        });
        return;
      }

      const sealedKey = typeof examDoc.sealedAnswerKey === 'string' ? examDoc.sealedAnswerKey : '';
      if (!sealedKey) {
        res.status(500).json({
          error: 'Examination answer key has not been sealed by administrator yet.',
        });
        return;
      }

      const unsealed = unsealExamAnswerKey(sealedKey);
      const mergedAnswers = new Map<string, 'A' | 'B' | 'C' | 'D' | ''>();

      for (const ans of savedAnswerDocs) {
        const qId = String(ans.questionId || '');
        const sel = String(ans.selectedOption || '').toUpperCase();
        if (qId && (sel === 'A' || sel === 'B' || sel === 'C' || sel === 'D')) {
          mergedAnswers.set(qId, sel);
        }
      }
      for (const [qId, rawSel] of Object.entries(clientAnswers)) {
        const sel = String(rawSel || '').toUpperCase();
        if (sel === 'A' || sel === 'B' || sel === 'C' || sel === 'D') {
          mergedAnswers.set(qId, sel);
        } else if (sel === '') {
          mergedAnswers.set(qId, '');
        }
      }

      const negativePerWrong = Number(
        examDoc.negativeMarksPerWrong ?? unsealed.negativeMarksPerWrong ?? 0
      );
      let correctCount = 0;
      let wrongCount = 0;
      let unansweredCount = 0;
      let rawPositiveMarks = 0;
      let negativeDeducted = 0;
      let sumQuestionMarks = 0;

      const breakdown = unsealed.questions.map((q) => {
        const selectedOption = mergedAnswers.get(q.questionId) ?? '';
        const isCorrect = selectedOption !== '' && selectedOption === q.correctOption;
        const marksPossible = Number(q.marks || 1);
        sumQuestionMarks += marksPossible;

        let marksAwarded = 0;
        if (!selectedOption) {
          unansweredCount += 1;
        } else if (isCorrect) {
          correctCount += 1;
          marksAwarded = marksPossible;
          rawPositiveMarks += marksPossible;
        } else {
          wrongCount += 1;
          marksAwarded = -negativePerWrong;
          negativeDeducted += negativePerWrong;
        }

        return {
          questionId: q.questionId,
          serialNumber: q.serialNumber,
          questionText: q.questionText,
          selectedOption,
          correctOption: q.correctOption,
          isCorrect,
          marksPossible,
          marksAwarded: Number(marksAwarded.toFixed(2)),
          ...(q.explanation ? { explanation: q.explanation } : {}),
        };
      });

      const totalMarks = Number(examDoc.totalMarks || sumQuestionMarks || 100);
      const marksObtained = Number((rawPositiveMarks - negativeDeducted).toFixed(2));
      const percentage =
        totalMarks > 0 ? Number(((marksObtained / totalMarks) * 100).toFixed(2)) : 0;
      const nowMs = Date.now();
      const resultsPublished = Boolean(examDoc.resultsPublished);

      const resultDocFields: Record<string, unknown> = {
        attemptId,
        examId,
        examTitle: String(examDoc.title || attemptDoc.examTitle || 'Online Physics Exam').slice(0, 160),
        examDate: String(examDoc.examDate || new Date().toISOString().slice(0, 10)),
        classLevel: Number(examDoc.classLevel || attemptDoc.classLevel || 10),
        studentId: uid,
        studentName: String(attemptDoc.studentName || 'Student').slice(0, 100),
        ...(typeof attemptDoc.studentUserId === 'string' && attemptDoc.studentUserId
          ? { studentUserId: attemptDoc.studentUserId }
          : {}),
        totalMarks,
        marksObtained,
        negativeDeducted: Number(negativeDeducted.toFixed(2)),
        correctCount,
        wrongCount,
        unansweredCount,
        percentage,
        published: resultsPublished,
        breakdown,
        submittedAtMs: nowMs,
      };

      await firestoreCommit(
        [
          {
            update: {
              name: `${FIRESTORE_DB_DOCS_PATH}/onlineExamAttempts/${attemptId}`,
              fields: toFsFields({
                status: 'submitted',
                submittedAtMs: nowMs,
              }),
            },
            updateMask: { fieldPaths: ['status', 'submittedAtMs'] },
            updateTransforms: [{ fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' }],
          },
          {
            update: {
              name: `${FIRESTORE_DB_DOCS_PATH}/onlineExamResults/${attemptId}`,
              fields: toFsFields(resultDocFields),
            },
            currentDocument: { exists: false },
            updateTransforms: [
              { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
              { fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' },
            ],
          },
        ],
        bearerToken
      );

      res.json({
        submitted: true,
        submittedAtMs: nowMs,
        resultsPublished,
        ...(resultsPublished
          ? {
              result: {
                id: attemptId,
                ...resultDocFields,
              },
            }
          : {}),
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Unable to submit online examination.',
      });
    }
  });

  // Vite dev middleware vs static production serving
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SAMARTH PHYSICS WALLAH server listening on http://0.0.0.0:${PORT}`);
  });
}

void createServer();
