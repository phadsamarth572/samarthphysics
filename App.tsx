/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import { onAuthStateChanged, signOut, User } from 'firebase/auth';
import {
  collection,
  deleteField,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  updateDoc,
  where,
} from 'firebase/firestore';
import {
  ADMIN_ID_DOMAIN,
  auth,
  BOOTSTRAPPED_ADMIN_EMAIL,
  db,
  handleFirestoreError,
  OperationType,
} from './lib/firebase';
import { CBSE_CHAPTERS } from './data/curriculum';
import {
  AdminAccountRecord,
  AnnouncementRecord,
  AttendanceRecord,
  ClassLevel,
  ExamRecord,
  ExamSubject,
  HomeworkRecord,
  InquiryRecord,
  Language,
  OnlineExamAttemptRecord,
  OnlineExamAttemptStatus,
  OnlineExamQuestionBreakdown,
  OnlineExamRecord,
  OnlineExamResultRecord,
  OnlineExamUnlockLogRecord,
  OnlineExamViolationRecord,
  PhysicsChapter,
  QuizAttemptRecord,
  ResultRecord,
  StudentProfile,
  StudyMaterialRecord,
  SubjectMark,
} from './types/education';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Navbar } from './components/Navbar';
import { HeroSection } from './components/HeroSection';
import { AboutSection } from './components/AboutSection';
import { CurriculumSection } from './components/CurriculumSection';
import { PhysicsLabSection } from './components/PhysicsLabSection';
import { ContactSection } from './components/ContactSection';
import { ChapterModal } from './components/ChapterModal';
import { AuthModal, AuthModalMode } from './components/AuthModal';
import { StudentDashboard } from './components/StudentDashboard';
import { AdminDashboard } from './components/AdminDashboard';
import { Footer } from './components/Footer';

function toMillis(value: unknown): number | undefined {
  if (
    value &&
    typeof value === 'object' &&
    'toMillis' in value &&
    typeof (value as { toMillis?: unknown }).toMillis === 'function'
  ) {
    return (value as { toMillis: () => number }).toMillis();
  }
  return undefined;
}

function mapStudentDoc(id: string, data: Record<string, unknown>): StudentProfile {
  const rawClass = Number(data.classLevel);
  const classLevel = (rawClass >= 1 && rawClass <= 12 ? rawClass : 10) as ClassLevel;
  return {
    uid: String(data.uid || id),
    userId: typeof data.userId === 'string' && data.userId ? data.userId : undefined,
    rollNumber:
      typeof data.rollNumber === 'string' && /^\d{4}$/.test(data.rollNumber)
        ? data.rollNumber
        : undefined,
    fullName: String(data.fullName || ''),
    email: typeof data.email === 'string' && data.email ? data.email : undefined,
    pendingEmailChange:
      typeof data.pendingEmailChange === 'string' && data.pendingEmailChange
        ? data.pendingEmailChange
        : undefined,
    pendingEmailRequestedAtMs: toMillis(data.pendingEmailRequestedAt),
    pendingEmailRequestedBy:
      typeof data.pendingEmailRequestedBy === 'string' && data.pendingEmailRequestedBy
        ? data.pendingEmailRequestedBy
        : undefined,
    passwordResetRequired: Boolean(data.passwordResetRequired),
    passwordResetRequestedAtMs: toMillis(data.passwordResetRequestedAt),
    passwordResetRequestedBy:
      typeof data.passwordResetRequestedBy === 'string' && data.passwordResetRequestedBy
        ? data.passwordResetRequestedBy
        : undefined,
    classLevel,
    language: data.language === 'mr' ? 'mr' : 'en',
    schoolName: typeof data.schoolName === 'string' && data.schoolName ? data.schoolName : undefined,
    status: data.status === 'inactive' ? 'inactive' : 'active',
    role: 'student',
    createdAtMs: toMillis(data.createdAt),
    updatedAtMs: toMillis(data.updatedAt),
  };
}

function mapOnlineExamDoc(id: string, data: Record<string, unknown>): OnlineExamRecord {
  const rawClass = Number(data.classLevel);
  return {
    id,
    title: String(data.title || ''),
    classLevel: (rawClass >= 1 && rawClass <= 12 ? rawClass : 10) as ClassLevel,
    chapterTopic: String(data.chapterTopic || ''),
    examDate: String(data.examDate || ''),
    startTime: String(data.startTime || '10:00'),
    durationMinutes: Number(data.durationMinutes || 45),
    totalMarks: Number(data.totalMarks || 0),
    negativeMarksPerWrong: Number(data.negativeMarksPerWrong || 0),
    instructions: String(data.instructions || ''),
    isPublished: Boolean(data.isPublished),
    resultsPublished: Boolean(data.resultsPublished),
    questionCount: Number(data.questionCount || 0),
    sealedAnswerKey: typeof data.sealedAnswerKey === 'string' ? data.sealedAnswerKey : undefined,
    authorId: String(data.authorId || ''),
    createdAtMs: toMillis(data.createdAt),
    updatedAtMs: toMillis(data.updatedAt),
  };
}

function mapOnlineAttemptDoc(id: string, data: Record<string, unknown>): OnlineExamAttemptRecord {
  const rawClass = Number(data.classLevel);
  const rawStatus = String(data.status || 'in_progress');
  const status: OnlineExamAttemptStatus =
    rawStatus === 'locked' || rawStatus === 'submitted' ? rawStatus : 'in_progress';
  return {
    id,
    examId: String(data.examId || ''),
    examTitle: String(data.examTitle || ''),
    classLevel: (rawClass >= 1 && rawClass <= 12 ? rawClass : 10) as ClassLevel,
    studentId: String(data.studentId || ''),
    studentName: String(data.studentName || ''),
    studentUserId: typeof data.studentUserId === 'string' ? data.studentUserId : undefined,
    status,
    isLocked: Boolean(data.isLocked),
    violationCount: Number(data.violationCount || 0),
    totalViolationsCount: Number(data.totalViolationsCount || 0),
    lockReason: typeof data.lockReason === 'string' ? data.lockReason : undefined,
    lockedAtMs: typeof data.lockedAtMs === 'number' ? data.lockedAtMs : undefined,
    unlockedByUid: typeof data.unlockedByUid === 'string' ? data.unlockedByUid : undefined,
    unlockedByLabel: typeof data.unlockedByLabel === 'string' ? data.unlockedByLabel : undefined,
    unlockedAtMs: typeof data.unlockedAtMs === 'number' ? data.unlockedAtMs : undefined,
    startedAtMs: Number(data.startedAtMs || 0),
    submittedAtMs: typeof data.submittedAtMs === 'number' ? data.submittedAtMs : undefined,
    extraTimeMinutes: typeof data.extraTimeMinutes === 'number' ? data.extraTimeMinutes : 0,
    extraTimeGrantedByUid: typeof data.extraTimeGrantedByUid === 'string' ? data.extraTimeGrantedByUid : undefined,
    extraTimeGrantedAtMs: typeof data.extraTimeGrantedAtMs === 'number' ? data.extraTimeGrantedAtMs : undefined,
    markedQuestionIds: Array.isArray(data.markedQuestionIds)
      ? data.markedQuestionIds.map(String)
      : [],
    createdAtMs: toMillis(data.createdAt),
    updatedAtMs: toMillis(data.updatedAt),
  };
}

function mapOnlineResultDoc(id: string, data: Record<string, unknown>): OnlineExamResultRecord {
  const rawClass = Number(data.classLevel);
  return {
    id,
    attemptId: String(data.attemptId || id),
    examId: String(data.examId || ''),
    examTitle: String(data.examTitle || ''),
    examDate: String(data.examDate || ''),
    classLevel: (rawClass >= 1 && rawClass <= 12 ? rawClass : 10) as ClassLevel,
    studentId: String(data.studentId || ''),
    studentName: String(data.studentName || ''),
    studentUserId: typeof data.studentUserId === 'string' ? data.studentUserId : undefined,
    totalMarks: Number(data.totalMarks || 0),
    marksObtained: Number(data.marksObtained || 0),
    negativeDeducted: Number(data.negativeDeducted || 0),
    correctCount: Number(data.correctCount || 0),
    wrongCount: Number(data.wrongCount || 0),
    unansweredCount: Number(data.unansweredCount || 0),
    percentage: Number(data.percentage || 0),
    published: Boolean(data.published),
    breakdown: Array.isArray(data.breakdown)
      ? (data.breakdown as OnlineExamQuestionBreakdown[])
      : [],
    submittedAtMs: typeof data.submittedAtMs === 'number' ? data.submittedAtMs : undefined,
    createdAtMs: toMillis(data.createdAt),
    updatedAtMs: toMillis(data.updatedAt),
  };
}

function MainApp() {
  const [language, setLanguage] = useState<Language>('en');
  const [selectedClass, setSelectedClass] = useState<ClassLevel>(10);

  // Auth & Portal State
  const [authReady, setAuthReady] = useState(false);
  const [currentUser, setCurrentUser] = useState<User | null>(null);
  const [studentProfile, setStudentProfile] = useState<StudentProfile | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [portalOpen, setPortalOpen] = useState(false);
  const [portalView, setPortalView] = useState<'student' | 'admin'>('student');

  // Modals
  const [authModalMode, setAuthModalMode] = useState<AuthModalMode | null>(null);
  const [activeChapter, setActiveChapter] = useState<{
    chapter: PhysicsChapter;
    tab: 'notes' | 'quiz';
  } | null>(null);

  // Firestore Dynamic Data
  const [customChapters, setCustomChapters] = useState<PhysicsChapter[]>([]);
  const [announcements, setAnnouncements] = useState<AnnouncementRecord[]>([]);
  const [adminDraftNotices, setAdminDraftNotices] = useState<AnnouncementRecord[]>([]);
  const [studentAttempts, setStudentAttempts] = useState<QuizAttemptRecord[]>([]);
  const [studentHomework, setStudentHomework] = useState<HomeworkRecord[]>([]);
  const [studentMaterials, setStudentMaterials] = useState<StudyMaterialRecord[]>([]);
  const [studentResults, setStudentResults] = useState<ResultRecord[]>([]);
  const [adminStudents, setAdminStudents] = useState<StudentProfile[]>([]);
  const [adminAttempts, setAdminAttempts] = useState<QuizAttemptRecord[]>([]);
  const [adminInquiries, setAdminInquiries] = useState<InquiryRecord[]>([]);
  const [adminAttendance, setAdminAttendance] = useState<AttendanceRecord[]>([]);
  const [adminHomework, setAdminHomework] = useState<HomeworkRecord[]>([]);
  const [adminExams, setAdminExams] = useState<ExamRecord[]>([]);
  const [adminResults, setAdminResults] = useState<ResultRecord[]>([]);
  const [adminMaterials, setAdminMaterials] = useState<StudyMaterialRecord[]>([]);
  const [adminAccounts, setAdminAccounts] = useState<AdminAccountRecord[]>([]);
  const [studentOnlineExams, setStudentOnlineExams] = useState<OnlineExamRecord[]>([]);
  const [studentOnlineAttempts, setStudentOnlineAttempts] = useState<OnlineExamAttemptRecord[]>([]);
  const [studentOnlineResults, setStudentOnlineResults] = useState<OnlineExamResultRecord[]>([]);
  const [adminOnlineExams, setAdminOnlineExams] = useState<OnlineExamRecord[]>([]);
  const [adminOnlineAttempts, setAdminOnlineAttempts] = useState<OnlineExamAttemptRecord[]>([]);
  const [adminOnlineViolations, setAdminOnlineViolations] = useState<OnlineExamViolationRecord[]>([]);
  const [adminOnlineUnlockLogs, setAdminOnlineUnlockLogs] = useState<OnlineExamUnlockLogRecord[]>([]);
  const [adminOnlineResults, setAdminOnlineResults] = useState<OnlineExamResultRecord[]>([]);

  const loadPublicData = useCallback(async () => {
    try {
      const chQuery = query(
        collection(db, 'chapters'),
        where('classLevel', '>=', 1),
        where('classLevel', '<=', 12),
        limit(50)
      );
      const chSnap = await getDocs(chQuery);
      const loadedChapters: PhysicsChapter[] = chSnap.docs.map((d) => {
        const data = d.data();
        return {
          id: d.id,
          classLevel: Number(data.classLevel) as ClassLevel,
          chapterNumber: 99,
          titleEn: String(data.titleEn || ''),
          titleMr: String(data.titleMr || ''),
          summaryEn: String(data.summaryEn || ''),
          summaryMr: String(data.summaryMr || ''),
          topicTag: String(data.topicTag || 'CBSE Physics'),
          topicTagMr: String(data.topicTag || 'भौतिकशास्त्र'),
          formula: String(data.formula || ''),
          keyPointsEn: [],
          keyPointsMr: [],
          durationMins: Number(data.durationMins || 30),
          isCustom: true,
          quiz: [],
        };
      });
      setCustomChapters(loadedChapters);
    } catch {
      // Keep bundled curriculum intact if public collection is empty or offline
    }

    try {
      const noticeQuery = query(
        collection(db, 'announcements'),
        where('targetClass', '>=', 0),
        where('targetClass', '<=', 12),
        limit(60)
      );
      const noticeSnap = await getDocs(noticeQuery);
      const loadedNotices: AnnouncementRecord[] = noticeSnap.docs.map((d) => {
        const data = d.data();
        const rawScope = data.languageScope;
        const languageScope =
          rawScope === 'en' || rawScope === 'mr' || rawScope === 'both' ? rawScope : undefined;
        return {
          id: d.id,
          titleEn: String(data.titleEn || ''),
          titleMr: String(data.titleMr || ''),
          bodyEn: String(data.bodyEn || ''),
          bodyMr: String(data.bodyMr || ''),
          targetClass: Number(data.targetClass ?? 0),
          languageScope,
          publishDate: typeof data.publishDate === 'string' ? data.publishDate : undefined,
          expiryDate: typeof data.expiryDate === 'string' ? data.expiryDate : undefined,
          pinned: Boolean(data.pinned),
          isDraft: false,
          authorId: String(data.authorId || ''),
          createdAtMs: toMillis(data.createdAt),
          updatedAtMs: toMillis(data.updatedAt),
        };
      });
      setAnnouncements(loadedNotices);
    } catch {
      // Non-fatal if announcements collection is empty
    }
  }, []);

  const loadUserRecords = useCallback(async (user: User) => {
    const isBootstrapped =
      user.email?.toLowerCase() === BOOTSTRAPPED_ADMIN_EMAIL.toLowerCase() &&
      user.emailVerified;

    let adminFlag = isBootstrapped;
    if (!adminFlag) {
      try {
        const admSnap = await getDoc(doc(db, 'admins', user.uid));
        adminFlag = admSnap.exists();
      } catch {
        adminFlag = false;
      }
    }
    setIsAdmin(adminFlag);

    // Load student profile if present
    let hasStudentProfile = false;
    let studentClassLevel: ClassLevel | null = null;
    try {
      const userSnap = await getDoc(doc(db, 'users', user.uid));
      if (userSnap.exists()) {
        let prof = mapStudentDoc(userSnap.id, userSnap.data() as Record<string, unknown>);
        const authEmail = (user.email || '').trim();
        const isRealAuthEmail =
          Boolean(user.emailVerified) &&
          authEmail.includes('@') &&
          !authEmail.toLowerCase().endsWith('@student.spw.internal') &&
          !authEmail.toLowerCase().endsWith('@admin.spw.internal');

        if (
          isRealAuthEmail &&
          (authEmail.toLowerCase() !== (prof.email || '').toLowerCase() ||
            prof.pendingEmailChange?.toLowerCase() === authEmail.toLowerCase())
        ) {
          try {
            await user.getIdToken(true);
            await updateDoc(doc(db, 'users', user.uid), {
              email: authEmail,
              pendingEmailChange: deleteField(),
              pendingEmailRequestedAt: deleteField(),
              pendingEmailRequestedBy: deleteField(),
              updatedAt: serverTimestamp(),
            });
            prof = {
              ...prof,
              email: authEmail,
              pendingEmailChange: undefined,
            };
          } catch {
            // Non-fatal if sync is deferred
          }
        }

        setStudentProfile(prof);
        setSelectedClass(prof.classLevel);
        hasStudentProfile = true;
        studentClassLevel = prof.classLevel;
      } else {
        setStudentProfile(null);
      }
    } catch (error) {
      handleFirestoreError(error, OperationType.GET, `users/${user.uid}`);
    }

    if (adminFlag && !hasStudentProfile) {
      setPortalView('admin');
    }

    // Load own quiz attempts
    try {
      const attemptsQuery = query(
        collection(db, 'quizAttempts'),
        where('studentId', '==', user.uid),
        limit(30)
      );
      const attSnap = await getDocs(attemptsQuery);
      setStudentAttempts(
        attSnap.docs.map((d) => {
          const data = d.data();
          return {
            id: d.id,
            ...(data as Omit<QuizAttemptRecord, 'id'>),
            createdAtMs: toMillis(data.createdAt),
          };
        })
      );
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, 'quizAttempts');
    }

    // Load student homework, study materials, and published results
    try {
      const hwSnap = await getDocs(
        query(
          collection(db, 'homework'),
          where('classLevel', '>=', 1),
          where('classLevel', '<=', 12),
          limit(100)
        )
      );
      setStudentHomework(
        hwSnap.docs.map((d) => {
          const data = d.data();
          return {
            id: d.id,
            classLevel: Number(data.classLevel || 10) as ClassLevel,
            subject: String(data.subject || 'Physics'),
            title: String(data.title || ''),
            description: String(data.description || ''),
            dueDate: String(data.dueDate || ''),
            authorId: String(data.authorId || ''),
            createdAtMs: toMillis(data.createdAt),
            updatedAtMs: toMillis(data.updatedAt),
          };
        })
      );
    } catch {
      // Ignore if student lacks access or empty
    }

    try {
      const matSnap = await getDocs(
        query(
          collection(db, 'studyMaterials'),
          where('classLevel', '>=', 1),
          where('classLevel', '<=', 12),
          limit(100)
        )
      );
      setStudentMaterials(
        matSnap.docs.map((d) => {
          const data = d.data();
          return {
            id: d.id,
            classLevel: Number(data.classLevel || 10) as ClassLevel,
            subject: String(data.subject || 'Physics'),
            chapter: typeof data.chapter === 'string' && data.chapter ? data.chapter : undefined,
            medium: data.medium === 'mr' ? 'mr' : data.medium === 'en' ? 'en' : undefined,
            title: String(data.title || ''),
            description: String(data.description || ''),
            fileName: String(data.fileName || 'notes.pdf'),
            fileSizeBytes: Number(data.fileSizeBytes || 0),
            storagePath: typeof data.storagePath === 'string' ? data.storagePath : undefined,
            downloadUrl: typeof data.downloadUrl === 'string' ? data.downloadUrl : undefined,
            pdfBase64: typeof data.pdfBase64 === 'string' ? data.pdfBase64 : undefined,
            chunkCount: typeof data.chunkCount === 'number' ? data.chunkCount : undefined,
            externalUrl: typeof data.externalUrl === 'string' ? data.externalUrl : undefined,
            authorId: String(data.authorId || ''),
            createdAtMs: toMillis(data.createdAt),
            updatedAtMs: toMillis(data.updatedAt),
          };
        })
      );
    } catch {
      // Ignore if empty
    }

    try {
      const resSnap = await getDocs(
        query(
          collection(db, 'results'),
          where('studentId', '==', user.uid),
          where('published', '==', true),
          limit(50)
        )
      );
      setStudentResults(
        resSnap.docs.map((d) => {
          const data = d.data();
          return {
            id: d.id,
            examId: String(data.examId || ''),
            examName: String(data.examName || ''),
            examDate: String(data.examDate || ''),
            classLevel: Number(data.classLevel || 10) as ClassLevel,
            studentId: String(data.studentId || ''),
            studentName: String(data.studentName || ''),
            subjectMarks: Array.isArray(data.subjectMarks)
              ? (data.subjectMarks as SubjectMark[])
              : [],
            totalObtained: Number(data.totalObtained || 0),
            totalMax: Number(data.totalMax || 100),
            percentage: Number(data.percentage || 0),
            rank: Number(data.rank || 1),
            published: Boolean(data.published),
            authorId: String(data.authorId || ''),
            createdAtMs: toMillis(data.createdAt),
            updatedAtMs: toMillis(data.updatedAt),
          };
        })
      );
    } catch {
      // Ignore if no published results
    }

    // Load student online Physics examinations (scoped to student's own class), attempts, and published results
    try {
      if (studentClassLevel !== null) {
        const [onExamsRes, onAttemptsRes, onResultsRes] = await Promise.allSettled([
          getDocs(
            query(
              collection(db, 'onlineExaminations'),
              where('isPublished', '==', true),
              where('classLevel', '==', studentClassLevel),
              limit(100)
            )
          ),
          getDocs(
            query(
              collection(db, 'onlineExamAttempts'),
              where('studentId', '==', user.uid),
              limit(100)
            )
          ),
          getDocs(
            query(
              collection(db, 'onlineExamResults'),
              where('studentId', '==', user.uid),
              where('published', '==', true),
              limit(100)
            )
          ),
        ]);

        if (onExamsRes.status === 'fulfilled') {
          setStudentOnlineExams(
            onExamsRes.value.docs.map((d) =>
              mapOnlineExamDoc(d.id, d.data() as Record<string, unknown>)
            )
          );
        }
        if (onAttemptsRes.status === 'fulfilled') {
          setStudentOnlineAttempts(
            onAttemptsRes.value.docs.map((d) =>
              mapOnlineAttemptDoc(d.id, d.data() as Record<string, unknown>)
            )
          );
        }
        if (onResultsRes.status === 'fulfilled') {
          setStudentOnlineResults(
            onResultsRes.value.docs.map((d) =>
              mapOnlineResultDoc(d.id, d.data() as Record<string, unknown>)
            )
          );
        }
      } else {
        setStudentOnlineExams([]);
        setStudentOnlineAttempts([]);
        setStudentOnlineResults([]);
      }
    } catch {
      // Non-fatal
    }

    // If admin, load full school management collections independently so one query never blocks others
    if (adminFlag) {
      const [
        usersRes,
        allAttemptsRes,
        inquiriesRes,
        attendanceRes,
        homeworkRes,
        examsRes,
        resultsRes,
        materialsRes,
        adminsRes,
        draftNoticesRes,
        onlineExamsAdminRes,
        onlineAttemptsAdminRes,
        onlineViolationsAdminRes,
        onlineUnlockLogsAdminRes,
        onlineResultsAdminRes,
      ] = await Promise.allSettled([
        getDocs(query(collection(db, 'users'), limit(500))),
        getDocs(query(collection(db, 'quizAttempts'), limit(200))),
        getDocs(query(collection(db, 'inquiries'), limit(150))),
        getDocs(query(collection(db, 'attendance'), limit(250))),
        getDocs(
          query(
            collection(db, 'homework'),
            where('classLevel', '>=', 1),
            where('classLevel', '<=', 12),
            limit(250)
          )
        ),
        getDocs(query(collection(db, 'exams'), limit(150))),
        getDocs(query(collection(db, 'results'), limit(400))),
        getDocs(
          query(
            collection(db, 'studyMaterials'),
            where('classLevel', '>=', 1),
            where('classLevel', '<=', 12),
            limit(200)
          )
        ),
        getDocs(query(collection(db, 'admins'), limit(50))),
        getDocs(query(collection(db, 'noticeDrafts'), limit(60))),
        getDocs(query(collection(db, 'onlineExaminations'), limit(150))),
        getDocs(query(collection(db, 'onlineExamAttempts'), limit(400))),
        getDocs(query(collection(db, 'onlineExamViolations'), limit(300))),
        getDocs(query(collection(db, 'onlineExamUnlockLogs'), limit(200))),
        getDocs(query(collection(db, 'onlineExamResults'), limit(400))),
      ]);

      if (usersRes.status === 'fulfilled') {
        setAdminStudents(
          usersRes.value.docs.map((d) =>
            mapStudentDoc(d.id, d.data() as Record<string, unknown>)
          )
        );
      } else {
        console.error('Failed to load users list:', usersRes.reason);
      }

      if (adminsRes.status === 'fulfilled') {
        setAdminAccounts(
          adminsRes.value.docs.map((d) => {
            const data = d.data();
            return {
              uid: String(data.uid || d.id),
              adminId: typeof data.adminId === 'string' ? data.adminId : undefined,
              email: typeof data.email === 'string' ? data.email : undefined,
              displayName: String(data.displayName || data.adminId || 'Admin'),
              createdAtMs: toMillis(data.createdAt),
            };
          })
        );
      }

      if (allAttemptsRes.status === 'fulfilled') {
        setAdminAttempts(
          allAttemptsRes.value.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              ...(data as Omit<QuizAttemptRecord, 'id'>),
              createdAtMs: toMillis(data.createdAt),
            };
          })
        );
      }

      if (inquiriesRes.status === 'fulfilled') {
        setAdminInquiries(
          inquiriesRes.value.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              senderId: String(data.senderId || ''),
              fullName: String(data.fullName || ''),
              email: String(data.email || ''),
              classLevel: Number(data.classLevel || 10) as ClassLevel,
              message: String(data.message || ''),
              status: data.status === 'resolved' ? 'resolved' : 'pending',
              adminReply: typeof data.adminReply === 'string' ? data.adminReply : undefined,
              repliedAtMs: toMillis(data.repliedAt),
              createdAtMs: toMillis(data.createdAt),
            };
          })
        );
      }

      if (attendanceRes.status === 'fulfilled') {
        setAdminAttendance(
          attendanceRes.value.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              classLevel: Number(data.classLevel || 10) as ClassLevel,
              date: String(data.date || ''),
              presentIds: Array.isArray(data.presentIds) ? data.presentIds.map(String) : [],
              absentIds: Array.isArray(data.absentIds) ? data.absentIds.map(String) : [],
              presentCount: Number(data.presentCount || 0),
              absentCount: Number(data.absentCount || 0),
              markedBy: String(data.markedBy || ''),
              createdAtMs: toMillis(data.createdAt),
              updatedAtMs: toMillis(data.updatedAt),
            };
          })
        );
      }

      if (homeworkRes.status === 'fulfilled') {
        setAdminHomework(
          homeworkRes.value.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              classLevel: Number(data.classLevel || 10) as ClassLevel,
              subject: String(data.subject || 'Physics'),
              title: String(data.title || ''),
              description: String(data.description || ''),
              dueDate: String(data.dueDate || ''),
              authorId: String(data.authorId || ''),
              createdAtMs: toMillis(data.createdAt),
              updatedAtMs: toMillis(data.updatedAt),
            };
          })
        );
      }

      if (examsRes.status === 'fulfilled') {
        setAdminExams(
          examsRes.value.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              examName: String(data.examName || ''),
              examDate: String(data.examDate || ''),
              classLevel: Number(data.classLevel || 10) as ClassLevel,
              subjects: Array.isArray(data.subjects) ? (data.subjects as ExamSubject[]) : [],
              resultsPublished: Boolean(data.resultsPublished),
              authorId: String(data.authorId || ''),
              createdAtMs: toMillis(data.createdAt),
              updatedAtMs: toMillis(data.updatedAt),
            };
          })
        );
      }

      if (resultsRes.status === 'fulfilled') {
        setAdminResults(
          resultsRes.value.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              examId: String(data.examId || ''),
              examName: String(data.examName || ''),
              examDate: String(data.examDate || ''),
              classLevel: Number(data.classLevel || 10) as ClassLevel,
              studentId: String(data.studentId || ''),
              studentName: String(data.studentName || ''),
              subjectMarks: Array.isArray(data.subjectMarks)
                ? (data.subjectMarks as SubjectMark[])
                : [],
              totalObtained: Number(data.totalObtained || 0),
              totalMax: Number(data.totalMax || 100),
              percentage: Number(data.percentage || 0),
              rank: Number(data.rank || 1),
              published: Boolean(data.published),
              authorId: String(data.authorId || ''),
              createdAtMs: toMillis(data.createdAt),
              updatedAtMs: toMillis(data.updatedAt),
            };
          })
        );
      }

      if (materialsRes.status === 'fulfilled') {
        setAdminMaterials(
          materialsRes.value.docs.map((d) => {
            const data = d.data();
            return {
              id: d.id,
              classLevel: Number(data.classLevel || 10) as ClassLevel,
              subject: String(data.subject || 'Physics'),
              chapter: typeof data.chapter === 'string' && data.chapter ? data.chapter : undefined,
              medium: data.medium === 'mr' ? 'mr' : data.medium === 'en' ? 'en' : undefined,
              title: String(data.title || ''),
              description: String(data.description || ''),
              fileName: String(data.fileName || 'notes.pdf'),
              fileSizeBytes: Number(data.fileSizeBytes || 0),
              storagePath: typeof data.storagePath === 'string' ? data.storagePath : undefined,
              downloadUrl: typeof data.downloadUrl === 'string' ? data.downloadUrl : undefined,
              pdfBase64: typeof data.pdfBase64 === 'string' ? data.pdfBase64 : undefined,
              chunkCount: typeof data.chunkCount === 'number' ? data.chunkCount : undefined,
              externalUrl: typeof data.externalUrl === 'string' ? data.externalUrl : undefined,
              authorId: String(data.authorId || ''),
              createdAtMs: toMillis(data.createdAt),
              updatedAtMs: toMillis(data.updatedAt),
            };
          })
        );
      }

      if (draftNoticesRes.status === 'fulfilled') {
        setAdminDraftNotices(
          draftNoticesRes.value.docs.map((d) => {
            const data = d.data();
            const rawScope = data.languageScope;
            const languageScope =
              rawScope === 'en' || rawScope === 'mr' || rawScope === 'both' ? rawScope : undefined;
            return {
              id: d.id,
              titleEn: String(data.titleEn || ''),
              titleMr: String(data.titleMr || ''),
              bodyEn: String(data.bodyEn || ''),
              bodyMr: String(data.bodyMr || ''),
              targetClass: Number(data.targetClass ?? 0),
              languageScope,
              publishDate: typeof data.publishDate === 'string' ? data.publishDate : undefined,
              expiryDate: typeof data.expiryDate === 'string' ? data.expiryDate : undefined,
              pinned: Boolean(data.pinned),
              isDraft: true,
              authorId: String(data.authorId || ''),
              createdAtMs: toMillis(data.createdAt),
              updatedAtMs: toMillis(data.updatedAt),
            };
          })
        );
      }

      if (onlineExamsAdminRes.status === 'fulfilled') {
        setAdminOnlineExams(
          onlineExamsAdminRes.value.docs.map((d) =>
            mapOnlineExamDoc(d.id, d.data() as Record<string, unknown>)
          )
        );
      }

      if (onlineAttemptsAdminRes.status === 'fulfilled') {
        setAdminOnlineAttempts(
          onlineAttemptsAdminRes.value.docs.map((d) =>
            mapOnlineAttemptDoc(d.id, d.data() as Record<string, unknown>)
          )
        );
      }

      if (onlineViolationsAdminRes.status === 'fulfilled') {
        setAdminOnlineViolations(
          onlineViolationsAdminRes.value.docs
            .map((d) => {
              const data = d.data();
              const rawClass = Number(data.classLevel);
              return {
                id: d.id,
                attemptId: String(data.attemptId || ''),
                examId: String(data.examId || ''),
                examTitle: String(data.examTitle || ''),
                studentId: String(data.studentId || ''),
                studentName: String(data.studentName || ''),
                studentUserId: typeof data.studentUserId === 'string' ? data.studentUserId : undefined,
                classLevel: (rawClass >= 1 && rawClass <= 12 ? rawClass : 10) as ClassLevel,
                violationNumber: Number(data.violationNumber || 1),
                reason: String(data.reason || ''),
                createdAtMs: toMillis(data.createdAt),
              };
            })
            .sort((a, b) => (b.createdAtMs ?? 0) - (a.createdAtMs ?? 0))
        );
      }

      if (onlineUnlockLogsAdminRes.status === 'fulfilled') {
        setAdminOnlineUnlockLogs(
          onlineUnlockLogsAdminRes.value.docs.map((d) => {
            const data = d.data();
            const rawClass = Number(data.classLevel);
            return {
              id: d.id,
              attemptId: String(data.attemptId || ''),
              examId: String(data.examId || ''),
              examTitle: String(data.examTitle || ''),
              studentId: String(data.studentId || ''),
              studentName: String(data.studentName || ''),
              studentUserId: typeof data.studentUserId === 'string' ? data.studentUserId : undefined,
              classLevel: (rawClass >= 1 && rawClass <= 12 ? rawClass : 10) as ClassLevel,
              violationCountAtLock: Number(data.violationCountAtLock || 0),
              lockReason: String(data.lockReason || ''),
              unlockedByUid: String(data.unlockedByUid || ''),
              unlockedByLabel: String(data.unlockedByLabel || ''),
              adminNote: typeof data.adminNote === 'string' ? data.adminNote : undefined,
              createdAtMs: toMillis(data.createdAt),
            };
          })
        );
      }

      if (onlineResultsAdminRes.status === 'fulfilled') {
        setAdminOnlineResults(
          onlineResultsAdminRes.value.docs.map((d) =>
            mapOnlineResultDoc(d.id, d.data() as Record<string, unknown>)
          )
        );
      }
    }
  }, []);

  useEffect(() => {
    void loadPublicData();
  }, [loadPublicData]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (user) => {
      setCurrentUser(user);
      setAuthReady(true);
      if (user) {
        void loadUserRecords(user);
      } else {
        setStudentProfile(null);
        setIsAdmin(false);
        setStudentAttempts([]);
        setStudentHomework([]);
        setStudentMaterials([]);
        setStudentResults([]);
        setStudentOnlineExams([]);
        setStudentOnlineAttempts([]);
        setStudentOnlineResults([]);
        setAdminStudents([]);
        setAdminAttempts([]);
        setAdminInquiries([]);
        setAdminAttendance([]);
        setAdminHomework([]);
        setAdminExams([]);
        setAdminResults([]);
        setAdminMaterials([]);
        setAdminAccounts([]);
        setAdminDraftNotices([]);
        setAdminOnlineExams([]);
        setAdminOnlineAttempts([]);
        setAdminOnlineViolations([]);
        setAdminOnlineUnlockLogs([]);
        setAdminOnlineResults([]);
        setPortalOpen(false);
      }
    });
    return unsub;
  }, [loadUserRecords]);

  const allChapters = useMemo(
    () => [...CBSE_CHAPTERS, ...customChapters],
    [customChapters]
  );

  const handleSignOut = async () => {
    await signOut(auth);
    setPortalOpen(false);
  };

  const showAdminDashboard = Boolean(
    portalOpen && currentUser && portalView === 'admin' && isAdmin
  );
  const showStudentDashboard = Boolean(
    portalOpen && currentUser && portalView === 'student' && studentProfile && !showAdminDashboard
  );

  return (
    <div className="min-h-screen flex flex-col bg-white text-slate-900">
      <Navbar
        language={language}
        currentUserEmail={
          authReady && currentUser
            ? studentProfile?.userId || currentUser.email || 'signed-in'
            : null
        }
        studentProfile={studentProfile}
        isAdmin={isAdmin}
        onOpenStudentRegister={() => setAuthModalMode('student-register')}
        onOpenStudentLogin={() => setAuthModalMode('student-login')}
        onOpenAdminLogin={() => setAuthModalMode('admin-login')}
        onNavigateSection={() => setPortalOpen(false)}
        onOpenPortal={() => {
          if (isAdmin && portalView !== 'admin') {
            setPortalView('admin');
            setPortalOpen(true);
            window.scrollTo({ top: 0, behavior: 'smooth' });
          } else if (!isAdmin && studentProfile && portalView !== 'student') {
            setPortalView('student');
            setPortalOpen(true);
            window.scrollTo({ top: 0, behavior: 'smooth' });
          } else {
            setPortalOpen((prev) => !prev);
          }
        }}
      />

      <main className="flex-1">
        {showAdminDashboard && currentUser ? (
          <AdminDashboard
            adminUid={currentUser.uid}
            adminEmail={
              currentUser.email?.endsWith(`@${ADMIN_ID_DOMAIN}`)
                ? `Admin ID: ${currentUser.email.split('@')[0]}`
                : currentUser.email || ''
            }
            language={language}
            customChapters={customChapters}
            announcements={announcements}
            draftNotices={adminDraftNotices}
            students={adminStudents}
            attempts={adminAttempts}
            inquiries={adminInquiries}
            attendanceRecords={adminAttendance}
            homeworkList={adminHomework}
            exams={adminExams}
            results={adminResults}
            studyMaterials={adminMaterials}
            adminAccounts={adminAccounts}
            onlineExams={adminOnlineExams}
            onlineAttempts={adminOnlineAttempts}
            onlineViolations={adminOnlineViolations}
            onlineUnlockLogs={adminOnlineUnlockLogs}
            onlineResults={adminOnlineResults}
            onRefreshData={async () => {
              await Promise.all([loadPublicData(), loadUserRecords(currentUser)]);
            }}
            onBackToHome={() => setPortalOpen(false)}
            onSignOut={handleSignOut}
          />
        ) : showStudentDashboard && studentProfile ? (
          <StudentDashboard
            profile={studentProfile}
            language={language}
            chapters={allChapters}
            announcements={announcements}
            attempts={studentAttempts}
            homeworkList={studentHomework}
            studyMaterials={studentMaterials}
            examResults={studentResults}
            onlineExams={studentOnlineExams}
            onlineAttempts={studentOnlineAttempts}
            onlineResults={studentOnlineResults}
            onRefreshExamData={async () => {
              if (currentUser) await loadUserRecords(currentUser);
            }}
            onProfileUpdated={(updated) => {
              const classChanged = updated.classLevel !== studentProfile?.classLevel;
              setStudentProfile(updated);
              setSelectedClass(updated.classLevel);
              setLanguage(updated.language);
              if (classChanged && currentUser) {
                void loadUserRecords(currentUser);
              }
            }}
            onOpenChapter={(chapter, tab) => setActiveChapter({ chapter, tab })}
            onBackToHome={() => setPortalOpen(false)}
            onSignOut={handleSignOut}
          />
        ) : (
          <>
            <HeroSection
              language={language}
              onChangeLanguage={setLanguage}
              onOpenStudentRegister={() => setAuthModalMode('student-register')}
              onOpenStudentLogin={() => setAuthModalMode('student-login')}
              onOpenAdminLogin={() => setAuthModalMode('admin-login')}
            />

            <AboutSection
              language={language}
              onOpenStudentRegister={() => setAuthModalMode('student-register')}
            />

            <CurriculumSection
              language={language}
              selectedClass={selectedClass}
              onSelectClass={setSelectedClass}
              chapters={allChapters}
              announcements={announcements}
              onOpenChapter={(chapter, tab) => setActiveChapter({ chapter, tab })}
            />

            <PhysicsLabSection language={language} />

            <ContactSection
              language={language}
              currentUserUid={currentUser?.uid ?? null}
              currentUserEmail={
                studentProfile?.email ||
                (studentProfile?.userId
                  ? `User ID: ${studentProfile.userId}`
                  : currentUser?.email && !currentUser.email.endsWith('@student.spw.internal')
                    ? currentUser.email
                    : null)
              }
              defaultName={studentProfile?.fullName || currentUser?.displayName || ''}
              onInquirySent={() => {
                if (currentUser && isAdmin) void loadUserRecords(currentUser);
              }}
            />
          </>
        )}
      </main>

      <Footer
        language={language}
        onChangeLanguage={setLanguage}
        onOpenStudentRegister={() => setAuthModalMode('student-register')}
        onOpenStudentLogin={() => setAuthModalMode('student-login')}
        onOpenAdminLogin={() => setAuthModalMode('admin-login')}
        onNavigateSection={() => setPortalOpen(false)}
      />

      {activeChapter && (
        <ChapterModal
          chapter={activeChapter.chapter}
          initialTab={activeChapter.tab}
          language={language}
          currentUserUid={currentUser?.uid ?? null}
          studentProfile={studentProfile}
          onClose={() => setActiveChapter(null)}
          onAttemptSaved={() => {
            if (currentUser) void loadUserRecords(currentUser);
          }}
          onRequireSignIn={() => {
            setActiveChapter(null);
            setAuthModalMode('student-login');
          }}
        />
      )}

      {authModalMode && (
        <AuthModal
          mode={authModalMode}
          language={language}
          defaultClass={selectedClass}
          currentUser={currentUser}
          onChangeMode={setAuthModalMode}
          onClose={() => setAuthModalMode(null)}
          onSuccessStudent={(profile, signedInUser) => {
            setCurrentUser(signedInUser);
            setStudentProfile(profile);
            setSelectedClass(profile.classLevel);
            setLanguage(profile.language);
            setAuthModalMode(null);
            setPortalView('student');
            setPortalOpen(true);
            void loadUserRecords(signedInUser);
            window.scrollTo({ top: 0, behavior: 'smooth' });
          }}
          onSuccessAdmin={(signedInUser) => {
            setCurrentUser(signedInUser);
            setIsAdmin(true);
            setAuthModalMode(null);
            setPortalView('admin');
            setPortalOpen(true);
            void loadUserRecords(signedInUser);
            window.scrollTo({ top: 0, behavior: 'smooth' });
          }}
        />
      )}
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <MainApp />
    </ErrorBoundary>
  );
}
