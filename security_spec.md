# Security Specification — SAMARTH PHYSICS WALLAH

## 1. Data Invariants
1. **Identity & Role Integrity**: Users may only register `/users/{userId}` with `role == 'student'` and `uid == request.auth.uid`. Self-promotion to `'admin'` is impossible.
2. **PII Isolation**: `/users/{userId}` contains `email` and `fullName`. Only the owning user (`request.auth.uid == userId`) or a verified admin (`isAdmin()`) may read or list `/users`.
3. **Verified Email Gate**: All authenticated writes require `request.auth.token.email_verified == true`.
4. **Immutable Ownership & Timestamps**: `uid`, `studentId`, `authorId`, and `createdAt` cannot be modified after creation; `createdAt == request.time` on create and `updatedAt == request.time` on update.
5. **Curriculum Integrity**: Only verified admins (`exists(/databases/$(database)/documents/admins/$(request.auth.uid))` or verified bootstrapped admin `phadsayas813@gmail.com`) can write to `/chapters`, `/announcements`, or `/admins`.
6. **Student Quiz Attempts**: Students can create `/quizAttempts/{attemptId}` only with `studentId == request.auth.uid`, bounded numeric scores (`0..100`), and may never tamper with past scores.

## 2. Dirty Dozen Adversarial Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated User Profile Write**: `{ uid: "u1", role: "student" }` without auth -> Denied.
2. **Self-Assigned Admin Role**: Signed-in student writes `/users/{uid}` with `{ role: "admin" }` -> Denied (`role == 'student'` required).
3. **Cross-User Profile Read (PII Leak)**: Student A reads `/users/{studentB}` -> Denied.
4. **Blanket User List Scrape**: Student A runs `getDocs(collection(db, 'users'))` -> Denied (`allow list` requires `resource.data.uid == request.auth.uid || isAdmin()`).
5. **Shadow Field Injection on Profile**: Student writes `/users/{uid}` with extra field `isAdmin: true` -> Denied (`hasOnly` enforced).
6. **Email Spoofing Without Verification**: Auth token with `email == 'phadsayas813@gmail.com'` and `email_verified: false` attempts admin write -> Denied.
7. **ID Poisoning**: Document ID > 128 chars or containing `../` or `$` -> Denied (`isValidId` enforced).
8. **Student Publishing Chapter**: Non-admin student attempts `create` on `/chapters/ch1` -> Denied (`isAdmin()` required).
9. **Forcing Fake Timestamp**: Client sends `createdAt: Timestamp(2020-01-01)` -> Denied (`createdAt == request.time`).
10. **Quiz Score Tampering (Update)**: Student updates existing `/quizAttempts/{id}` to change `score: 100` -> Denied (only admin can update/delete attempts).
11. **Impersonated Quiz Attempt**: Student A submits `/quizAttempts/{id}` with `studentId: "studentB"` -> Denied (`studentId == request.auth.uid`).
12. **Out-of-Bounds Class Level / Payload Bloat**: Profile or chapter with `classLevel: 99` or 50KB `titleEn` -> Denied (`classLevel >= 1 && classLevel <= 12` and `.size()` limits enforced).
