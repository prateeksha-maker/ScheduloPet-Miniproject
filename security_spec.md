# ScheduloPet Security Specification

## 1. Data Invariants
1. **Strict Ownership**: Every document in `users`, `timetables`, `habits`, `habitRecords`, `events`, and `companions` is strictly private to the owning authenticated user (`request.auth.uid == data.userId` or `userId == request.auth.uid`) with `email_verified == true`.
2. **PII Isolation**: User profiles (`users/{userId}`) contain email addresses and disallow collection-wide `list` queries and cross-user `get` reads; `companions/{userId}` similarly disallows collection-wide `list` queries.
3. **Referential Integrity**: A `habitRecord` cannot be created unless the referenced `habitId` exists in `/habits/{habitId}` and belongs to `request.auth.uid`.
4. **Immutability**: Ownership (`uid`, `userId`, `habitId`) and creation timestamps (`createdAt`) are immutable after creation.
5. **Temporal Integrity**: All `createdAt` and `updatedAt` fields must equal `request.time` (server timestamps).
6. **Payload Bounds**: All string fields have strict `.size()` and regex bounds; numeric companion bounds (`hunger` 0–100, `xp` 0–1,000,000, `alertLeadMinutes` in `[5, 10, 15]`) and bounded array limits (`attendedClassKeys.size() <= 20`) are strictly enforced; shadow/unknown fields are rejected via `keys().hasOnly(...)` on create and `affectedKeys().hasOnly(...)` on update.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unverified Email Spoof**: Write to `/timetables/t1` with `request.auth.token.email_verified == false` -> `PERMISSION_DENIED`.
2. **Identity Spoofing on Create**: User A creates `/habits/h1` with `userId: "userB"` -> `PERMISSION_DENIED`.
3. **Cross-User Read**: User A reads `/events/e_userB` -> `PERMISSION_DENIED`.
4. **Cross-User List Scraping**: User A lists `/timetables` without `where('userId', '==', uid)` -> `PERMISSION_DENIED`.
5. **Users Collection Enumeration**: User A attempts `list` on `/users` -> `PERMISSION_DENIED`.
6. **Shadow Field Injection on Create**: User A creates `/events/e1` with an extra field `isAdmin: true` -> `PERMISSION_DENIED`.
7. **Shadow Field Injection on Update**: User A updates `/habits/h1` adding `priorityScore: 999` -> `PERMISSION_DENIED`.
8. **Orphaned Habit Record**: User A creates `/habitRecords/r1` referencing nonexistent `habitId: "missing"` -> `PERMISSION_DENIED`.
9. **Cross-Tenant Habit Record Hijack**: User A creates `/habitRecords/r1` referencing User B's `habitId` -> `PERMISSION_DENIED`.
10. **Immortal Field Tampering**: User A updates `/timetables/t1` changing `userId` or `createdAt` -> `PERMISSION_DENIED`.
11. **Client Timestamp Forgery**: User A creates `/events/e1` with forged `createdAt` != `request.time` -> `PERMISSION_DENIED`.
12. **Resource Poisoning / Path ID Overflow**: User A writes `/habits/<200-char-invalid-id>` or `subject` > 120 chars -> `PERMISSION_DENIED`.
