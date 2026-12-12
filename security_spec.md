# OmniMind AI Studio — Security Specification & Dirty Dozen Payloads

## Data Invariants
1. **Owner-Only Profile & PII Isolation**: A user can only read or create their own `/users/{userId}` document with `role == 'user'` and `planTier == 'starter'`. Self-escalation to `admin` or `pro`/`enterprise` is strictly rejected.
2. **Verified Email Gate**: All authenticated reads and writes require `request.auth.token.email_verified == true`.
3. **Immutable Ownership & Timestamps**: `userId`/`uid` and `createdAt` cannot be modified after creation, and `createdAt`/`updatedAt` must equal `request.time`.
4. **Master Gate on Subcollections**: Messages under `/conversations/{conversationId}/messages/{messageId}` must verify that the parent conversation exists and belongs to `request.auth.uid`.
5. **Terminal Revocation Lock**: Once an API key in `/apiKeys/{keyId}` reaches `status == 'revoked'`, non-admins cannot reactivate it.
6. **Strict Field Allowlists & Volumetric Bounds**: Shadow fields (`hasOnly`), oversized strings, invalid IDs, and type mismatches are rejected.

## The "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Self-Role Escalation**: `POST /users/{uid}` with `{ role: "admin", planTier: "starter", ... }` as non-owner/non-bootstrap user.
2. **Self-Plan Escalation**: `PATCH /users/{uid}` changing `planTier` from `"starter"` to `"enterprise"` as standard user.
3. **Shadow Ghost Field**: `POST /conversations/{id}` with extra field `{ isFeatured: true, ... }`.
4. **Email Spoofing**: Request with matching admin email where `request.auth.token.email_verified == false`.
5. **Cross-User PII Read**: Authenticated User B attempting `get /users/{userA_uid}`.
6. **Unfiltered List Scraping**: Authenticated User B listing `/conversations` without matching `userId == userB`.
7. **Orphaned Subcollection Write**: Creating `/conversations/nonexistent/messages/m1` when parent conversation does not exist.
8. **Cross-Tenant Message Injection**: User B creating a message inside User A's `/conversations/{convA}/messages/{m1}`.
9. **Path ID Poisoning**: Document ID containing invalid characters or > 128 chars (e.g., `../../etc/passwd`).
10. **Client Timestamp Forgery**: Creating a conversation with `createdAt` backdated to 2020 instead of `request.time`.
11. **Terminal State Reversal**: User attempting to change a revoked API key (`status: 'revoked'`) back to `status: 'active'`.
12. **Usage Log Tampering**: User attempting to `update` or `delete` an existing `/usageLogs/{logId}` entry.
