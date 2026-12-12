# ContinuityChain Firestore Security Specification

## 1. Data Invariants
1. Every document under `/users/{userId}` contains private operator metadata (`email`, `uid`) and MUST be readable and writable only by `request.auth.uid == userId` with `request.auth.token.email_verified == true`.
2. Every manifest under `/users/{userId}/manifests/{assetId}` MUST reference an existing parent `/users/{userId}` document, bind `ownerId == request.auth.uid`, enforce immutable `assetId`, `ownerId`, and `createdAt`, validate SHA-256 hex length (`64`), and enforce `updatedAt == request.time`.
3. Every transparency entry under `/users/{userId}/transparency/{entryId}` MUST be strictly append-only (no client `update` or `delete` allowed), enforce `ownerId == request.auth.uid`, and validate 64-char hex hashes (`manifestSha256`, `entryHash`).
4. All collection `list` operations MUST evaluate `resource.data.ownerId == request.auth.uid` (never blanket `isSignedIn()`).
5. All document IDs (`userId`, `assetId`, `entryId`) MUST pass `isValidId()` (`<= 128` chars, `^[a-zA-Z0-9_-]+$`).

## 2. "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated read/write**: `auth = null` attempting `get /users/u1/manifests/CC-ASSET-1` -> `PERMISSION_DENIED`.
2. **Unverified email**: `auth.token.email_verified = false` attempting `create /users/u1` -> `PERMISSION_DENIED`.
3. **Cross-user PII read**: `u2` attempting `get /users/u1` -> `PERMISSION_DENIED`.
4. **Identity spoofing on create**: `u2` creating `/users/u2/manifests/CC-ASSET-1` with `ownerId: "u1"` -> `PERMISSION_DENIED`.
5. **Shadow / ghost field injection**: `u1` creating manifest with extra key `isAdmin: true` -> `PERMISSION_DENIED` (`hasOnly` rejects).
6. **Oversized ID poisoning**: `u1` writing `/users/u1/manifests/${'A'.repeat(300)}` -> `PERMISSION_DENIED`.
7. **Invalid SHA-256 hash format**: `u1` creating manifest with `assetHash: "not-sha256"` -> `PERMISSION_DENIED`.
8. **Client-forged timestamp**: `u1` creating manifest with `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time` -> `PERMISSION_DENIED`.
9. **Immutable ownerId hijack on update**: `u1` updating manifest changing `ownerId` -> `PERMISSION_DENIED`.
10. **Disputed terminal state lock bypass**: `u1` updating manifest after `rightsStatus == "disputed"` -> `PERMISSION_DENIED`.
11. **Transparency log rewrite/delete**: `u1` attempting `update` or `delete` on `/users/u1/transparency/entry-0` -> `PERMISSION_DENIED`.
12. **Unbounded array / type poisoning**: `u1` creating manifest with 25 `parentAssets` entries -> `PERMISSION_DENIED`.
