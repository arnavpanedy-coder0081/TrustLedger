# Threat Model & Security Analysis

This document outlines TrustLedger's trust boundaries, threat actors, implemented mitigations, and explicit limitations.

## Trust Boundaries

1. **Untrusted Network / Caller Boundary**: HTTP headers (`x-user-*`, `x-tenant-*`, `x-request-id`), query parameters, and JSON payloads are untrusted until verified by a trusted identity adapter and validated against strict schemas.
2. **Application & Policy Engine Boundary**: `identityMiddleware`, `authorize`, `RbacEngine`, `AbacEngine`, and `AuthorizationEngine` execute inside the service process.
3. **Database Storage Boundary**: PostgreSQL stores `audit_events`, `audit_chain_heads`, `audit_checkpoints`, and control-plane metadata. Privileged DBAs or host-level root users sit *inside* the storage boundary unless external WORM checkpointing is configured.

## Threat Analysis & Mitigations

### 1. Identity Spoofing & Authentication Bypass
- **Threat**: Callers forge `x-user-id`, `x-user-roles`, or `x-tenant-id` headers, send `alg: none` JWTs, or use expired/tampered bearer tokens.
- **Mitigation**:
  - `identityMiddleware` fails closed to `anonymous` with zero roles unless a trusted resolver is configured.
  - `createJwtIdentityAdapter` strictly enforces `alg === 'HS256'`, checks `exp`, `nbf`, `iss`, `aud`, and verifies signatures using `crypto.timingSafeEqual`.
  - `createApiKeyIdentityAdapter` compares API keys in constant time.
  - `allowInsecureDemoIdentity` is hard-blocked (`ConfigurationError`) whenever `NODE_ENV=production`.

### 2. Privilege Escalation, Permission Confusion & Cross-Tenant Access
- **Threat**: A principal with `invoice:read` attempts to access `patient` resources, a principal token from `tenant-a` accesses `tenant-b`, or a suspended/pending tenant continues issuing requests.
- **Mitigation**:
  - `AuthorizationEngine` enforces tenant boundary checks on both `resource.tenantId` and `subject.tenantId`, and rejects `suspended` and `pending` tenants.
  - `RbacEngine` isolates `principal.roles` to matching `principal.tenantId` and evaluates resource matching strictly against the target resource rather than conflating mismatched `action` prefixes.
  - Explicit `DENY` in either RBAC or ABAC overrides any `ALLOW` rules.

### 3. Policy Engine Abuse (Prototype Traversal, ReDoS, Cache Exhaustion)
- **Threat**: Crafted policy conditions traverse `__proto__`/`constructor`/`prototype`, trigger catastrophic regex backtracking (ReDoS), or flood the ABAC cache via unique `correlationId` values.
- **Mitigation**:
  - `resolvePath` rejects `__proto__`, `constructor`, and `prototype`, and checks `Object.prototype.hasOwnProperty`.
  - `isSafeRegexPattern` bounds regex/input lengths and blocks nested quantifiers.
  - `AbacEngine` excludes transient `requestId`/`correlationId` from cache keys and caps cache size with LRU eviction.

### 4. Concurrent Multi-Process Chain Forking & Ordering Ambiguity
- **Threat**: Multiple service instances concurrently writing to the same tenant's audit chain read stale `last_hash` values or collide on millisecond timestamps.
- **Mitigation**:
  - `PostgresAuditStore.appendEventAtomic` executes `pg_advisory_xact_lock(hashtextextended(tenant_id, 0))`, `SELECT ... FOR UPDATE` on `audit_chain_heads`, `computeEventHash`, `INSERT`, and chain-head update inside one serialized transaction.
  - Monotonic per-tenant `sequence_number` guarantees deterministic replay ordering.

### 5. Audit Log Tampering (Modification, Middle/Tail Deletion, Insertion, Reordering)
- **Threat**: Attackers modify payloads/decisions, delete intermediate records, truncate the tail of the stream, wipe a tenant's events, insert rogue entries, or reorder rows.
- **Mitigation**:
  - Each event computes `SHA256(canonical_json(event_without_hash_fields) + "|" + previous_hash)`.
  - `AuditChainVerifier` checks genesis, predecessor linkage, recalculated SHA-256 hashes, `audit_chain_heads.event_count` / `last_hash` (catching tail deletion and total wipes), and anchored `audit_checkpoints`.

### 6. Privileged DBA Full-Chain Rewrite (Explicit Limitation)
- **Limitation**: Hash chaining provides **tamper evidence**, *not* absolute physical immutability. An attacker with full write access to PostgreSQL who rewrites historical rows *and* recomputes `audit_events` hashes and `audit_chain_heads` could produce an internally consistent database-only chain.
- **Mitigation**: Enable `CheckpointManager` with a strong `CHECKPOINT_SIGNING_SECRET` (`HMAC-SHA256`) and replicate checkpoints/logs to independently controlled Write-Once-Read-Many (WORM) storage (e.g., S3 Object Lock, GCS Bucket Lock, or an external append-only log sink).

### 7. Sensitive Data & Secret Leakage
- **Threat**: Passwords, JWTs, API keys, credit cards, SSNs, or `DATABASE_URL` credentials leak into audit payloads, application logs, or 403 error responses.
- **Mitigation**:
  - `DataMasker` scrubs sensitive keys, emails, PANs (preserving last 4 digits), SSNs, JWTs, Bearer tokens, secret prefixes, query params, and DB URL passwords before persistence, failing closed on unhandled errors.
  - `StructuredLogger` automatically redacts DB passwords and sensitive keys.
  - Production mode rejects missing/default `MASKING_PSEUDONYMIZATION_KEY` and `CHECKPOINT_SIGNING_SECRET`, and suppresses internal policy traces in `403` responses by default.

### 8. Desktop Console XSS, CSRF & DoS
- **Threat**: Untrusted audit event strings execute HTML/JS in the operator's browser, external sites hit localhost APIs via wildcard CORS, or large request bodies exhaust memory.
- **Mitigation**:
  - `ui.html` escapes all rendered strings (`escapeHtml`) and avoids raw HTML injection.
  - `desktop-app/src/server.ts` enforces Content-Security-Policy, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, removes `Access-Control-Allow-Origin: *`, and caps request bodies at 256 KB.
