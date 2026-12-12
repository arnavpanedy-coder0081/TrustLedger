# TrustLedger Architecture Overview

**TrustLedger** (`role-audit-engine`) is a modular TypeScript security engineering platform combining multi-tenant RBAC/ABAC authorization, privacy-aware PII/secret masking, atomic SHA-256 tamper-evident audit hash chaining, PostgreSQL persistence, and an operator control center.

## System Architecture

```mermaid
flowchart TD
    Req[Incoming Client Request] --> SecHdr[Security Headers & Header Sanitization]
    SecHdr --> ID[1. Identity Adapter: HS256 JWT / API Key / Fail-Closed Anonymous]
    ID -->|401 on Invalid Credentials| Return401[Return 401 Unauthorized]
    ID -->|Principal + Tenant Context| Authz[2. Hybrid Authorization Engine]

    Authz -->|Tenant Isolation + Status + RBAC + ABAC| Decision{Allowed?}
    Decision -->|DENY| DenyAudit[Audit Interceptor: Log DENY + Masked Context]
    DenyAudit --> Return403[Return 403 Forbidden]

    Decision -->|ALLOW| AppEndpoint[3. Validated Application Handler]
    AppEndpoint --> Audit[4. Audit Interceptor Middleware]

    Audit --> Mask[5. DataMasker: Redact / PAN Last-4 / HMAC Pseudonymize]
    Mask --> Canon[6. Canonical JSON RFC-8785]
    Canon --> AtomicLock[7. Atomic Per-Tenant Lock & Sequence]
    AtomicLock -->|Memory Mutex or PG 64-bit Advisory Lock + FOR UPDATE| Store[(8. Memory or PostgreSQL Store)]
    Store --> CP[CheckpointManager: HMAC-SHA256 Anchors]

    subgraph Verification & Control Plane
        Verifier[AuditChainVerifier: Chain + Head + Checkpoint Cross-Check] -.-> Store
        Dashboard[Desktop Control Center & OpenAPI /docs] -.-> Authz
        Dashboard -.-> Verifier
    end
```

## Atomic Hash-Chaining Sequence (Multi-Process Safe)

```mermaid
sequenceDiagram
    participant App as Express / Service Worker
    participant Engine as AuditChainEngine
    participant Masker as DataMasker
    participant PG as PostgresAuditStore

    App->>Engine: log(AuditEventInput)
    Engine->>Engine: Validate required fields
    Engine->>Masker: mask(payload) [fail-closed]
    Masker-->>Engine: masked_payload
    Engine->>PG: appendEventAtomic(tenantId, buildEvent)
    PG->>PG: BEGIN
    PG->>PG: pg_advisory_xact_lock(hashtextextended(tenantId, 0))
    PG->>PG: SELECT last_hash, event_count FROM audit_chain_heads FOR UPDATE
    PG->>PG: buildEvent(previousHash, sequenceNumber) -> SHA-256
    PG->>PG: INSERT INTO audit_events (..., sequence_number)
    PG->>PG: UPSERT audit_chain_heads
    PG->>PG: COMMIT
    PG-->>Engine: Persisted AuditEvent
```

## Workspace Modules

| Package | Responsibility |
|---|---|
| `@role-audit/core` | Domain types, RFC-8785 `canonicalJson`, SHA-256 / HMAC-SHA256 / HS256 JWT crypto, `StructuredLogger`, input validators, `MetricsCollector`, domain errors. |
| `@role-audit/rbac` | Role registry, inheritance resolution with cycle detection, explicit `!` deny rules, tenant-scoped role bindings, principal tenant boundary check. |
| `@role-audit/abac` | Prototype-safe attribute path resolution, ReDoS-guarded regex matching, IPv4 CIDR matching, time-window rules, bounded LRU decision cache, and hybrid `AuthorizationEngine`. |
| `@role-audit/masking` | Recursive key & regex scrubbing (passwords, bearer tokens, JWTs, API keys, DB URLs, SSNs, credit cards), HMAC pseudonymization, DAG support, and fail-closed redaction. |
| `@role-audit/audit` | `AuditChainEngine`, `AuditChainVerifier` (link, tail-count, head-hash, and checkpoint checks), `CheckpointManager`, `MemoryAuditStore`, and Express middlewares. |
| `@role-audit/postgres` | `PostgresAuditStore` with tracked migrations (`schema_migrations`), atomic per-tenant chain transactions, `sequence_number` ordering, pagination/search, and tenant persistence. |
| `desktop-app` | Local HTTP control center (`ui.html`) for Security Dashboard, Audit Explorer, Users & Roles, ABAC Policies, Tenants, Integrity & Tamper Lab, Sandbox, and Benchmarks. |
| `examples/express-reference-app` | Reference Express API demonstrating JWT auth, validation, RBAC/ABAC, masking, OpenAPI 3.1 (`/openapi.json`, `/docs`), and control-plane endpoints. |
| `cli` | `verify`, `tamper-test`, and `benchmark` CLI commands. |
