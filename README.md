# TrustLedger — Role-Based Identity & Audit Log Middleware Engine

![TypeScript](https://img.shields.io/badge/TypeScript-5.7-blue)
![Node.js](https://img.shields.io/badge/Node.js-20%2B-green)
![License](https://img.shields.io/badge/License-Apache--2.0-blue)

**TrustLedger** is a modular TypeScript security engineering platform for multi-tenant services. It combines authenticated identity integration (HS256 JWT & API keys), hybrid RBAC + ABAC policy evaluation, privacy-aware PII/secret masking, atomic SHA-256 tamper-evident audit hash chaining with PostgreSQL persistence, OpenAPI 3.1 documentation, and a local Desktop Control Center.

> **Scope Notice:** TrustLedger is a security engineering platform and reference implementation. Hash chaining provides cryptographic **tamper evidence**, not absolute physical immutability against a privileged database administrator who controls the entire storage boundary—always pair hash chains with external signed checkpoints (`CheckpointManager`) in WORM storage. Integration of this library does not by itself certify an application for SOC 2, ISO 27001, or HIPAA.

## Key Capabilities

- **Identity & Auth Boundaries**: Fail-closed `identityMiddleware` with built-in constant-time `createJwtIdentityAdapter` (strict HS256 JWT verification rejecting `alg: none` and expired tokens) and `createApiKeyIdentityAdapter`, header sanitization against CRLF injection, and hard production blocks on demo identity flags.
- **Hybrid RBAC & ABAC**: Role inheritance with cycle prevention, explicit `!` deny semantics, tenant-bound role resolution, prototype-safe ABAC path evaluation, ReDoS-guarded regex matching, real IPv4 CIDR matching (`192.168.1.0/24`), time windows, and bounded LRU decision caching.
- **Tamper-Evident Audit Chains**: RFC-8785-style canonical JSON serialization, atomic per-tenant chain updates (`pg_advisory_xact_lock` + `FOR UPDATE` + monotonic `sequence_number`), tail-truncation & full-wipe detection, and HMAC-SHA256 signed checkpoints.
- **Privacy-Aware Masking**: Recursive redaction of secrets, DB connection string passwords, bearer tokens, JWTs, SSNs, credit card PANs (preserving last 4), deterministic HMAC pseudonymization, and fail-closed redaction on errors.
- **Backend & Desktop Control Center**: Express reference API with OpenAPI 3.1 (`/openapi.json`, `/docs`), pagination/filtering, tenant/role/policy/checkpoint endpoints, and an XSS-safe local Desktop Dashboard (`desktop-app`).

## Architecture

```text
Incoming Request
  -> Security Headers & Sanitized Request/Correlation IDs
  -> Identity Adapter (HS256 JWT / API Key / Fail-Closed Anonymous)
  -> Hybrid Authorization Engine (Tenant Isolation + RBAC + ABAC)
  -> Validated Endpoint Handler
  -> DataMasker (Redact / PAN Last-4 / HMAC Pseudonymize)
  -> Canonical JSON (RFC-8785) + SHA-256 Chain Link
  -> Atomic Per-Tenant Lock (Memory Mutex or PostgreSQL Advisory Lock + Sequence)
  -> AuditChainVerifier + Signed Checkpoints + Desktop Control Center
```

See [Architecture Overview](docs/architecture.md), [Threat Model](docs/threat-model.md), [Policy Specification](docs/policy-specification.md), [API Examples](docs/api-examples.md), [Deployment Guide](docs/deployment.md), and [Demo Guide](docs/demo-guide.md).

## Quick Start

Requirements: Node.js 20+ and npm (PostgreSQL 16+ optional for persistent storage).

```bash
npm ci
npm run typecheck
npm run build
npm test
npm run tamper-test
```

Run the Express reference API (with OpenAPI docs at `http://localhost:3000/docs`):

```bash
JWT_SECRET=dev-only-jwt-secret-at-least-32-chars npm run start:example
```

Run the Desktop Control Center (`http://127.0.0.1:4200`):

```bash
npx tsx desktop-app/src/server.ts
```

> **Never enable `ALLOW_INSECURE_DEMO_IDENTITY=true` in production.** The Express server throws a `ConfigurationError` and refuses to start if demo identity headers are enabled when `NODE_ENV=production`.

## PostgreSQL & Docker

```bash
cp .env.example .env
# Edit .env with strong credentials and secrets
docker compose up --build -d
```

To run the live PostgreSQL persistence & concurrency test suite locally:

```bash
DATABASE_URL=postgresql://postgres:your_password@localhost:5432/role_audit_db npm test
```

## Project Layout

```text
packages/core/        Types, canonicalJson, SHA-256/JWT crypto, StructuredLogger, validators
packages/rbac/        RBAC engine, role inheritance, explicit deny, tenant role bindings
packages/abac/        ABAC engine, CIDR/regex/timeWindow operators, AuthorizationEngine
packages/masking/     DataMasker for PII/secrets redaction and HMAC pseudonymization
packages/audit/       AuditChainEngine, AuditChainVerifier, CheckpointManager, Express middleware
packages/postgres/    PostgresAuditStore with tracked migrations and atomic chain locking
desktop-app/          Local security dashboard & tamper lab UI + HTTP server
examples/             Express reference app with OpenAPI 3.1 specification and /docs
cli/                  CLI for verify, tamper-test, and benchmark commands
migrations/           PostgreSQL SQL migrations (001 through 004)
tests/                Unit, security regression, API, desktop, concurrency & PG test suites
docs/                 Architecture, threat model, policy spec, API examples, deployment, demo guide
```

## License

Apache-2.0. See [LICENSE](LICENSE).
