# Installation & Deployment Guide

## Prerequisites

- **Node.js**: 20.x or 22.x LTS
- **npm**: 10+
- **PostgreSQL**: 16+ (required for durable persistence; optional for in-memory testing/desktop exploration)
- **Docker & Docker Compose** (optional, for containerized deployment)

## Local Installation

```bash
npm ci
npm run typecheck
npm run build
npm test
```

## Environment Variables

Copy `.env.example` to `.env` and populate strong, unique secrets before starting in production:

| Variable | Required in Production | Description |
|---|---|---|
| `NODE_ENV` | Yes (`production`) | Disables demo identity bypasses, enforces secret strength, and hides internal policy traces from 403 responses. |
| `PORT` | No (default `3000`) | HTTP listen port for the reference server (`4200` for desktop app). |
| `DATABASE_URL` | Yes (with Postgres) | PostgreSQL connection URI. Never log or commit credentials. |
| `JWT_SECRET` | Yes (with JWT auth) | Minimum 16-character secret for HS256 Bearer JWT verification. |
| `CHECKPOINT_SIGNING_SECRET` | Yes | Minimum 16-character HMAC-SHA256 key for signing audit checkpoints. |
| `MASKING_PSEUDONYMIZATION_KEY` | Yes (when pseudonymizing) | Minimum 16-character HMAC key for deterministic PII pseudonymization. |
| `LOG_LEVEL` | No (default `info`) | Structured JSON logger level (`debug`, `info`, `warn`, `error`, `silent`). |
| `ALLOW_INSECURE_DEMO_IDENTITY` | **Forbidden** (`false`) | Must remain unset/`false` in production; throws `ConfigurationError` if `true` when `NODE_ENV=production`. |

## Database Migrations

SQL migrations live in `migrations/`:
- `001_create_audit_tables.sql` — `audit_chain_heads`, `audit_events`, `audit_checkpoints`, `verification_runs`
- `002_create_rbac_abac_tables.sql` — `roles`, `permissions`, `role_bindings`, `policies`, `masking_rules`
- `003_create_indexes_and_partitioning.sql` — `v_audit_chain_summary` view and partitioning guidance
- `004_sequence_tenants_and_migrations.sql` — `schema_migrations`, `tenants`, monotonic `sequence_number`, checkpoint `signature_algorithm`

Calling `await pgStore.runMigrations()` applies tracked migrations idempotently inside a transaction.

## Docker Deployment

```bash
# Set strong secrets in your shell or .env file first
cp .env.example .env
# Edit .env with strong generated secrets

docker compose up --build -d
docker compose ps
```

The `Dockerfile` uses a multi-stage build, compiles TypeScript (`npm run typecheck && npm run build`), runs as a non-root `trustledger` user, and exposes a `/health` `HEALTHCHECK`.

## Production Hardening Checklist

1. Terminate TLS (HTTPS) at a reverse proxy or load balancer in front of TrustLedger.
2. Replicate signed `audit_checkpoints` to external WORM storage (e.g., S3 Object Lock) on a schedule.
3. Restrict the application PostgreSQL role so it cannot `UPDATE` or `DELETE` rows in `audit_events`.
4. Ensure `NODE_ENV=production` and rotate `JWT_SECRET`, `CHECKPOINT_SIGNING_SECRET`, and `MASKING_PSEUDONYMIZATION_KEY` via a secret manager.
