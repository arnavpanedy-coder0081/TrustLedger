# TrustLedger Demo & Control Center Guide

## Running the Desktop Control Center

Start the standalone desktop console without auto-opening a browser (or omit `NO_BROWSER=true` on Windows to open automatically):

```bash
npx tsx desktop-app/src/server.ts
```

Then open `http://127.0.0.1:4200` in your browser.

To build the standalone Windows executable (`role-audit-engine.exe` / `TrustLedger.exe`):

```bash
npm run build:exe
```

## Interactive Walkthrough

1. **Security Dashboard**
   - Displays tenant KPIs: total audit events, ALLOW vs. DENY decision ratio, chain integrity badge, active tenants, registered principals, policies, roles, and recent verification runs.
   - Use the top-right **Tenant** dropdown to switch active tenants across all views.

2. **Audit Explorer**
   - Filter events by full-text search, `ALLOW`/`DENY` decision, action, or principal ID.
   - Step through paginated results and inspect masked payloads (`creditCard` last-4 masking, `[PSEUDO:...]` email hashes) alongside `PREV HASH` and `EVENT HASH`.

3. **Users & Roles**
   - Assign or revoke tenant-scoped role bindings for principals.
   - Register custom roles with inheritance and explicit `!resource:action` deny rules.

4. **ABAC Policies**
   - Inspect priority-ordered policies, toggle `Enable`/`Disable`, delete custom rules, or create new ABAC policies with JSON conditions (e.g., `cidrMatches`, `equals`, `timeWindow`).

5. **Tenants**
   - Register new tenants (`active`, `pending`, `suspended`) and test fail-closed enforcement by suspending a tenant and evaluating a request in the Policy Sandbox.

6. **Integrity & Tamper Lab**
   - Create HMAC-SHA256 signed checkpoints and verify checkpoint signatures.
   - Inject simulated tampering attacks (**Modify Payload**, **Delete Middle Event**, **Truncate Tail Event**, **Inject Rogue Event**, **Reorder Events**) and observe `AuditChainVerifier` pinpoint the exact broken link or `COUNT_MISMATCH`.
   - Click **Reset / Restore Clean Baseline** to restore a valid seeded state.

7. **Policy Sandbox, Data Masker & Benchmark**
   - Simulate RBAC + ABAC decisions with live clearance/department/tenant checks and see every decision appended to the SHA-256 chain.
   - Test fail-closed PII/secret masking and run 100 / 500 / 1,000 events/sec throughput benchmarks.
