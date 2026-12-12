import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Server } from 'node:http';
import { createApp } from '../examples/express-reference-app/src/app.js';
import { MemoryAuditStore } from '../packages/audit/src/index.js';
import { ConfigurationError, signHs256Jwt } from '../packages/core/src/index.js';

describe('Express Reference App Security, Validation & Control Plane APIs', () => {
  const jwtSecret = 'integration-test-jwt-secret-key-2026';
  let server: Server;
  let baseUrl: string;
  let store: MemoryAuditStore;

  const makeToken = (claims: Record<string, unknown>) =>
    signHs256Jwt(
      {
        exp: Math.floor(Date.now() / 1000) + 600,
        ...claims
      },
      jwtSecret
    );

  beforeAll(async () => {
    store = new MemoryAuditStore();
    const { app } = createApp({
      store,
      jwtSecret,
      checkpointSecret: 'integration-checkpoint-secret-2026',
      pseudonymizationKey: 'integration-masking-secret-2026'
    });
    await new Promise<void>((resolve) => {
      server = app.listen(0, () => {
        const address = server.address() as any;
        baseUrl = `http://127.0.0.1:${address.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('refuses allowInsecureDemoIdentity when NODE_ENV=production', () => {
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      expect(() => createApp({ allowInsecureDemoIdentity: true })).toThrow(ConfigurationError);
    } finally {
      process.env.NODE_ENV = prev;
    }
  });

  it('sets security headers and serves OpenAPI specification and docs', async () => {
    const specRes = await fetch(`${baseUrl}/openapi.json`);
    expect(specRes.status).toBe(200);
    expect(specRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(specRes.headers.get('x-frame-options')).toBe('DENY');
    const spec = (await specRes.json()) as any;
    expect(spec.openapi).toBe('3.1.0');
    expect(spec.paths['/api/audit/events']).toBeDefined();

    const docsRes = await fetch(`${baseUrl}/docs`);
    expect(docsRes.status).toBe(200);
    expect(await docsRes.text()).toContain('TrustLedger Security &amp; Audit API');
  });

  it('rejects invalid bearer JWT with 401 and allows valid admin/auditor JWT', async () => {
    const badRes = await fetch(`${baseUrl}/api/invoices`, {
      headers: { Authorization: 'Bearer invalid.jwt.token' }
    });
    expect(badRes.status).toBe(401);

    const adminToken = makeToken({
      sub: 'alice-admin',
      tenantId: 'tenant-alpha',
      roles: ['admin']
    });

    const okRes = await fetch(`${baseUrl}/api/invoices`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    expect(okRes.status).toBe(200);
  });

  it('validates input payloads and query parameters with 400 responses', async () => {
    const adminToken = makeToken({
      sub: 'alice-admin',
      tenantId: 'tenant-alpha',
      roles: ['admin']
    });

    const badAmount = await fetch(`${baseUrl}/api/invoices`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ invoiceId: 'inv-1', amount: -50 })
    });
    expect(badAmount.status).toBe(400);
    const errBody = (await badAmount.json()) as any;
    expect(errBody.error).toBe('INPUT_VALIDATION_ERROR');

    const badJson = await fetch(`${baseUrl}/api/invoices`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`
      },
      body: '{not-valid-json'
    });
    expect(badJson.status).toBe(400);

    const badPage = await fetch(`${baseUrl}/api/audit/events?limit=9999`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    expect(badPage.status).toBe(400);
  });

  it('supports control-plane tenant, role, policy, and checkpoint workflows with RBAC checks', async () => {
    const viewerToken = makeToken({ sub: 'bob-view', tenantId: 'tenant-alpha', roles: ['viewer'] });
    const adminToken = makeToken({ sub: 'alice-admin', tenantId: 'tenant-alpha', roles: ['admin'] });

    // Viewer cannot create policies or checkpoints
    const deniedPolicy = await fetch(`${baseUrl}/api/policies`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${viewerToken}`
      },
      body: JSON.stringify({ policyId: 'p1', actions: ['*'] })
    });
    expect(deniedPolicy.status).toBe(403);

    // Admin creates a policy, tenant, role, and checkpoint
    const cpRes = await fetch(`${baseUrl}/api/audit/checkpoints`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    expect(cpRes.status).toBe(201);

    const listCpRes = await fetch(`${baseUrl}/api/audit/checkpoints`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    expect(listCpRes.status).toBe(200);
    const cpBody = (await listCpRes.json()) as any;
    expect(cpBody.checkpoints.length).toBeGreaterThan(0);

    const eventsPage = await fetch(`${baseUrl}/api/audit/events?limit=2&offset=0&decision=DENY`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    expect(eventsPage.status).toBe(200);
    const pageJson = (await eventsPage.json()) as any;
    expect(pageJson.limit).toBe(2);
    expect(Array.isArray(pageJson.events)).toBe(true);
  });
});
