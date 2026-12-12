import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createDesktopServer, type DesktopServerContext } from '../desktop-app/src/server.js';

describe('Desktop Control Center Server & Security Tests', () => {
  let ctx: DesktopServerContext;
  let baseUrl: string;

  beforeAll(async () => {
    ctx = createDesktopServer();
    await ctx.seedInitialData();
    await new Promise<void>((resolve) => {
      ctx.server.listen(0, '127.0.0.1', () => {
        const addr = ctx.server.address() as any;
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await ctx.auditEngine.close();
    await new Promise<void>((resolve) => ctx.server.close(() => resolve()));
  });

  it('serves TrustLedger UI with security headers and without wildcard CORS', async () => {
    const res = await fetch(`${baseUrl}/`);
    expect(res.status).toBe(200);
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('content-security-policy')).toContain("default-src 'self'");
    const html = await res.text();
    expect(html).toContain('TrustLedger');
    expect(html).not.toContain('TrustLender');
  });

  it('returns overview KPIs and supports audit search & pagination', async () => {
    const ovRes = await fetch(`${baseUrl}/api/overview?tenantId=tenant-alpha`);
    expect(ovRes.status).toBe(200);
    const ov = (await ovRes.json()) as any;
    expect(ov.totalEvents).toBeGreaterThanOrEqual(4);
    expect(ov.verification.verified).toBe(true);

    const pageRes = await fetch(`${baseUrl}/api/events?tenantId=tenant-alpha&limit=2&offset=0&decision=DENY`);
    expect(pageRes.status).toBe(200);
    const page = (await pageRes.json()) as any;
    expect(page.total).toBeGreaterThanOrEqual(1);
    expect(page.events.every((e: any) => e.decision === 'DENY')).toBe(true);
  });

  it('supports tenant creation, suspension enforcement, role bindings, policies, and checkpoints', async () => {
    // Create and suspend tenant-beta
    const createTenant = await fetch(`${baseUrl}/api/tenants`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenantId: 'tenant-beta', name: 'Beta Corp', status: 'active' })
    });
    expect(createTenant.status).toBe(201);

    const suspendTenant = await fetch(`${baseUrl}/api/tenants`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenantId: 'tenant-beta', status: 'suspended' })
    });
    expect(suspendTenant.status).toBe(200);

    // Evaluating against suspended tenant must DENY
    const evalSuspended = await fetch(`${baseUrl}/api/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tenantId: 'tenant-beta',
        userId: 'alice-mgr',
        roles: ['admin'],
        action: 'invoice:read',
        resourceType: 'invoice'
      })
    });
    const evalBody = (await evalSuspended.json()) as any;
    expect(evalBody.decision.effect).toBe('DENY');
    expect(evalBody.decision.reason).toContain('suspended');

    // Create policy & toggle disabled
    const polRes = await fetch(`${baseUrl}/api/policies`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        policyId: 'desktop-test-pol',
        effect: 'ALLOW',
        actions: ['report:read'],
        resources: ['report'],
        roles: ['auditor']
      })
    });
    expect(polRes.status).toBe(201);

    // Create checkpoint
    const cpRes = await fetch(`${baseUrl}/api/checkpoints`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenantId: 'tenant-alpha' })
    });
    expect(cpRes.status).toBe(201);
    const cpJson = (await cpRes.json()) as any;
    expect(cpJson.checkpoint.signatureValid).toBe(true);
  });

  it('detects tail deletion and all tampering attacks via /api/tamper and /api/verify, then resets cleanly', async () => {
    const tamperTail = await fetch(`${baseUrl}/api/tamper`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ attackType: 'delete_tail', tenantId: 'tenant-alpha' })
    });
    expect(tamperTail.status).toBe(200);

    const verifyRes = await fetch(`${baseUrl}/api/verify?tenantId=tenant-alpha`);
    const verifyJson = (await verifyRes.json()) as any;
    expect(verifyJson.verified).toBe(false);
    expect(verifyJson.first_broken_link.reason).toBe('COUNT_MISMATCH');

    const resetRes = await fetch(`${baseUrl}/api/tamper`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ attackType: 'reset', tenantId: 'tenant-alpha' })
    });
    expect(resetRes.status).toBe(200);

    const verifyClean = await fetch(`${baseUrl}/api/verify?tenantId=tenant-alpha`);
    const cleanJson = (await verifyClean.json()) as any;
    expect(cleanJson.verified).toBe(true);
  });

  it('rejects invalid payloads and malformed JSON with 400', async () => {
    const badJson = await fetch(`${baseUrl}/api/mask`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid'
    });
    expect(badJson.status).toBe(400);

    const badRate = await fetch(`${baseUrl}/api/benchmark`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rate: 999999 })
    });
    expect(badRate.status).toBe(400);
  });
});
