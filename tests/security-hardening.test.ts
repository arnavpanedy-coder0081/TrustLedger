import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  signHs256Jwt,
  verifyHs256Jwt,
  StructuredLogger,
  redactDatabaseUrl,
  sanitizeHeaderValue,
  ConfigurationError
} from '../packages/core/src/index.js';
import { RbacEngine } from '../packages/rbac/src/index.js';
import {
  AbacEngine,
  AuthorizationEngine,
  evaluateCondition,
  matchIpOrCidr,
  resolvePath
} from '../packages/abac/src/index.js';
import { DataMasker } from '../packages/masking/src/index.js';
import {
  AuditChainEngine,
  AuditChainVerifier,
  CheckpointManager,
  MemoryAuditStore,
  createApiKeyIdentityAdapter,
  createJwtIdentityAdapter,
  identityMiddleware
} from '../packages/audit/src/index.js';

describe('Security Hardening & Regression Suite', () => {
  const originalNodeEnv = process.env.NODE_ENV;

  afterEach(() => {
    process.env.NODE_ENV = originalNodeEnv;
  });

  describe('JWT & API Key Authentication Boundaries', () => {
    const jwtSecret = 'super-strong-jwt-signing-secret-2026';

    it('signs and strictly verifies HS256 JWT tokens', () => {
      const token = signHs256Jwt(
        {
          sub: 'alice-mgr',
          tenantId: 'tenant-alpha',
          roles: ['manager'],
          iss: 'trustledger-auth',
          aud: 'trustledger-api',
          exp: Math.floor(Date.now() / 1000) + 300
        },
        jwtSecret
      );

      const claims = verifyHs256Jwt(token, {
        secret: jwtSecret,
        issuer: 'trustledger-auth',
        audience: 'trustledger-api'
      });

      expect(claims.sub).toBe('alice-mgr');
      expect(claims.tenantId).toBe('tenant-alpha');
      expect(claims.roles).toEqual(['manager']);
    });

    it('rejects alg=none, tampered payloads, and expired JWT tokens', () => {
      const algNoneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
      const payload = Buffer.from(JSON.stringify({ sub: 'attacker', roles: ['admin'] })).toString('base64url');
      expect(() => verifyHs256Jwt(`${algNoneHeader}.${payload}.sig`, { secret: jwtSecret })).toThrow(
        /Unsupported JWT algorithm/
      );

      const expiredToken = signHs256Jwt(
        { sub: 'alice', exp: Math.floor(Date.now() / 1000) - 60 },
        jwtSecret
      );
      expect(() => verifyHs256Jwt(expiredToken, { secret: jwtSecret })).toThrow(/expired/);

      const validToken = signHs256Jwt(
        { sub: 'alice', exp: Math.floor(Date.now() / 1000) + 300 },
        jwtSecret
      );
      const parts = validToken.split('.');
      const forgedPayload = Buffer.from(JSON.stringify({ sub: 'admin-forged', exp: 9999999999 })).toString('base64url');
      expect(() => verifyHs256Jwt(`${parts[0]}.${forgedPayload}.${parts[2]}`, { secret: jwtSecret })).toThrow(
        /Invalid JWT signature/
      );
    });

    it('returns 401 when JWT or API key authentication fails', async () => {
      const jwtAdapter = createJwtIdentityAdapter({ secret: jwtSecret });
      const mw = identityMiddleware(jwtAdapter);

      const reqMissing = { headers: {}, socket: { remoteAddress: '127.0.0.1' } } as any;
      const resMissing = {
        setHeader: vi.fn(),
        status: vi.fn().mockReturnThis(),
        json: vi.fn()
      } as any;
      await mw(reqMissing, resMissing, vi.fn());
      expect(resMissing.status).toHaveBeenCalledWith(401);

      const apiKeyAdapter = createApiKeyIdentityAdapter([
        {
          apiKey: 'tl_live_key_1234567890',
          principal: { id: 'svc-1', type: 'service', roles: ['analyst'] },
          tenant: { tenantId: 'tenant-alpha', status: 'active' }
        }
      ]);
      const apiMw = identityMiddleware(apiKeyAdapter);

      const reqValid = {
        headers: { 'x-api-key': 'tl_live_key_1234567890' },
        socket: { remoteAddress: '127.0.0.1' }
      } as any;
      const next = vi.fn();
      await apiMw(reqValid, { setHeader: vi.fn() } as any, next);
      expect(next).toHaveBeenCalledOnce();
      expect(reqValid.securityContext.principal.id).toBe('svc-1');
    });

    it('sanitizes CR/LF characters from request-id and correlation-id headers', async () => {
      const req = {
        headers: {
          'x-request-id': 'req-123\r\nX-Injected: evil',
          'x-correlation-id': 'corr-456\nFakeLogLine'
        },
        socket: { remoteAddress: '127.0.0.1' }
      } as any;
      const headers: Record<string, string> = {};
      const res = {
        setHeader: (k: string, v: string) => {
          headers[k] = v;
        }
      } as any;

      await identityMiddleware()(req, res, vi.fn());
      expect(headers['x-request-id']).not.toContain('\r');
      expect(headers['x-request-id']).not.toContain('\n');
      expect(sanitizeHeaderValue('abc\r\ndef')).toBe('abcdef');
    });
  });

  describe('RBAC & ABAC Hardening', () => {
    it('prevents resource confusion when action prefix differs from resource type', () => {
      const rbac = new RbacEngine();
      rbac.registerRole({ name: 'invoice-reader', permissions: ['invoice:read'] });
      const principal = { id: 'u1', type: 'human' as const, roles: ['invoice-reader'] };

      expect(rbac.evaluate(principal, 't1', 'invoice', 'invoice:read').effect).toBe('ALLOW');
      expect(rbac.evaluate(principal, 't1', 'patient', 'invoice:read').effect).toBe('DENY');
    });

    it('enforces principal tenantId boundary in RBAC', () => {
      const rbac = new RbacEngine();
      const principal = {
        id: 'u1',
        type: 'human' as const,
        roles: ['admin'],
        tenantId: 'tenant-a'
      };

      expect(rbac.evaluate(principal, 'tenant-a', 'invoice', 'delete').effect).toBe('ALLOW');
      expect(rbac.evaluate(principal, 'tenant-b', 'invoice', 'delete').effect).toBe('DENY');
    });

    it('blocks prototype traversal and ReDoS patterns in ABAC', () => {
      const ctx = {
        subject: { id: 'u1', type: 'human' as const, roles: ['viewer'] },
        tenant: { tenantId: 't1', status: 'active' as const },
        action: 'doc:read'
      };

      expect(resolvePath('subject.__proto__.polluted', ctx)).toBeUndefined();
      expect(resolvePath('subject.constructor.name', ctx)).toBeUndefined();
      expect(resolvePath('subject.toString', ctx)).toBeUndefined();

      const abac = new AbacEngine();
      expect(() =>
        abac.registerPolicy({
          policyId: 'bad-proto',
          version: 1,
          effect: 'ALLOW',
          actions: ['doc:read'],
          conditions: [{ attribute: 'subject.__proto__.x', operator: 'exists', value: true }]
        })
      ).toThrow();

      expect(() =>
        abac.registerPolicy({
          policyId: 'evil-redos',
          version: 1,
          effect: 'ALLOW',
          actions: ['doc:read'],
          conditions: [{ attribute: 'subject.id', operator: 'matches', value: '(a+)+$' }]
        })
      ).toThrow();
    });

    it('supports real IPv4 CIDR masks and IPv4-mapped IPv6 addresses', () => {
      expect(matchIpOrCidr('192.168.1.42', '192.168.1.0/24')).toBe(true);
      expect(matchIpOrCidr('192.168.2.42', '192.168.1.0/24')).toBe(false);
      expect(matchIpOrCidr('::ffff:10.20.30.40', '10.0.0.0/8')).toBe(true);
      expect(matchIpOrCidr('172.16.0.1', '10.0.0.0/8')).toBe(false);
      expect(matchIpOrCidr('127.0.0.1', '127.0.0.1/32')).toBe(true);

      expect(
        evaluateCondition(
          { attribute: 'request.ip', operator: 'cidrMatches', value: '10.10.0.0/16' },
          {
            subject: { id: 'u1', type: 'human', roles: [] },
            tenant: { tenantId: 't1' },
            action: 'read',
            request: { correlationId: 'c1', ip: '10.10.55.9' }
          }
        )
      ).toBe(true);
    });

    it('bounds ABAC cache size and denies pending/suspended tenants and cross-tenant principals', async () => {
      const abac = new AbacEngine({ maxCacheSize: 3, cacheTtlMs: 60000 });
      abac.registerPolicy({
        policyId: 'allow-all',
        version: 1,
        effect: 'ALLOW',
        actions: ['*'],
        resources: ['*']
      });

      for (let i = 0; i < 10; i++) {
        abac.evaluate({
          subject: { id: `user-${i}`, type: 'human', roles: ['viewer'] },
          tenant: { tenantId: 't1' },
          action: 'doc:read',
          request: { correlationId: `req-${i}` }
        });
      }
      expect((abac as any).cache.size).toBeLessThanOrEqual(3);

      const authz = new AuthorizationEngine({ abac, enforceTenantIsolation: true });
      const pendingDecision = await authz.check({
        subject: { id: 'u1', type: 'human', roles: ['admin'], tenantId: 't1' },
        tenant: { tenantId: 't1', status: 'pending' },
        action: 'doc:read'
      });
      expect(pendingDecision.effect).toBe('DENY');

      const crossPrincipalDecision = await authz.check({
        subject: { id: 'u1', type: 'human', roles: ['admin'], tenantId: 't-other' },
        tenant: { tenantId: 't1', status: 'active' },
        action: 'doc:read'
      });
      expect(crossPrincipalDecision.effect).toBe('DENY');
      expect(crossPrincipalDecision.reason).toContain('Cross-tenant principal denied');
    });
  });

  describe('Data Masking, Secrets & Structured Logger', () => {
    it('handles shared non-circular DAG object references without false circular-reference failure', () => {
      const masker = new DataMasker();
      const shared = { city: 'Boston', email: 'shared@example.com' };
      const payload = { billing: shared, shipping: shared };

      const masked = masker.mask(payload) as any;
      expect(masked._status).toBeUndefined();
      expect(masked.billing.email).toBe('s***d@example.com');
      expect(masked.shipping.email).toBe('s***d@example.com');
    });

    it('masks PostgreSQL credentials, secret prefixes, and query parameters', () => {
      const masker = new DataMasker();
      const masked = masker.mask({
        note: 'Conn postgresql://admin:SuperSecretPass@db.internal:5432/prod?token=abc123 and sk-live-abcdef1234567890'
      });
      expect(masked.note).not.toContain('SuperSecretPass');
      expect(masked.note).not.toContain('abc123');
      expect(masked.note).not.toContain('sk-live-abcdef1234567890');
      expect(masked.note).toContain('postgresql://admin:***@db.internal:5432/prod');
    });

    it('rejects missing or default pseudonymization/checkpoint secrets in production', () => {
      process.env.NODE_ENV = 'production';
      expect(() => new DataMasker({ pseudonymizeFields: ['email'] })).toThrow(ConfigurationError);
      expect(() => new DataMasker({ pseudonymizeFields: ['email'], pseudonymizationKey: 'role-audit-salt-key-default' })).toThrow(ConfigurationError);
      expect(() => new CheckpointManager(new MemoryAuditStore())).toThrow(ConfigurationError);
    });

    it('redacts database URLs and sensitive fields in StructuredLogger', () => {
      expect(redactDatabaseUrl('postgresql://pguser:s3cr3tPass@localhost:5432/trustledger')).toBe(
        'postgresql://pguser:***@localhost:5432/trustledger'
      );

      const lines: string[] = [];
      const logger = new StructuredLogger({
        level: 'info',
        sink: (line) => lines.push(line)
      });

      logger.info('DB connect', {
        databaseUrl: 'postgresql://pguser:topsecret@db:5432/app',
        apiKey: 'secret-value-123'
      });

      expect(lines).toHaveLength(1);
      const parsed = JSON.parse(lines[0]!);
      expect(parsed.databaseUrl).toBe('[REDACTED]');
      expect(parsed.apiKey).toBe('[REDACTED]');
    });
  });

  describe('Audit Verifier Tail Deletion & Checkpoint Detection', () => {
    it('detects tail deletion (truncation of last event) and full stream wipe', async () => {
      const store = new MemoryAuditStore();
      const engine = new AuditChainEngine({ store });
      const verifier = new AuditChainVerifier(store);

      const ev1 = await engine.log({
        tenant_id: 't-tail',
        principal_id: 'u1',
        principal_type: 'human',
        action: 'doc:create',
        resource_type: 'doc',
        decision: 'ALLOW',
        request_context: { correlationId: 'c1' }
      });
      const ev2 = await engine.log({
        tenant_id: 't-tail',
        principal_id: 'u1',
        principal_type: 'human',
        action: 'doc:update',
        resource_type: 'doc',
        decision: 'ALLOW',
        request_context: { correlationId: 'c2' }
      });

      // Tail deletion: remove last event ev2
      store.tamperDeleteEvent(ev2.audit_id);
      const tailRes = await verifier.verifyTenantChain('t-tail');
      expect(tailRes.verified).toBe(false);
      expect(tailRes.first_broken_link?.reason).toBe('COUNT_MISMATCH');

      // Full wipe: remove remaining ev1
      store.tamperDeleteEvent(ev1.audit_id);
      const wipeRes = await verifier.verifyTenantChain('t-tail');
      expect(wipeRes.verified).toBe(false);
      expect(wipeRes.first_broken_link?.reason).toBe('COUNT_MISMATCH');
    });

    it('detects divergence from signed checkpoint', async () => {
      const store = new MemoryAuditStore();
      const engine = new AuditChainEngine({ store });
      const verifier = new AuditChainVerifier(store);
      const cpMgr = new CheckpointManager(store, 'strong-checkpoint-secret-key-001');

      await engine.log({
        tenant_id: 't-cp',
        principal_id: 'u1',
        principal_type: 'human',
        action: 'doc:create',
        resource_type: 'doc',
        decision: 'ALLOW',
        request_context: { correlationId: 'c1' }
      });
      await cpMgr.createCheckpoint('t-cp');

      // Simulate rogue DBA rewriting chain head + events without touching external checkpoint
      const events = await store.getEvents('t-cp');
      store.tamperModifyEvent(events[0]!.audit_id, (ev) => {
        ev.event_hash = 'a'.repeat(64);
      });

      const res = await verifier.verifyTenantChain('t-cp');
      expect(res.verified).toBe(false);
    });

    it('rejects invalid AuditEventInput payloads', async () => {
      const engine = new AuditChainEngine({ store: new MemoryAuditStore() });
      await expect(
        engine.log({
          tenant_id: '',
          principal_id: 'u1',
          principal_type: 'human',
          action: 'doc:read',
          resource_type: 'doc',
          decision: 'ALLOW',
          request_context: { correlationId: 'c1' }
        })
      ).rejects.toThrow(/tenant_id/);
    });
  });
});
