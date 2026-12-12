import { describe, it, expect } from 'vitest';
import { PostgresAuditStore } from '../packages/postgres/src/index.js';
import { AuditChainEngine, AuditChainVerifier } from '../packages/audit/src/index.js';
import { ConfigurationError } from '../packages/core/src/index.js';

describe('PostgresAuditStore Unit & Transaction Safety Tests', () => {
  it('throws ConfigurationError when no pool, connectionString, or DATABASE_URL is provided', () => {
    const prev = process.env.DATABASE_URL;
    delete process.env.DATABASE_URL;
    try {
      expect(() => new PostgresAuditStore()).toThrow(ConfigurationError);
    } finally {
      if (prev !== undefined) process.env.DATABASE_URL = prev;
    }
  });

  it('executes atomic chain append with 64-bit advisory lock, FOR UPDATE, and sequence_number', async () => {
    const executedQueries: Array<{ sql: string; params?: any[] }> = [];
    const storedRows: any[] = [];
    let head: { last_hash: string; event_count: number; last_audit_id: string } | null = null;

    const fakeClient = {
      query: async (sql: string, params?: any[]) => {
        executedQueries.push({ sql: sql.trim(), params });
        if (sql.includes('SELECT last_hash, event_count::text FROM audit_chain_heads')) {
          return {
            rows: head ? [{ last_hash: head.last_hash, event_count: String(head.event_count) }] : []
          };
        }
        if (sql.includes('INSERT INTO audit_events')) {
          storedRows.push(params);
          return { rows: [] };
        }
        if (sql.includes('INSERT INTO audit_chain_heads')) {
          head = {
            last_audit_id: params![1],
            last_hash: params![2],
            event_count: (head?.event_count ?? 0) + 1
          };
          return { rows: [] };
        }
        return { rows: [] };
      },
      release: () => {}
    };

    const fakePool = {
      connect: async () => fakeClient,
      query: async (sql: string, params?: any[]) => {
        executedQueries.push({ sql: sql.trim(), params });
        if (sql.includes('SELECT COUNT(*)')) {
          return { rows: [{ count: String(storedRows.length) }] };
        }
        return { rows: [] };
      }
    } as any;

    const pgStore = new PostgresAuditStore({ pool: fakePool });
    const engine = new AuditChainEngine({ store: pgStore, strictMode: true });

    const ev1 = await engine.log({
      tenant_id: 'tenant-pg',
      principal_id: 'alice',
      principal_type: 'human',
      action: 'invoice:create',
      resource_type: 'invoice',
      decision: 'ALLOW',
      request_context: { correlationId: 'corr-1' },
      payload: { secret: 'hide-me' }
    });

    const ev2 = await engine.log({
      tenant_id: 'tenant-pg',
      principal_id: 'alice',
      principal_type: 'human',
      action: 'invoice:read',
      resource_type: 'invoice',
      decision: 'ALLOW',
      request_context: { correlationId: 'corr-2' }
    });

    expect(ev2.previous_hash).toBe(ev1.event_hash);
    expect(storedRows).toHaveLength(2);
    expect(storedRows[0]![16]).toBe(1); // sequence_number = 1
    expect(storedRows[1]![16]).toBe(2); // sequence_number = 2
    expect(executedQueries.some((q) => q.sql.includes('pg_advisory_xact_lock(hashtextextended($1, 0))'))).toBe(true);
    expect(executedQueries.some((q) => q.sql.includes('FOR UPDATE'))).toBe(true);
  });

  it('tracks idempotent migrations in schema_migrations', async () => {
    const applied = new Set<string>();
    const fakeClient = {
      query: async (sql: string, params?: any[]) => {
        if (sql.includes('SELECT version FROM schema_migrations')) {
          return { rows: Array.from(applied).map((v) => ({ version: v })) };
        }
        if (sql.includes('INSERT INTO schema_migrations')) {
          applied.add(params![0]);
        }
        return { rows: [] };
      },
      release: () => {}
    };
    const fakePool = { connect: async () => fakeClient } as any;

    const pgStore = new PostgresAuditStore({ pool: fakePool });
    const firstRun = await pgStore.runMigrations();
    expect(firstRun).toEqual([
      '001_create_audit_tables',
      '002_create_rbac_abac_tables',
      '004_sequence_tenants_and_migrations'
    ]);

    const secondRun = await pgStore.runMigrations();
    expect(secondRun).toEqual([]);
  });
});

describe.skipIf(!process.env.DATABASE_URL)('Live PostgreSQL Persistence & Concurrency Tests', () => {
  it('persists 25 concurrent writers cleanly and verifies intact chain in PostgreSQL', async () => {
    const pgStore = new PostgresAuditStore({ connectionString: process.env.DATABASE_URL });
    await pgStore.runMigrations();

    const tenantId = `ci-pg-${Date.now()}`;
    const engine = new AuditChainEngine({ store: pgStore, strictMode: true });
    const verifier = new AuditChainVerifier(pgStore);

    try {
      await Promise.all(
        Array.from({ length: 25 }).map((_, i) =>
          engine.log({
            tenant_id: tenantId,
            principal_id: `worker-${i}`,
            principal_type: 'service',
            action: 'job:run',
            resource_type: 'job',
            resource_id: `job-${i}`,
            decision: 'ALLOW',
            request_context: { correlationId: `pg-corr-${i}` },
            payload: { password: 'secret', idx: i }
          })
        )
      );

      const page = await pgStore.queryEvents(tenantId, { limit: 10, offset: 0, search: 'worker-1' });
      expect(page.total).toBeGreaterThan(0);

      const verifyRes = await verifier.verifyTenantChain(tenantId);
      expect(verifyRes.verified).toBe(true);
      expect(verifyRes.total_events).toBe(25);
      expect(verifyRes.verified_against_head).toBe(true);

      // Verify verifier detects direct database row modification
      await pgStore.getPool().query(
        'UPDATE audit_events SET masked_payload = $1::jsonb WHERE audit_id = $2',
        [JSON.stringify({ tampered: true }), page.events[0]!.audit_id]
      );
      const tamperedRes = await verifier.verifyTenantChain(tenantId);
      expect(tamperedRes.verified).toBe(false);
      expect(tamperedRes.first_broken_link?.reason).toBe('EVENT_HASH_MISMATCH');
    } finally {
      await pgStore.getPool().query('DELETE FROM audit_events WHERE tenant_id = $1', [tenantId]);
      await pgStore.getPool().query('DELETE FROM audit_chain_heads WHERE tenant_id = $1', [tenantId]);
      await pgStore.getPool().query('DELETE FROM verification_runs WHERE tenant_id = $1', [tenantId]);
      await pgStore.close();
    }
  });
});
