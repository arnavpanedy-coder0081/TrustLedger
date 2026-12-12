import pg from 'pg';
import {
  type AuditEvent,
  type AuditEventQueryOptions,
  type AuditChainHead,
  type AuditCheckpoint,
  type AuditStore,
  type PaginatedAuditEvents,
  type TenantRecord,
  type TenantStatus,
  type VerificationResult,
  ConfigurationError,
  GENESIS_HASH
} from '@role-audit/core';

export interface PostgresStoreOptions {
  connectionString?: string;
  pool?: pg.Pool;
  schema?: string;
  ssl?: pg.PoolConfig['ssl'];
  maxPoolSize?: number;
}

const MIGRATIONS: Array<{ version: string; description: string; sql: string }> = [
  {
    version: '001_create_audit_tables',
    description: 'Create audit_chain_heads, audit_events, audit_checkpoints, and verification_runs',
    sql: `
      CREATE TABLE IF NOT EXISTS audit_chain_heads (
        tenant_id VARCHAR(128) PRIMARY KEY,
        last_audit_id UUID NOT NULL,
        last_hash VARCHAR(64) NOT NULL,
        event_count BIGINT NOT NULL DEFAULT 0,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        audit_id UUID PRIMARY KEY,
        tenant_id VARCHAR(128) NOT NULL,
        timestamp TIMESTAMPTZ NOT NULL,
        principal_id VARCHAR(256) NOT NULL,
        principal_type VARCHAR(64) NOT NULL,
        action VARCHAR(128) NOT NULL,
        resource_type VARCHAR(128) NOT NULL,
        resource_id VARCHAR(256),
        decision VARCHAR(32) NOT NULL,
        policy_id VARCHAR(128),
        policy_version INT,
        request_context JSONB NOT NULL DEFAULT '{}'::jsonb,
        masked_payload JSONB,
        previous_hash VARCHAR(64) NOT NULL,
        event_hash VARCHAR(64) NOT NULL,
        schema_version VARCHAR(32) NOT NULL DEFAULT '1.0.0',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_timestamp ON audit_events (tenant_id, timestamp ASC);
      CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_principal ON audit_events (tenant_id, principal_id);
      CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_action ON audit_events (tenant_id, action);
      CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_decision ON audit_events (tenant_id, decision);
      CREATE INDEX IF NOT EXISTS idx_audit_events_correlation ON audit_events ((request_context->>'correlationId'));

      CREATE TABLE IF NOT EXISTS audit_checkpoints (
        checkpoint_id UUID PRIMARY KEY,
        tenant_id VARCHAR(128) NOT NULL,
        event_count BIGINT NOT NULL,
        last_audit_id UUID NOT NULL,
        last_hash VARCHAR(64) NOT NULL,
        signature VARCHAR(128) NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_audit_checkpoints_tenant ON audit_checkpoints (tenant_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS verification_runs (
        run_id UUID PRIMARY KEY,
        tenant_id VARCHAR(128) NOT NULL,
        verified BOOLEAN NOT NULL,
        total_events BIGINT NOT NULL,
        genesis_hash VARCHAR(64) NOT NULL,
        head_hash VARCHAR(64),
        first_broken_link JSONB,
        duration_ms DOUBLE PRECISION NOT NULL,
        checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_verification_runs_tenant ON verification_runs (tenant_id, checked_at DESC);
    `
  },
  {
    version: '002_create_rbac_abac_tables',
    description: 'Create roles, permissions, role_bindings, policies, and masking_rules',
    sql: `
      CREATE TABLE IF NOT EXISTS roles (
        role_name VARCHAR(64) NOT NULL,
        tenant_id VARCHAR(128) NOT NULL DEFAULT '*',
        description TEXT,
        inherits TEXT[] DEFAULT ARRAY[]::TEXT[],
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (role_name, tenant_id)
      );

      CREATE TABLE IF NOT EXISTS permissions (
        permission_id UUID PRIMARY KEY,
        role_name VARCHAR(64) NOT NULL,
        tenant_id VARCHAR(128) NOT NULL DEFAULT '*',
        resource VARCHAR(128) NOT NULL,
        action VARCHAR(128) NOT NULL,
        effect VARCHAR(16) NOT NULL DEFAULT 'ALLOW',
        description TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_permissions_role ON permissions (role_name, tenant_id);

      CREATE TABLE IF NOT EXISTS role_bindings (
        binding_id UUID PRIMARY KEY,
        principal_id VARCHAR(256) NOT NULL,
        role_name VARCHAR(64) NOT NULL,
        tenant_id VARCHAR(128) NOT NULL,
        expires_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_role_bindings_principal ON role_bindings (principal_id, tenant_id);

      CREATE TABLE IF NOT EXISTS policies (
        policy_id VARCHAR(128) NOT NULL,
        version INT NOT NULL DEFAULT 1,
        tenant_id VARCHAR(128) NOT NULL DEFAULT '*',
        effect VARCHAR(16) NOT NULL DEFAULT 'allow',
        roles TEXT[] DEFAULT ARRAY[]::TEXT[],
        actions TEXT[] NOT NULL,
        resources TEXT[] DEFAULT ARRAY[]::TEXT[],
        priority INT NOT NULL DEFAULT 0,
        conditions JSONB DEFAULT '[]'::jsonb,
        obligations JSONB DEFAULT '{}'::jsonb,
        description TEXT,
        disabled BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (policy_id, version, tenant_id)
      );

      CREATE INDEX IF NOT EXISTS idx_policies_tenant ON policies (tenant_id);

      CREATE TABLE IF NOT EXISTS masking_rules (
        rule_id UUID PRIMARY KEY,
        tenant_id VARCHAR(128) NOT NULL DEFAULT '*',
        field_pattern VARCHAR(128) NOT NULL,
        mask_strategy VARCHAR(32) NOT NULL DEFAULT 'REDACT',
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_masking_rules_tenant ON masking_rules (tenant_id);
    `
  },
  {
    version: '004_sequence_tenants_and_migrations',
    description: 'Add sequence_number ordering, tenants table, and checkpoint signature_algorithm',
    sql: `
      CREATE TABLE IF NOT EXISTS tenants (
        tenant_id VARCHAR(128) PRIMARY KEY,
        name VARCHAR(256),
        status VARCHAR(32) NOT NULL DEFAULT 'active',
        attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      ALTER TABLE audit_events
        ADD COLUMN IF NOT EXISTS sequence_number BIGINT;

      CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_events_tenant_sequence_unique
        ON audit_events (tenant_id, sequence_number)
        WHERE sequence_number IS NOT NULL;

      CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_order
        ON audit_events (tenant_id, sequence_number ASC NULLS LAST, timestamp ASC, created_at ASC, audit_id ASC);

      ALTER TABLE audit_checkpoints
        ADD COLUMN IF NOT EXISTS signature_algorithm VARCHAR(32) NOT NULL DEFAULT 'HMAC-SHA256';
    `
  }
];

function mapAuditRow(row: any): AuditEvent {
  return {
    audit_id: row.audit_id,
    tenant_id: row.tenant_id,
    timestamp: new Date(row.timestamp).toISOString(),
    principal_id: row.principal_id,
    principal_type: row.principal_type,
    action: row.action,
    resource_type: row.resource_type,
    resource_id: row.resource_id,
    decision: row.decision,
    policy_id: row.policy_id,
    policy_version: row.policy_version,
    request_context:
      typeof row.request_context === 'string'
        ? JSON.parse(row.request_context)
        : row.request_context,
    masked_payload: row.masked_payload
      ? typeof row.masked_payload === 'string'
        ? JSON.parse(row.masked_payload)
        : row.masked_payload
      : null,
    previous_hash: row.previous_hash,
    event_hash: row.event_hash,
    schema_version: row.schema_version
  };
}

export class PostgresAuditStore implements AuditStore {
  private pool: pg.Pool;
  private isOwnedPool = false;

  constructor(options: PostgresStoreOptions = {}) {
    if (options.pool) {
      this.pool = options.pool;
    } else {
      const connectionString = options.connectionString || process.env.DATABASE_URL;
      if (!connectionString || !connectionString.trim()) {
        throw new ConfigurationError(
          'PostgreSQL connectionString or DATABASE_URL environment variable must be provided'
        );
      }
      this.pool = new pg.Pool({
        connectionString,
        ssl: options.ssl,
        max: options.maxPoolSize ?? 20
      });
      this.isOwnedPool = true;
    }
  }

  public getPool(): pg.Pool {
    return this.pool;
  }

  /**
   * Runs tracked, idempotent database schema migrations inside a transaction.
   */
  public async runMigrations(): Promise<string[]> {
    const client = await this.pool.connect();
    const appliedNow: string[] = [];
    try {
      await client.query('BEGIN');
      await client.query(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version VARCHAR(64) PRIMARY KEY,
          description TEXT,
          applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
      `);

      const existing = await client.query('SELECT version FROM schema_migrations');
      const appliedSet = new Set<string>(existing.rows.map((r) => r.version));

      for (const migration of MIGRATIONS) {
        if (appliedSet.has(migration.version)) {
          continue;
        }
        await client.query(migration.sql);
        await client.query(
          `INSERT INTO schema_migrations (version, description) VALUES ($1, $2) ON CONFLICT (version) DO NOTHING`,
          [migration.version, migration.description]
        );
        appliedNow.push(migration.version);
      }

      await client.query('COMMIT');
      return appliedNow;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  private async insertEventInTx(
    client: pg.PoolClient,
    event: AuditEvent,
    sequenceNumber: number
  ): Promise<void> {
    await client.query(
      `INSERT INTO audit_events (
        audit_id, tenant_id, timestamp, principal_id, principal_type,
        action, resource_type, resource_id, decision, policy_id, policy_version,
        request_context, masked_payload, previous_hash, event_hash, schema_version, sequence_number
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
      [
        event.audit_id,
        event.tenant_id,
        event.timestamp,
        event.principal_id,
        event.principal_type,
        event.action,
        event.resource_type,
        event.resource_id,
        event.decision,
        event.policy_id,
        event.policy_version,
        JSON.stringify(event.request_context),
        event.masked_payload ? JSON.stringify(event.masked_payload) : null,
        event.previous_hash,
        event.event_hash,
        event.schema_version,
        sequenceNumber
      ]
    );

    await client.query(
      `INSERT INTO audit_chain_heads (tenant_id, last_audit_id, last_hash, event_count, updated_at)
       VALUES ($1, $2, $3, 1, $4)
       ON CONFLICT (tenant_id) DO UPDATE SET
         last_audit_id = EXCLUDED.last_audit_id,
         last_hash = EXCLUDED.last_hash,
         event_count = audit_chain_heads.event_count + 1,
         updated_at = EXCLUDED.updated_at`,
      [event.tenant_id, event.audit_id, event.event_hash, event.timestamp]
    );
  }

  /**
   * Atomically reads chain head, builds the next chained event, inserts it, and updates head
   * inside a single serialized PostgreSQL transaction (prevents multi-process race conditions).
   */
  public async appendEventAtomic(
    tenantId: string,
    buildEvent: (previousHash: string, sequenceNumber: number) => AuditEvent
  ): Promise<AuditEvent> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [tenantId]);

      const headRes = await client.query(
        `SELECT last_hash, event_count::text FROM audit_chain_heads WHERE tenant_id = $1 FOR UPDATE`,
        [tenantId]
      );

      const previousHash = headRes.rows.length > 0 ? headRes.rows[0].last_hash : GENESIS_HASH;
      const nextSequence =
        headRes.rows.length > 0 ? parseInt(headRes.rows[0].event_count, 10) + 1 : 1;

      const event = buildEvent(previousHash, nextSequence);
      await this.insertEventInTx(client, event, nextSequence);

      await client.query('COMMIT');
      return event;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  /**
   * Appends a pre-built audit event inside a serialized transaction using 64-bit advisory locking per tenant.
   * Rejects stale previous_hash values if another writer updated the chain head concurrently.
   */
  public async appendEvent(event: AuditEvent): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [event.tenant_id]);

      const headRes = await client.query(
        `SELECT last_hash, event_count::text FROM audit_chain_heads WHERE tenant_id = $1 FOR UPDATE`,
        [event.tenant_id]
      );
      const currentHash = headRes.rows.length > 0 ? headRes.rows[0].last_hash : GENESIS_HASH;
      if (event.previous_hash !== currentHash) {
        throw new Error(`Stale audit chain head for tenant "${event.tenant_id}"`);
      }
      const nextSequence =
        headRes.rows.length > 0 ? parseInt(headRes.rows[0].event_count, 10) + 1 : 1;

      await this.insertEventInTx(client, event, nextSequence);
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  public async getChainHead(tenantId: string): Promise<AuditChainHead | null> {
    const res = await this.pool.query(
      `SELECT tenant_id, last_audit_id, last_hash, event_count::text, updated_at
       FROM audit_chain_heads WHERE tenant_id = $1`,
      [tenantId]
    );

    if (res.rows.length === 0) return null;
    const row = res.rows[0];
    return {
      tenant_id: row.tenant_id,
      last_audit_id: row.last_audit_id,
      last_hash: row.last_hash,
      event_count: parseInt(row.event_count, 10),
      updated_at: new Date(row.updated_at).toISOString()
    };
  }

  private buildWhereClause(
    tenantId: string,
    options?: AuditEventQueryOptions
  ): { whereClause: string; values: any[] } {
    const conditions: string[] = [];
    const values: any[] = [];
    let idx = 1;

    if (tenantId !== '*') {
      conditions.push(`tenant_id = $${idx++}`);
      values.push(tenantId);
    }
    if (options?.fromTimestamp) {
      conditions.push(`timestamp >= $${idx++}`);
      values.push(options.fromTimestamp);
    }
    if (options?.toTimestamp) {
      conditions.push(`timestamp <= $${idx++}`);
      values.push(options.toTimestamp);
    }
    if (options?.principalId) {
      conditions.push(`principal_id = $${idx++}`);
      values.push(options.principalId);
    }
    if (options?.action) {
      conditions.push(`action = $${idx++}`);
      values.push(options.action);
    }
    if (options?.decision) {
      conditions.push(`decision = $${idx++}`);
      values.push(options.decision);
    }
    if (options?.resourceType) {
      conditions.push(`resource_type = $${idx++}`);
      values.push(options.resourceType);
    }
    if (options?.search && options.search.trim()) {
      const pattern = `%${options.search.trim()}%`;
      conditions.push(
        `(audit_id::text ILIKE $${idx} OR principal_id ILIKE $${idx} OR action ILIKE $${idx} OR resource_type ILIKE $${idx} OR COALESCE(resource_id, '') ILIKE $${idx} OR COALESCE(masked_payload::text, '') ILIKE $${idx})`
      );
      values.push(pattern);
      idx++;
    }

    return {
      whereClause: conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '',
      values
    };
  }

  public async getEvents(
    tenantId: string,
    options?: AuditEventQueryOptions
  ): Promise<AuditEvent[]> {
    const { whereClause, values } = this.buildWhereClause(tenantId, options);
    let idx = values.length + 1;
    const asc = options?.ascending ?? true;
    const sortDir = asc ? 'ASC' : 'DESC';

    const orderBy = options?.sortByTimestamp
      ? `ORDER BY timestamp ${sortDir}, sequence_number ${sortDir} NULLS LAST, audit_id ${sortDir}`
      : `ORDER BY sequence_number ${sortDir} NULLS LAST, timestamp ${sortDir}, created_at ${sortDir}, audit_id ${sortDir}`;

    let limitClause = '';
    if (options?.limit !== undefined) {
      limitClause = `LIMIT $${idx++}`;
      values.push(options.limit);
    }

    let offsetClause = '';
    if (options?.offset !== undefined) {
      offsetClause = `OFFSET $${idx++}`;
      values.push(options.offset);
    }

    const query = `
      SELECT audit_id, tenant_id, timestamp, principal_id, principal_type,
             action, resource_type, resource_id, decision, policy_id, policy_version,
             request_context, masked_payload, previous_hash, event_hash, schema_version
      FROM audit_events
      ${whereClause}
      ${orderBy}
      ${limitClause} ${offsetClause}
    `;

    const res = await this.pool.query(query, values);
    return res.rows.map(mapAuditRow);
  }

  public async queryEvents(
    tenantId: string,
    options?: AuditEventQueryOptions
  ): Promise<PaginatedAuditEvents> {
    const { whereClause, values } = this.buildWhereClause(tenantId, options);
    const countRes = await this.pool.query(
      `SELECT COUNT(*)::text AS count FROM audit_events ${whereClause}`,
      values
    );
    const total = parseInt(countRes.rows[0].count, 10);
    const limit = options?.limit ?? 50;
    const offset = options?.offset ?? 0;
    const events = await this.getEvents(tenantId, { ...options, limit, offset });

    return { events, total, limit, offset };
  }

  public async getEventById(auditId: string): Promise<AuditEvent | null> {
    const res = await this.pool.query(
      `SELECT audit_id, tenant_id, timestamp, principal_id, principal_type,
             action, resource_type, resource_id, decision, policy_id, policy_version,
             request_context, masked_payload, previous_hash, event_hash, schema_version
      FROM audit_events WHERE audit_id = $1`,
      [auditId]
    );

    if (res.rows.length === 0) return null;
    return mapAuditRow(res.rows[0]);
  }

  public async countEvents(tenantId: string): Promise<number> {
    const where = tenantId === '*' ? '' : 'WHERE tenant_id = $1';
    const params = tenantId === '*' ? [] : [tenantId];
    const res = await this.pool.query(`SELECT COUNT(*)::text AS count FROM audit_events ${where}`, params);
    return parseInt(res.rows[0].count, 10);
  }

  public async saveCheckpoint(checkpoint: AuditCheckpoint): Promise<void> {
    await this.pool.query(
      `INSERT INTO audit_checkpoints (checkpoint_id, tenant_id, event_count, last_audit_id, last_hash, signature, signature_algorithm, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        checkpoint.checkpoint_id,
        checkpoint.tenant_id,
        checkpoint.event_count,
        checkpoint.last_audit_id,
        checkpoint.last_hash,
        checkpoint.signature || '',
        checkpoint.signature_algorithm || 'HMAC-SHA256',
        checkpoint.created_at
      ]
    );
  }

  public async getLatestCheckpoint(tenantId: string): Promise<AuditCheckpoint | null> {
    const res = await this.pool.query(
      `SELECT checkpoint_id, tenant_id, event_count::text, last_audit_id, last_hash, signature, signature_algorithm, created_at
       FROM audit_checkpoints WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 1`,
      [tenantId]
    );
    if (res.rows.length === 0) return null;
    const row = res.rows[0];
    return {
      checkpoint_id: row.checkpoint_id,
      tenant_id: row.tenant_id,
      event_count: parseInt(row.event_count, 10),
      last_audit_id: row.last_audit_id,
      last_hash: row.last_hash,
      signature: row.signature,
      signature_algorithm: row.signature_algorithm,
      created_at: new Date(row.created_at).toISOString()
    };
  }

  public async getCheckpoints(tenantId: string, limit = 25): Promise<AuditCheckpoint[]> {
    const where = tenantId === '*' ? '' : 'WHERE tenant_id = $1';
    const params = tenantId === '*' ? [limit] : [tenantId, limit];
    const limitParam = tenantId === '*' ? '$1' : '$2';
    const res = await this.pool.query(
      `SELECT checkpoint_id, tenant_id, event_count::text, last_audit_id, last_hash, signature, signature_algorithm, created_at
       FROM audit_checkpoints ${where} ORDER BY created_at DESC LIMIT ${limitParam}`,
      params
    );
    return res.rows.map((row) => ({
      checkpoint_id: row.checkpoint_id,
      tenant_id: row.tenant_id,
      event_count: parseInt(row.event_count, 10),
      last_audit_id: row.last_audit_id,
      last_hash: row.last_hash,
      signature: row.signature,
      signature_algorithm: row.signature_algorithm,
      created_at: new Date(row.created_at).toISOString()
    }));
  }

  public async recordVerificationRun(run: VerificationResult): Promise<void> {
    await this.pool.query(
      `INSERT INTO verification_runs (run_id, tenant_id, verified, total_events, genesis_hash, head_hash, first_broken_link, duration_ms, checked_at)
       VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        run.tenant_id,
        run.verified,
        run.total_events,
        run.genesis_hash,
        run.head_hash,
        run.first_broken_link ? JSON.stringify(run.first_broken_link) : null,
        run.duration_ms,
        run.checked_at
      ]
    );
  }

  public async getVerificationRuns(tenantId: string, limit = 25): Promise<VerificationResult[]> {
    const where = tenantId === '*' ? '' : 'WHERE tenant_id = $1';
    const params = tenantId === '*' ? [limit] : [tenantId, limit];
    const limitParam = tenantId === '*' ? '$1' : '$2';
    const res = await this.pool.query(
      `SELECT tenant_id, verified, total_events::text, genesis_hash, head_hash, first_broken_link, duration_ms, checked_at
       FROM verification_runs ${where} ORDER BY checked_at DESC LIMIT ${limitParam}`,
      params
    );
    return res.rows.map((row) => ({
      tenant_id: row.tenant_id,
      verified: row.verified,
      total_events: parseInt(row.total_events, 10),
      genesis_hash: row.genesis_hash,
      head_hash: row.head_hash,
      first_broken_link: row.first_broken_link ?? undefined,
      duration_ms: row.duration_ms,
      checked_at: new Date(row.checked_at).toISOString()
    }));
  }

  public async upsertTenant(tenant: {
    tenantId: string;
    name?: string;
    status?: TenantStatus;
    attributes?: Record<string, unknown>;
  }): Promise<TenantRecord> {
    const res = await this.pool.query(
      `INSERT INTO tenants (tenant_id, name, status, attributes, updated_at)
       VALUES ($1, $2, $3, $4, NOW())
       ON CONFLICT (tenant_id) DO UPDATE SET
         name = COALESCE(EXCLUDED.name, tenants.name),
         status = COALESCE(EXCLUDED.status, tenants.status),
         attributes = COALESCE(EXCLUDED.attributes, tenants.attributes),
         updated_at = NOW()
       RETURNING tenant_id, name, status, attributes, created_at, updated_at`,
      [
        tenant.tenantId,
        tenant.name ?? tenant.tenantId,
        tenant.status ?? 'active',
        JSON.stringify(tenant.attributes ?? {})
      ]
    );
    const row = res.rows[0];
    return {
      tenantId: row.tenant_id,
      name: row.name,
      status: row.status,
      attributes: row.attributes,
      createdAt: new Date(row.created_at).toISOString(),
      updatedAt: new Date(row.updated_at).toISOString()
    };
  }

  public async listTenants(): Promise<TenantRecord[]> {
    const res = await this.pool.query(
      `SELECT tenant_id, name, status, attributes, created_at, updated_at FROM tenants ORDER BY created_at ASC`
    );
    return res.rows.map((row) => ({
      tenantId: row.tenant_id,
      name: row.name,
      status: row.status,
      attributes: row.attributes,
      createdAt: new Date(row.created_at).toISOString(),
      updatedAt: new Date(row.updated_at).toISOString()
    }));
  }

  public async close(): Promise<void> {
    if (this.isOwnedPool) {
      await this.pool.end();
    }
  }
}
