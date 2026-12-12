import http from 'node:http';
import { exec } from 'node:child_process';
import { URL } from 'node:url';

// @ts-ignore - esbuild bundles .html as text; Vitest/tsx can fall back to fs.readFileSync
import uiHtmlImport from './ui.html';
import fs from 'node:fs';
import path from 'node:path';

import {
  type AuditStore,
  type TenantRecord,
  type TenantStatus,
  InputValidationError,
  RoleAuditError,
  assertNonEmptyString,
  defaultLogger,
  defaultMetrics,
  generateUuid,
  validateIdentifier,
  validatePagination,
  validateTenantId
} from '../../packages/core/src/index.js';
import { DataMasker } from '../../packages/masking/src/index.js';
import { RbacEngine } from '../../packages/rbac/src/index.js';
import { AbacEngine, AuthorizationEngine, type Policy } from '../../packages/abac/src/index.js';
import {
  AuditChainEngine,
  AuditChainVerifier,
  CheckpointManager,
  MemoryAuditStore
} from '../../packages/audit/src/index.js';
import { runRateBenchmark } from '../../cli/src/benchmark.js';
import { isAllowedDesktopRequest } from './security.js';

const MAX_BODY_BYTES = 256 * 1024;

export interface DesktopUserRecord {
  id: string;
  name: string;
  type: 'human' | 'service' | 'system';
  tenantId: string;
  roles: string[];
  department?: string;
  clearance?: string;
}

export interface DesktopServerContext {
  server: http.Server;
  store: MemoryAuditStore;
  auditEngine: AuditChainEngine;
  verifier: AuditChainVerifier;
  checkpointManager: CheckpointManager;
  rbac: RbacEngine;
  abac: AbacEngine;
  authz: AuthorizationEngine;
  seedInitialData: () => Promise<void>;
}

function loadUiHtml(): string {
  if (typeof uiHtmlImport === 'string' && uiHtmlImport.includes('<html')) {
    return uiHtmlImport;
  }
  const fallbackPath = path.resolve(process.cwd(), 'desktop-app/src/ui.html');
  return fs.readFileSync(fallbackPath, 'utf8');
}

export function createDesktopServer(): DesktopServerContext {
  const store = new MemoryAuditStore();
  const masker = new DataMasker({
    sensitiveFieldNames: ['creditCard', 'password', 'token', 'ssn'],
    pseudonymizeFields: ['email', 'customerEmail']
  });
  const auditEngine = new AuditChainEngine({ store, masker, strictMode: true });
  const verifier = new AuditChainVerifier(store);
  const checkpointManager = new CheckpointManager(
    store,
    process.env.CHECKPOINT_SIGNING_SECRET || 'trustledger-desktop-local-checkpoint-key'
  );

  const rbac = new RbacEngine();
  const abac = new AbacEngine();

  const registerDefaultPolicies = () => {
    abac.registerPolicies([
      {
        policyId: 'invoice-access',
        version: 1,
        effect: 'ALLOW',
        tenantId: '*',
        actions: ['invoice:read', 'invoice:create'],
        resources: ['invoice'],
        roles: ['manager', 'admin', 'analyst', 'viewer'],
        priority: 10
      },
      {
        policyId: 'patient-department-match',
        version: 2,
        effect: 'ALLOW',
        tenantId: '*',
        actions: ['patient:read', 'patient:update'],
        resources: ['patient'],
        roles: ['manager', 'admin', 'analyst', 'viewer'],
        priority: 20,
        conditions: [
          {
            attribute: 'resource.attributes.department',
            operator: 'equals',
            value: 'subject.attributes.department',
            description: 'Department match condition'
          }
        ]
      },
      {
        policyId: 'export-data-policy',
        version: 1,
        effect: 'ALLOW',
        tenantId: '*',
        actions: ['data:export'],
        resources: ['data'],
        roles: ['analyst', 'manager', 'admin'],
        priority: 10
      },
      {
        policyId: 'audit-verify-policy',
        version: 1,
        effect: 'ALLOW',
        tenantId: '*',
        actions: ['audit:verify', 'audit:read'],
        resources: ['audit'],
        roles: ['auditor', 'admin'],
        priority: 10
      },
      {
        policyId: 'deny-top-secret-without-clearance',
        version: 1,
        effect: 'DENY',
        tenantId: '*',
        actions: ['*'],
        resources: ['*'],
        priority: 100,
        conditions: [
          {
            attribute: 'resource.attributes.classification',
            operator: 'equals',
            value: 'top-secret'
          },
          {
            attribute: 'subject.attributes.clearance',
            operator: 'notEquals',
            value: 'top-secret'
          }
        ],
        description: 'Explicit DENY for top-secret resources without matching clearance'
      }
    ]);
  };

  registerDefaultPolicies();

  const authz = new AuthorizationEngine({
    rbac,
    abac,
    strategy: 'RBAC_AND_ABAC',
    enforceTenantIsolation: true
  });

  // Control plane registries
  const tenants = new Map<string, TenantRecord>();
  const users = new Map<string, DesktopUserRecord>();

  const seedControlPlane = () => {
    const now = new Date().toISOString();
    tenants.clear();
    tenants.set('tenant-alpha', {
      tenantId: 'tenant-alpha',
      name: 'Alpha Financial Corp',
      status: 'active',
      attributes: { region: 'us-east-1', tier: 'enterprise' },
      createdAt: now,
      updatedAt: now
    });
    tenants.set('tenant-healthcare', {
      tenantId: 'tenant-healthcare',
      name: 'Northstar Health Systems',
      status: 'active',
      attributes: { region: 'eu-west-1', compliance: 'hipaa-ready' },
      createdAt: now,
      updatedAt: now
    });

    users.clear();
    users.set('alice-mgr', {
      id: 'alice-mgr',
      name: 'Alice Vance',
      type: 'human',
      tenantId: 'tenant-alpha',
      roles: ['manager'],
      department: 'oncology',
      clearance: 'standard'
    });
    users.set('bob-analyst', {
      id: 'bob-analyst',
      name: 'Bob Chen',
      type: 'human',
      tenantId: 'tenant-alpha',
      roles: ['analyst'],
      department: 'finance',
      clearance: 'standard'
    });
    users.set('eve-auditor', {
      id: 'eve-auditor',
      name: 'Eve Morales',
      type: 'human',
      tenantId: 'tenant-alpha',
      roles: ['auditor'],
      department: 'security',
      clearance: 'top-secret'
    });
    users.set('svc-billing', {
      id: 'svc-billing',
      name: 'Billing Worker Service',
      type: 'service',
      tenantId: 'tenant-healthcare',
      roles: ['manager'],
      department: 'oncology',
      clearance: 'standard'
    });
  };

  seedControlPlane();

  const seedInitialData = async () => {
    await auditEngine.log({
      tenant_id: 'tenant-alpha',
      principal_id: 'system',
      principal_type: 'system',
      action: 'tenant:create',
      resource_type: 'tenant',
      resource_id: 'tenant-alpha',
      decision: 'ALLOW',
      request_context: { correlationId: 'init-1', ip: '127.0.0.1' },
      payload: { status: 'INITIALIZED', region: 'us-east-1' }
    });

    await auditEngine.log({
      tenant_id: 'tenant-alpha',
      principal_id: 'alice-mgr',
      principal_type: 'human',
      action: 'invoice:create',
      resource_type: 'invoice',
      resource_id: 'inv-101',
      decision: 'ALLOW',
      policy_id: 'invoice-access',
      policy_version: 1,
      request_context: { correlationId: 'init-2', ip: '192.168.1.10' },
      payload: {
        amount: 450.0,
        customerEmail: 'billing@enterprise.com',
        creditCard: '4111 2222 3333 4444'
      }
    });

    await auditEngine.log({
      tenant_id: 'tenant-alpha',
      principal_id: 'bob-analyst',
      principal_type: 'human',
      action: 'invoice:read',
      resource_type: 'invoice',
      resource_id: 'inv-101',
      decision: 'ALLOW',
      policy_id: 'invoice-access',
      policy_version: 1,
      request_context: { correlationId: 'init-3', ip: '192.168.1.15' },
      payload: { invoiceId: 'inv-101' }
    });

    await auditEngine.log({
      tenant_id: 'tenant-alpha',
      principal_id: 'guest-user',
      principal_type: 'human',
      action: 'system:destroy',
      resource_type: 'system',
      resource_id: 'core',
      decision: 'DENY',
      request_context: { correlationId: 'init-4', ip: '10.0.0.44' },
      payload: { reason: 'Principal has no assigned roles for this tenant' }
    });

    await checkpointManager.createCheckpoint('tenant-alpha');
  };

  const uiHtml = loadUiHtml();

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = reqUrl.pathname;
    const addr = server.address();
    const listenPort = typeof addr === 'object' && addr ? addr.port : 4200;

    if (!isAllowedDesktopRequest(req.headers.host, req.headers.origin, listenPort)) {
      res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'FORBIDDEN', message: 'Invalid host or origin for local desktop server' }));
      return;
    }

    const sendJson = (statusCode: number, data: unknown) => {
      res.writeHead(statusCode, {
        'Content-Type': 'application/json; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Cache-Control': 'no-store'
      });
      res.end(JSON.stringify(data));
    };

    const sendError = (err: unknown) => {
      if (err instanceof RoleAuditError) {
        sendJson(err.statusCode, {
          error: err.code,
          message: err.message,
          ...(err instanceof InputValidationError && err.field ? { field: err.field } : {})
        });
        return;
      }
      if (err instanceof TypeError) {
        sendJson(400, { error: 'INPUT_VALIDATION_ERROR', message: err.message });
        return;
      }
      defaultLogger.error('Desktop server request error', { pathname, method: req.method, error: err });
      sendJson(500, {
        error: 'INTERNAL_ERROR',
        message: err instanceof Error ? err.message : 'Unexpected internal error'
      });
    };

    const readBody = (): Promise<any> => {
      return new Promise((resolve, reject) => {
        let size = 0;
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_BODY_BYTES) {
            req.destroy();
            reject(new InputValidationError(`Request payload exceeds ${MAX_BODY_BYTES} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        req.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          if (!raw.trim()) {
            resolve({});
            return;
          }
          try {
            resolve(JSON.parse(raw));
          } catch {
            reject(new InputValidationError('Malformed JSON request body'));
          }
        });
        req.on('error', reject);
      });
    };

    try {
      // Static UI
      if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Content-Security-Policy':
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
        });
        res.end(uiHtml);
        return;
      }

      // Overview KPIs
      if (req.method === 'GET' && pathname === '/api/overview') {
        const tenantId = reqUrl.searchParams.get('tenantId') || 'tenant-alpha';
        const validTenant = validateTenantId(tenantId, true);
        const events = await store.getEvents(validTenant);
        const allowCount = events.filter((e) => e.decision === 'ALLOW').length;
        const denyCount = events.filter((e) => e.decision === 'DENY').length;
        const verification = await verifier.verifyTenantChain(validTenant);
        const latestCheckpoint =
          validTenant === '*' ? null : await store.getLatestCheckpoint(validTenant);
        const verificationRuns = await store.getVerificationRuns(validTenant, 5);

        sendJson(200, {
          tenantId: validTenant,
          totalEvents: events.length,
          allowCount,
          denyCount,
          tenantCount: tenants.size,
          activeTenantCount: Array.from(tenants.values()).filter((t) => t.status === 'active').length,
          userCount: users.size,
          roleCount: rbac.listRoles(validTenant).length,
          policyCount: abac.getPolicies(validTenant).length,
          verification,
          latestCheckpoint,
          verificationRuns,
          metrics: defaultMetrics.getSnapshot()
        });
        return;
      }

      // Paginated & Filtered Audit Events
      if (req.method === 'GET' && pathname === '/api/events') {
        const tenantIdParam = reqUrl.searchParams.get('tenantId') || 'tenant-alpha';
        const tenantId = validateTenantId(tenantIdParam, true);
        const hasFilters =
          reqUrl.searchParams.has('limit') ||
          reqUrl.searchParams.has('offset') ||
          reqUrl.searchParams.has('search') ||
          reqUrl.searchParams.has('decision') ||
          reqUrl.searchParams.has('action') ||
          reqUrl.searchParams.has('principalId') ||
          reqUrl.searchParams.has('paginated');

        if (!hasFilters) {
          const events = await store.getEvents(tenantId);
          sendJson(200, events);
          return;
        }

        const { limit, offset } = validatePagination(
          reqUrl.searchParams.get('limit') ?? undefined,
          reqUrl.searchParams.get('offset') ?? undefined,
          500,
          25
        );
        const decisionParam = reqUrl.searchParams.get('decision');
        const decision =
          decisionParam === 'ALLOW' || decisionParam === 'DENY' ? decisionParam : undefined;
        const page = await store.queryEvents(tenantId, {
          limit,
          offset,
          ascending: false,
          decision,
          action: reqUrl.searchParams.get('action') || undefined,
          principalId: reqUrl.searchParams.get('principalId') || undefined,
          search: reqUrl.searchParams.get('search') || undefined
        });

        sendJson(200, page);
        return;
      }

      // Verify Chain
      if (req.method === 'GET' && pathname === '/api/verify') {
        const tenantId = validateTenantId(reqUrl.searchParams.get('tenantId') || 'tenant-alpha', true);
        const result = await verifier.verifyTenantChain(tenantId);
        sendJson(200, result);
        return;
      }

      // Checkpoints
      if (req.method === 'GET' && pathname === '/api/checkpoints') {
        const tenantId = validateTenantId(reqUrl.searchParams.get('tenantId') || 'tenant-alpha', true);
        const checkpoints = await store.getCheckpoints(tenantId, 25);
        sendJson(200, {
          checkpoints: checkpoints.map((cp) => ({
            ...cp,
            signatureValid: checkpointManager.verifyCheckpointSignature(cp)
          }))
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/checkpoints') {
        const body = await readBody();
        const tenantId = validateTenantId(body.tenantId || 'tenant-alpha');
        const checkpoint = await checkpointManager.createCheckpoint(tenantId);
        if (!checkpoint) {
          sendJson(404, { error: 'NOT_FOUND', message: `No audit events exist for "${tenantId}"` });
          return;
        }
        sendJson(201, {
          checkpoint: {
            ...checkpoint,
            signatureValid: checkpointManager.verifyCheckpointSignature(checkpoint)
          }
        });
        return;
      }

      // Evaluate RBAC + ABAC Decision
      if (req.method === 'POST' && pathname === '/api/evaluate') {
        const body = await readBody();
        const tenantId = validateTenantId(body.tenantId || 'tenant-alpha');
        const userId = validateIdentifier(body.userId || 'alice-mgr', 'userId');
        const action = assertNonEmptyString(body.action || 'invoice:read', 'action', 128);
        const resourceType = validateIdentifier(body.resourceType || 'invoice', 'resourceType');

        const registeredTenant = tenants.get(tenantId);
        const tenantStatus: TenantStatus = registeredTenant?.status || 'active';

        const roles =
          Array.isArray(body.roles) && body.roles[0] === 'unassigned'
            ? []
            : Array.isArray(body.roles)
            ? body.roles
            : ['manager'];

        const decision = await authz.check({
          subject: {
            id: userId,
            type: 'human',
            roles,
            attributes: {
              department: body.userDepartment || 'oncology',
              clearance: body.userClearance || 'standard'
            }
          },
          tenant: {
            tenantId,
            status: tenantStatus
          },
          action,
          resource: {
            type: resourceType,
            tenantId: body.resourceTenantId || tenantId,
            attributes: {
              department: body.resourceDepartment || 'oncology',
              classification: body.resourceClassification || 'internal'
            }
          },
          request: {
            correlationId: generateUuid(),
            ip: req.socket.remoteAddress
          }
        });

        await auditEngine.log({
          tenant_id: tenantId,
          principal_id: userId,
          principal_type: 'human',
          action,
          resource_type: resourceType,
          decision: decision.effect,
          policy_id: decision.policyId ?? null,
          policy_version: decision.policyVersion ?? null,
          request_context: {
            correlationId: generateUuid(),
            ip: req.socket.remoteAddress
          },
          payload: {
            reason: decision.reason,
            matchedConditions: decision.matchedConditions
          }
        });

        sendJson(200, { decision });
        return;
      }

      // Tenants Management
      if (req.method === 'GET' && pathname === '/api/tenants') {
        sendJson(200, { tenants: Array.from(tenants.values()) });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/tenants') {
        const body = await readBody();
        const tenantId = validateTenantId(body.tenantId);
        const name = assertNonEmptyString(body.name || tenantId, 'name', 256);
        const status: TenantStatus = body.status || 'active';
        if (!['active', 'suspended', 'pending'].includes(status)) {
          throw new InputValidationError('status must be active, suspended, or pending', 'status');
        }
        const now = new Date().toISOString();
        const record: TenantRecord = {
          tenantId,
          name,
          status,
          attributes: body.attributes && typeof body.attributes === 'object' ? body.attributes : {},
          createdAt: tenants.get(tenantId)?.createdAt || now,
          updatedAt: now
        };
        tenants.set(tenantId, record);

        await auditEngine.log({
          tenant_id: tenantId,
          principal_id: 'desktop-operator',
          principal_type: 'system',
          action: 'tenant:create',
          resource_type: 'tenant',
          resource_id: tenantId,
          decision: 'ALLOW',
          request_context: { correlationId: generateUuid(), ip: req.socket.remoteAddress },
          payload: { name, status }
        });

        sendJson(201, { tenant: record });
        return;
      }

      if (req.method === 'PATCH' && pathname === '/api/tenants') {
        const body = await readBody();
        const tenantId = validateTenantId(body.tenantId);
        const existing = tenants.get(tenantId);
        if (!existing) {
          sendJson(404, { error: 'NOT_FOUND', message: `Tenant "${tenantId}" not found` });
          return;
        }
        const status = body.status as TenantStatus;
        if (!['active', 'suspended', 'pending'].includes(status)) {
          throw new InputValidationError('status must be active, suspended, or pending', 'status');
        }
        const updated: TenantRecord = {
          ...existing,
          status,
          updatedAt: new Date().toISOString()
        };
        tenants.set(tenantId, updated);

        await auditEngine.log({
          tenant_id: tenantId,
          principal_id: 'desktop-operator',
          principal_type: 'system',
          action: status === 'suspended' ? 'tenant:suspend' : 'tenant:activate',
          resource_type: 'tenant',
          resource_id: tenantId,
          decision: 'ALLOW',
          request_context: { correlationId: generateUuid(), ip: req.socket.remoteAddress },
          payload: { status }
        });

        sendJson(200, { tenant: updated });
        return;
      }

      // Users & Roles Management
      if (req.method === 'GET' && pathname === '/api/roles') {
        const tenantId = reqUrl.searchParams.get('tenantId') || undefined;
        const roles = rbac.listRoles(tenantId).map((r) => ({
          ...r,
          effectivePermissions: rbac.getEffectivePermissions(r.name, r.tenantId || tenantId)
        }));
        sendJson(200, { roles });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/roles') {
        const body = await readBody();
        const name = validateIdentifier(body.name, 'name');
        const tenantId = body.tenantId && body.tenantId !== '*' ? validateTenantId(body.tenantId) : undefined;
        if (!Array.isArray(body.permissions) || body.permissions.length === 0) {
          throw new InputValidationError('permissions must be a non-empty array', 'permissions');
        }
        rbac.registerRole({
          name,
          description: typeof body.description === 'string' ? body.description.trim() : undefined,
          permissions: body.permissions,
          inherits: Array.isArray(body.inherits) ? body.inherits : undefined,
          tenantId
        });
        sendJson(201, { role: rbac.getRole(name, tenantId) });
        return;
      }

      if (req.method === 'DELETE' && pathname === '/api/roles') {
        const name = validateIdentifier(reqUrl.searchParams.get('name'), 'name');
        const tenantId = reqUrl.searchParams.get('tenantId') || undefined;
        const deleted = rbac.deleteRole(name, tenantId || undefined);
        sendJson(200, { deleted });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/users') {
        const tenantId = reqUrl.searchParams.get('tenantId') || '*';
        const bindings = rbac.listRoleBindings(tenantId);
        const list = Array.from(users.values()).filter(
          (u) => tenantId === '*' || u.tenantId === tenantId
        );
        sendJson(200, { users: list, bindings });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/users') {
        const body = await readBody();
        const id = validateIdentifier(body.id, 'id');
        const name = assertNonEmptyString(body.name || id, 'name', 128);
        const tenantId = validateTenantId(body.tenantId || 'tenant-alpha');
        const type = body.type === 'service' || body.type === 'system' ? body.type : 'human';
        const roles = Array.isArray(body.roles) ? body.roles.map(String) : ['viewer'];

        const user: DesktopUserRecord = {
          id,
          name,
          type,
          tenantId,
          roles,
          department: typeof body.department === 'string' ? body.department : 'general',
          clearance: typeof body.clearance === 'string' ? body.clearance : 'standard'
        };
        users.set(id, user);
        sendJson(201, { user });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/role-bindings') {
        const body = await readBody();
        const principalId = validateIdentifier(body.principalId, 'principalId');
        const roleName = validateIdentifier(body.roleName, 'roleName');
        const tenantId = validateTenantId(body.tenantId || 'tenant-alpha', true);
        rbac.registerRoleBinding({ principalId, roleName, tenantId });

        await auditEngine.log({
          tenant_id: tenantId === '*' ? 'tenant-alpha' : tenantId,
          principal_id: 'desktop-operator',
          principal_type: 'system',
          action: 'role:assign',
          resource_type: 'role_binding',
          resource_id: `${principalId}:${roleName}`,
          decision: 'ALLOW',
          request_context: { correlationId: generateUuid(), ip: req.socket.remoteAddress },
          payload: { principalId, roleName, tenantId }
        });

        sendJson(201, { success: true });
        return;
      }

      if (req.method === 'DELETE' && pathname === '/api/role-bindings') {
        const principalId = validateIdentifier(reqUrl.searchParams.get('principalId'), 'principalId');
        const roleName = validateIdentifier(reqUrl.searchParams.get('roleName'), 'roleName');
        const tenantId = validateTenantId(reqUrl.searchParams.get('tenantId') || 'tenant-alpha', true);
        const revoked = rbac.revokeRoleBinding(principalId, roleName, tenantId);
        sendJson(200, { revoked });
        return;
      }

      // ABAC Policies Management
      if (req.method === 'GET' && pathname === '/api/policies') {
        const tenantId = reqUrl.searchParams.get('tenantId') || undefined;
        sendJson(200, { policies: abac.getPolicies(tenantId) });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/policies') {
        const body = await readBody();
        const policy: Policy = {
          policyId: validateIdentifier(body.policyId, 'policyId'),
          version: Number.isInteger(body.version) ? body.version : 1,
          effect: body.effect === 'DENY' ? 'DENY' : 'ALLOW',
          tenantId: body.tenantId ? validateTenantId(body.tenantId, true) : '*',
          roles: Array.isArray(body.roles) && body.roles.length > 0 ? body.roles : undefined,
          actions: Array.isArray(body.actions) ? body.actions : [],
          resources: Array.isArray(body.resources) && body.resources.length > 0 ? body.resources : undefined,
          priority: typeof body.priority === 'number' ? body.priority : 10,
          conditions: Array.isArray(body.conditions) ? body.conditions : undefined,
          description: typeof body.description === 'string' ? body.description : undefined,
          disabled: Boolean(body.disabled)
        };
        abac.registerPolicy(policy);

        await auditEngine.log({
          tenant_id: policy.tenantId && policy.tenantId !== '*' ? policy.tenantId : 'tenant-alpha',
          principal_id: 'desktop-operator',
          principal_type: 'system',
          action: 'policy:create',
          resource_type: 'policy',
          resource_id: `${policy.policyId}:v${policy.version}`,
          decision: 'ALLOW',
          request_context: { correlationId: generateUuid(), ip: req.socket.remoteAddress },
          payload: { policyId: policy.policyId, effect: policy.effect, actions: policy.actions }
        });

        sendJson(201, { policy });
        return;
      }

      if (req.method === 'PATCH' && pathname === '/api/policies') {
        const body = await readBody();
        const policyId = validateIdentifier(body.policyId, 'policyId');
        const version = Number(body.version ?? 1);
        const disabled = Boolean(body.disabled);
        const updated = abac.setPolicyDisabled(policyId, version, disabled);
        if (!updated) {
          sendJson(404, { error: 'NOT_FOUND', message: `Policy "${policyId}" v${version} not found` });
          return;
        }
        sendJson(200, { updated: true, policyId, version, disabled });
        return;
      }

      if (req.method === 'DELETE' && pathname === '/api/policies') {
        const policyId = validateIdentifier(reqUrl.searchParams.get('policyId'), 'policyId');
        const versionParam = reqUrl.searchParams.get('version');
        const version = versionParam ? Number(versionParam) : undefined;
        const removed = abac.removePolicy(policyId, version);
        sendJson(200, { removed });
        return;
      }

      // Data Masking Sandbox
      if (req.method === 'POST' && pathname === '/api/mask') {
        const body = await readBody();
        if (body.payload === undefined) {
          throw new InputValidationError('payload is required', 'payload');
        }
        const masked = masker.mask(body.payload);
        sendJson(200, { masked });
        return;
      }

      // Tamper Lab
      if (req.method === 'POST' && pathname === '/api/tamper') {
        const body = await readBody();
        const attackType = body.attackType;
        const tenantId = validateTenantId(body.tenantId || 'tenant-alpha');
        const events = await store.getEvents(tenantId);

        if (attackType === 'reset') {
          store.clear();
          await seedInitialData();
          sendJson(200, { success: true, message: 'Audit store and checkpoints restored to clean baseline' });
          return;
        }

        if (events.length === 0) {
          sendJson(400, { error: 'NO_EVENTS', message: 'No events to tamper with. Reset chain first.' });
          return;
        }

        if (attackType === 'modify') {
          const target = events[1] || events[0]!;
          store.tamperModifyEvent(target.audit_id, (ev) => {
            ev.masked_payload = { ...ev.masked_payload, TAMPERED_FIELD: 'MALICIOUS_MODIFICATION' };
          });
          sendJson(200, { success: true, message: `Modified payload of audit event "${target.audit_id}"` });
          return;
        }

        if (attackType === 'delete') {
          const target = events[1] || events[0]!;
          store.tamperDeleteEvent(target.audit_id);
          sendJson(200, { success: true, message: `Deleted event "${target.audit_id}" from chain` });
          return;
        }

        if (attackType === 'delete_tail') {
          const target = events[events.length - 1]!;
          store.tamperDeleteEvent(target.audit_id);
          sendJson(200, { success: true, message: `Truncated tail event "${target.audit_id}" from storage` });
          return;
        }

        if (attackType === 'insert') {
          store.tamperInsertEvent(1, {
            audit_id: generateUuid(),
            tenant_id: tenantId,
            timestamp: new Date().toISOString(),
            principal_id: 'hacker',
            principal_type: 'human',
            action: 'admin:backdoor',
            resource_type: 'system',
            resource_id: null,
            decision: 'ALLOW',
            policy_id: null,
            policy_version: null,
            request_context: { correlationId: 'rogue-injection' },
            masked_payload: null,
            previous_hash: 'forged_previous_hash',
            event_hash: 'forged_event_hash',
            schema_version: '1.0.0'
          });
          sendJson(200, { success: true, message: 'Injected rogue unauthorized event into index 1' });
          return;
        }

        if (attackType === 'reorder') {
          if (events.length >= 2) {
            store.tamperReorderEvents(0, 1);
            sendJson(200, { success: true, message: 'Swapped event 0 and event 1 order' });
          } else {
            sendJson(400, { error: 'INSUFFICIENT_EVENTS', message: 'Need at least 2 events to reorder' });
          }
          return;
        }

        sendJson(400, { error: 'UNKNOWN_ATTACK', message: 'Unknown attack type' });
        return;
      }

      // Benchmark
      if (req.method === 'POST' && pathname === '/api/benchmark') {
        const body = await readBody();
        const rate = Number(body.rate ?? 100);
        if (!Number.isInteger(rate) || rate < 10 || rate > 5000) {
          throw new InputValidationError('rate must be an integer between 10 and 5000', 'rate');
        }
        const result = await runRateBenchmark(rate, 1);
        sendJson(200, result);
        return;
      }

      sendJson(404, { error: 'NOT_FOUND', message: `Route ${req.method} ${pathname} not found` });
    } catch (err) {
      sendError(err);
    }
  });

  return {
    server,
    store,
    auditEngine,
    verifier,
    checkpointManager,
    rbac,
    abac,
    authz,
    seedInitialData
  };
}

// Start standalone desktop server when launched directly (not during Vitest imports)
if (!process.env.VITEST) {
  const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 4200;
  const ctx = createDesktopServer();

  ctx.seedInitialData().then(() => {
    ctx.server.listen(PORT, '127.0.0.1', () => {
      const appUrl = `http://127.0.0.1:${PORT}`;
      console.log('\n=============================================================');
      console.log(' TRUSTLEDGER — IDENTITY & AUDIT CONTROL CENTER');
      console.log(` Running Desktop Console at: ${appUrl}`);
      console.log(' Press Ctrl+C in this window to stop.');
      console.log('=============================================================\n');

      if (process.platform === 'win32' && process.env.NO_BROWSER !== 'true') {
        exec(`start ${appUrl}`, () => {});
      }
    });
  });
}
