import express, { type Request, type Response, type NextFunction } from 'express';
import {
  type AuditStore,
  type TenantRecord,
  type TenantStatus,
  ConfigurationError,
  InputValidationError,
  RoleAuditError,
  assertNonEmptyString,
  validateIdentifier,
  validateIsoTimestamp,
  validatePagination,
  validateTenantId,
  defaultMetrics,
  defaultLogger
} from '@role-audit/core';
import { DataMasker } from '@role-audit/masking';
import { RbacEngine } from '@role-audit/rbac';
import { AbacEngine, AuthorizationEngine } from '@role-audit/abac';
import {
  AuditChainEngine,
  AuditChainVerifier,
  CheckpointManager,
  identityMiddleware,
  createJwtIdentityAdapter,
  authorize,
  auditMiddleware,
  MemoryAuditStore,
  type IdentityAdapterOptions
} from '@role-audit/audit';
import { getOpenApiSpec, renderDocsHtml } from './openapi.js';

export interface AppOptions {
  store?: AuditStore;
  /** Enables caller-controlled demo headers. Forbidden in NODE_ENV=production. */
  allowInsecureDemoIdentity?: boolean;
  /** Optional trusted identity adapter (e.g., JWT or custom IdP). */
  identity?: IdentityAdapterOptions;
  /** Optional HS256 JWT secret to enable built-in Bearer JWT authentication. */
  jwtSecret?: string;
  /** Optional HMAC secret for signed audit checkpoints. */
  checkpointSecret?: string;
  /** Optional HMAC secret for deterministic PII pseudonymization. */
  pseudonymizationKey?: string;
}

export function createApp(options: AppOptions = {}) {
  if (options.allowInsecureDemoIdentity && process.env.NODE_ENV === 'production') {
    throw new ConfigurationError(
      'allowInsecureDemoIdentity cannot be enabled when NODE_ENV=production'
    );
  }

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '256kb' }));

  // Baseline security headers
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // 1. Audit Store, Masker & Checkpoints
  const auditStore = options.store || new MemoryAuditStore();
  const masker = new DataMasker({
    sensitiveFieldNames: ['creditCard', 'password', 'token', 'ssn'],
    pseudonymizeFields: ['customerEmail', 'email'],
    pseudonymizationKey: options.pseudonymizationKey
  });

  const auditEngine = new AuditChainEngine({
    store: auditStore,
    masker,
    strictMode: true
  });

  const verifier = new AuditChainVerifier(auditStore);
  const checkpointManager = new CheckpointManager(auditStore, options.checkpointSecret);

  // 2. RBAC Engine Setup
  const rbacEngine = new RbacEngine();

  // 3. ABAC Engine Setup
  const abacEngine = new AbacEngine();

  abacEngine.registerPolicies([
    {
      policyId: 'invoice-access',
      version: 1,
      effect: 'ALLOW',
      tenantId: '*',
      actions: ['invoice:read', 'invoice:create'],
      resources: ['invoice'],
      roles: ['manager', 'admin', 'finance_manager', 'viewer'],
      conditions: [
        {
          attribute: 'resource.tenantId',
          operator: 'equals',
          value: 'tenant.tenantId',
          description: 'Tenant isolation: resource must belong to caller tenant'
        }
      ]
    },
    {
      policyId: 'patient-department-match',
      version: 2,
      effect: 'ALLOW',
      tenantId: 'tenant-healthcare',
      actions: ['patient:read', 'patient:update'],
      resources: ['patient'],
      roles: ['manager', 'admin', 'analyst', 'viewer'],
      conditions: [
        {
          attribute: 'resource.attributes.department',
          operator: 'equals',
          value: 'subject.attributes.department',
          description: 'Department matching ABAC rule'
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
      roles: ['analyst', 'manager', 'admin']
    },
    {
      policyId: 'audit-admin-policy',
      version: 1,
      effect: 'ALLOW',
      tenantId: '*',
      actions: ['audit:read', 'audit:verify', 'audit:checkpoint'],
      resources: ['audit'],
      roles: ['auditor', 'admin']
    },
    {
      policyId: 'control-plane-read-policy',
      version: 1,
      effect: 'ALLOW',
      tenantId: '*',
      actions: ['policy:read', 'role:read', 'tenant:read'],
      resources: ['policy', 'role', 'tenant'],
      roles: ['auditor', 'admin']
    },
    {
      policyId: 'control-plane-admin-policy',
      version: 1,
      effect: 'ALLOW',
      tenantId: '*',
      actions: ['policy:create', 'policy:update', 'role:create', 'role:delete', 'tenant:create', 'tenant:update'],
      resources: ['policy', 'role', 'tenant'],
      roles: ['admin']
    },
    {
      policyId: 'deny-confidential-without-clearance',
      version: 1,
      effect: 'DENY',
      tenantId: '*',
      actions: ['*'],
      resources: ['*'],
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
      description: 'Explicit DENY if top-secret classification without matching clearance'
    }
  ]);

  // Tenant registry (in-memory mirror with initial default tenants)
  const tenants = new Map<string, TenantRecord>();
  const nowIso = new Date().toISOString();
  for (const tid of ['tenant-alpha', 'tenant-healthcare', 'default-tenant']) {
    tenants.set(tid, {
      tenantId: tid,
      name: tid,
      status: 'active',
      createdAt: nowIso,
      updatedAt: nowIso
    });
  }

  // 4. Combined Authorization Engine (RBAC + ABAC + Multi-Tenant Isolation)
  const authzEngine = new AuthorizationEngine({
    rbac: rbacEngine,
    abac: abacEngine,
    strategy: 'RBAC_AND_ABAC',
    enforceTenantIsolation: true
  });

  // 5. Identity Middleware Resolution (fail closed by default)
  let identityOptions: IdentityAdapterOptions = {};
  if (options.identity) {
    identityOptions = options.identity;
  } else if (options.jwtSecret) {
    identityOptions = createJwtIdentityAdapter({
      secret: options.jwtSecret,
      allowAnonymousWithoutToken: true
    });
  } else if (options.allowInsecureDemoIdentity) {
    identityOptions = {
      resolvePrincipal: (req) => {
        const userId = (req.headers['x-user-id'] as string) || 'alice-mgr';
        const rolesHeader = req.headers['x-user-roles'] as string;
        const roles = rolesHeader ? rolesHeader.split(',').map((r) => r.trim()) : ['manager'];
        const dept = (req.headers['x-user-department'] as string) || 'oncology';
        const clearance = (req.headers['x-user-clearance'] as string) || 'standard';

        return {
          id: userId,
          type: 'human',
          roles,
          attributes: {
            department: dept,
            clearance
          }
        };
      },
      resolveTenant: (req) => {
        const tenantId = (req.headers['x-tenant-id'] as string) || 'tenant-alpha';
        const registered = tenants.get(tenantId);
        const headerStatus = req.headers['x-tenant-status'] as TenantStatus | undefined;
        const status: TenantStatus = headerStatus || registered?.status || 'active';
        return { tenantId, status };
      }
    };
  }

  app.use(identityMiddleware(identityOptions));

  // Global Audit Interceptor
  app.use(
    auditMiddleware({
      auditEngine,
      includeRequestBody: true
    })
  );

  // ---------------- DOCUMENTATION & HEALTH ----------------

  app.get('/health', (req: Request, res: Response) => {
    res.json({
      status: 'UP',
      timestamp: new Date().toISOString(),
      metrics: defaultMetrics.getSnapshot()
    });
  });

  app.get('/openapi.json', (req: Request, res: Response) => {
    res.json(getOpenApiSpec(`${req.protocol}://${req.get('host') || 'localhost:3000'}`));
  });

  app.get('/docs', (_req: Request, res: Response) => {
    res.type('html').send(renderDocsHtml());
  });

  // ---------------- BUSINESS ROUTES ----------------

  app.get(
    '/api/invoices',
    authorize({
      action: 'invoice:read',
      resource: 'invoice',
      authzEngine,
      auditEngine
    }),
    (_req: Request, res: Response) => {
      res.json({
        invoices: [
          { id: 'inv-101', amount: 500.0, status: 'PAID' },
          { id: 'inv-102', amount: 1200.5, status: 'PENDING' }
        ]
      });
    }
  );

  app.post(
    '/api/invoices',
    authorize({
      action: 'invoice:create',
      resource: 'invoice',
      authzEngine,
      auditEngine
    }),
    (req: Request, res: Response) => {
      const body = req.body || {};
      if (body.amount !== undefined && (typeof body.amount !== 'number' || !Number.isFinite(body.amount) || body.amount < 0)) {
        throw new InputValidationError('amount must be a non-negative finite number', 'amount');
      }
      const invoiceId = body.invoiceId !== undefined ? validateIdentifier(body.invoiceId, 'invoiceId') : 'inv-999';

      req.auditPayload = {
        invoiceId,
        amount: body.amount,
        customerEmail: body.customerEmail,
        creditCard: body.creditCard,
        cvv: body.cvv,
        billingAddress: body.billingAddress
      };

      res.status(201).json({
        success: true,
        message: 'Invoice created successfully',
        invoiceId
      });
    }
  );

  app.get(
    '/api/patients/:id',
    authorize({
      action: 'patient:read',
      resource: (req) => ({
        type: 'patient',
        id: validateIdentifier(req.params.id, 'id'),
        tenantId: req.securityContext?.tenant.tenantId,
        attributes: {
          department:
            req.query.department !== undefined
              ? validateIdentifier(req.query.department, 'department')
              : 'oncology'
        }
      }),
      authzEngine,
      auditEngine
    }),
    (req: Request, res: Response) => {
      res.json({
        patientId: req.params.id,
        department: req.query.department || 'oncology',
        diagnosis: 'Stage 1 Recovery Plan'
      });
    }
  );

  app.post(
    '/api/export',
    authorize({
      action: 'data:export',
      resource: 'data',
      authzEngine,
      auditEngine
    }),
    (_req: Request, res: Response) => {
      res.json({
        exportJobId: 'export-777',
        status: 'PROCESSING'
      });
    }
  );

  // ---------------- AUDIT & INTEGRITY ROUTES ----------------

  app.get(
    '/api/audit/events',
    authorize({
      action: 'audit:read',
      resource: 'audit',
      authzEngine,
      auditEngine
    }),
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const tenantId = req.securityContext?.tenant.tenantId || 'tenant-alpha';
        const hasPaginationOrFilter =
          req.query.limit !== undefined ||
          req.query.offset !== undefined ||
          req.query.decision !== undefined ||
          req.query.action !== undefined ||
          req.query.principalId !== undefined ||
          req.query.resourceType !== undefined ||
          req.query.search !== undefined ||
          req.query.from !== undefined ||
          req.query.to !== undefined;

        if (!hasPaginationOrFilter) {
          const events = await auditStore.getEvents(tenantId);
          res.json({
            tenantId,
            count: events.length,
            total: events.length,
            events
          });
          return;
        }

        const { limit, offset } = validatePagination(req.query.limit, req.query.offset);
        const decision =
          req.query.decision !== undefined
            ? (assertNonEmptyString(req.query.decision, 'decision', 16).toUpperCase() as 'ALLOW' | 'DENY')
            : undefined;
        if (decision && decision !== 'ALLOW' && decision !== 'DENY') {
          throw new InputValidationError('decision must be ALLOW or DENY', 'decision');
        }

        const fromTimestamp =
          req.query.from !== undefined ? validateIsoTimestamp(req.query.from, 'from') : undefined;
        const toTimestamp =
          req.query.to !== undefined ? validateIsoTimestamp(req.query.to, 'to') : undefined;

        const queryOpts = {
          limit,
          offset,
          decision,
          action: req.query.action ? assertNonEmptyString(req.query.action, 'action', 128) : undefined,
          principalId: req.query.principalId ? assertNonEmptyString(req.query.principalId, 'principalId', 128) : undefined,
          resourceType: req.query.resourceType ? assertNonEmptyString(req.query.resourceType, 'resourceType', 128) : undefined,
          search: req.query.search ? assertNonEmptyString(req.query.search, 'search', 128) : undefined,
          fromTimestamp,
          toTimestamp
        };

        if (auditStore.queryEvents) {
          const page = await auditStore.queryEvents(tenantId, queryOpts);
          res.json({
            tenantId,
            count: page.events.length,
            total: page.total,
            limit: page.limit,
            offset: page.offset,
            events: page.events
          });
        } else {
          const events = await auditStore.getEvents(tenantId, queryOpts);
          const total = await auditStore.countEvents(tenantId);
          res.json({
            tenantId,
            count: events.length,
            total,
            limit,
            offset,
            events
          });
        }
      } catch (err) {
        next(err);
      }
    }
  );

  app.get(
    '/api/audit/verify',
    authorize({
      action: 'audit:verify',
      resource: 'audit',
      authzEngine,
      auditEngine
    }),
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const tenantId = req.securityContext?.tenant.tenantId || 'tenant-alpha';
        const result = await verifier.verifyTenantChain(tenantId);
        res.json(result);
      } catch (err) {
        next(err);
      }
    }
  );

  app.get(
    '/api/audit/checkpoints',
    authorize({
      action: 'audit:read',
      resource: 'audit',
      authzEngine,
      auditEngine
    }),
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const tenantId = req.securityContext?.tenant.tenantId || 'tenant-alpha';
        const checkpoints = auditStore.getCheckpoints
          ? await auditStore.getCheckpoints(tenantId, 25)
          : [];
        res.json({ tenantId, checkpoints });
      } catch (err) {
        next(err);
      }
    }
  );

  app.post(
    '/api/audit/checkpoints',
    authorize({
      action: 'audit:checkpoint',
      resource: 'audit',
      authzEngine,
      auditEngine
    }),
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const tenantId = req.securityContext?.tenant.tenantId || 'tenant-alpha';
        const checkpoint = await checkpointManager.createCheckpoint(tenantId);
        if (!checkpoint) {
          res.status(404).json({
            error: 'NOT_FOUND',
            message: `No audit events exist yet for tenant "${tenantId}"`
          });
          return;
        }
        res.status(201).json({ checkpoint });
      } catch (err) {
        next(err);
      }
    }
  );

  // ---------------- CONTROL PLANE: ROLES, POLICIES & TENANTS ----------------

  app.get(
    '/api/roles',
    authorize({ action: 'role:read', resource: 'role', authzEngine, auditEngine }),
    (req: Request, res: Response) => {
      const tenantId = req.securityContext?.tenant.tenantId;
      res.json({ roles: rbacEngine.listRoles(tenantId) });
    }
  );

  app.post(
    '/api/roles',
    authorize({ action: 'role:create', resource: 'role', authzEngine, auditEngine }),
    (req: Request, res: Response) => {
      const body = req.body || {};
      const name = validateIdentifier(body.name, 'name');
      if (!Array.isArray(body.permissions) || body.permissions.length === 0) {
        throw new InputValidationError('permissions must be a non-empty array', 'permissions');
      }
      const tenantId = req.securityContext?.tenant.tenantId;
      rbacEngine.registerRole({
        name,
        description: typeof body.description === 'string' ? body.description.slice(0, 500) : undefined,
        permissions: body.permissions,
        inherits: Array.isArray(body.inherits) ? body.inherits : undefined,
        tenantId
      });
      res.status(201).json({ success: true, role: rbacEngine.getRole(name, tenantId) });
    }
  );

  app.get(
    '/api/role-bindings',
    authorize({ action: 'role:read', resource: 'role', authzEngine, auditEngine }),
    (req: Request, res: Response) => {
      const tenantId = req.securityContext?.tenant.tenantId;
      res.json({ bindings: rbacEngine.listRoleBindings(tenantId) });
    }
  );

  app.post(
    '/api/role-bindings',
    authorize({ action: 'role:create', resource: 'role', authzEngine, auditEngine }),
    (req: Request, res: Response) => {
      const body = req.body || {};
      const principalId = validateIdentifier(body.principalId, 'principalId');
      const roleName = validateIdentifier(body.roleName, 'roleName');
      const tenantId = req.securityContext?.tenant.tenantId || 'tenant-alpha';
      const expiresAt = body.expiresAt ? validateIsoTimestamp(body.expiresAt, 'expiresAt') : undefined;
      rbacEngine.registerRoleBinding({ principalId, roleName, tenantId, expiresAt });
      res.status(201).json({ success: true, binding: { principalId, roleName, tenantId, expiresAt } });
    }
  );

  app.delete(
    '/api/role-bindings',
    authorize({ action: 'role:delete', resource: 'role', authzEngine, auditEngine }),
    (req: Request, res: Response) => {
      const principalId = validateIdentifier(req.query.principalId, 'principalId');
      const roleName = validateIdentifier(req.query.roleName, 'roleName');
      const tenantId = req.securityContext?.tenant.tenantId || 'tenant-alpha';
      const removed = rbacEngine.revokeRoleBinding(principalId, roleName, tenantId);
      res.json({ success: removed });
    }
  );

  app.get(
    '/api/policies',
    authorize({ action: 'policy:read', resource: 'policy', authzEngine, auditEngine }),
    (req: Request, res: Response) => {
      const tenantId = req.securityContext?.tenant.tenantId;
      res.json({ policies: abacEngine.getPolicies(tenantId) });
    }
  );

  app.post(
    '/api/policies',
    authorize({ action: 'policy:create', resource: 'policy', authzEngine, auditEngine }),
    (req: Request, res: Response) => {
      const body = req.body || {};
      const policyId = validateIdentifier(body.policyId, 'policyId');
      const tenantId = req.securityContext?.tenant.tenantId || '*';
      const policy = {
        ...body,
        policyId,
        version: body.version ?? 1,
        tenantId
      };
      abacEngine.registerPolicy(policy);
      res.status(201).json({ success: true, policy });
    }
  );

  app.patch(
    '/api/policies/:policyId',
    authorize({ action: 'policy:update', resource: 'policy', authzEngine, auditEngine }),
    (req: Request, res: Response) => {
      const policyId = validateIdentifier(req.params.policyId, 'policyId');
      const version = Number(req.body?.version ?? 1);
      const disabled = Boolean(req.body?.disabled);
      const updated = abacEngine.setPolicyDisabled(policyId, version, disabled);
      if (!updated) {
        res.status(404).json({ error: 'NOT_FOUND', message: `Policy ${policyId} v${version} not found` });
        return;
      }
      res.json({ success: true, policyId, version, disabled });
    }
  );

  app.get(
    '/api/tenants',
    authorize({ action: 'tenant:read', resource: 'tenant', authzEngine, auditEngine }),
    (_req: Request, res: Response) => {
      res.json({ tenants: Array.from(tenants.values()) });
    }
  );

  app.post(
    '/api/tenants',
    authorize({ action: 'tenant:create', resource: 'tenant', authzEngine, auditEngine }),
    (req: Request, res: Response) => {
      const body = req.body || {};
      const tenantId = validateTenantId(body.tenantId);
      const status: TenantStatus = body.status || 'active';
      if (!['active', 'suspended', 'pending'].includes(status)) {
        throw new InputValidationError('status must be active, suspended, or pending', 'status');
      }
      const now = new Date().toISOString();
      const record: TenantRecord = {
        tenantId,
        name: typeof body.name === 'string' && body.name.trim() ? body.name.trim() : tenantId,
        status,
        attributes: body.attributes && typeof body.attributes === 'object' ? body.attributes : undefined,
        createdAt: tenants.get(tenantId)?.createdAt || now,
        updatedAt: now
      };
      tenants.set(tenantId, record);
      res.status(201).json({ success: true, tenant: record });
    }
  );

  app.patch(
    '/api/tenants/:tenantId',
    authorize({ action: 'tenant:update', resource: 'tenant', authzEngine, auditEngine }),
    (req: Request, res: Response) => {
      const tenantId = validateTenantId(req.params.tenantId);
      const existing = tenants.get(tenantId);
      if (!existing) {
        res.status(404).json({ error: 'NOT_FOUND', message: `Tenant "${tenantId}" not found` });
        return;
      }
      const status = req.body?.status as TenantStatus | undefined;
      if (status && !['active', 'suspended', 'pending'].includes(status)) {
        throw new InputValidationError('status must be active, suspended, or pending', 'status');
      }
      const updated: TenantRecord = {
        ...existing,
        name: typeof req.body?.name === 'string' && req.body.name.trim() ? req.body.name.trim() : existing.name,
        status: status || existing.status,
        updatedAt: new Date().toISOString()
      };
      tenants.set(tenantId, updated);
      res.json({ success: true, tenant: updated });
    }
  );

  // ---------------- ERROR HANDLER ----------------

  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    const requestId = req.securityContext?.requestId;

    if (err instanceof RoleAuditError) {
      res.status(err.statusCode).json({
        error: err.code,
        message: err.message,
        ...(err instanceof InputValidationError && err.field ? { field: err.field } : {}),
        requestId
      });
      return;
    }

    if (err instanceof SyntaxError && 'body' in err) {
      res.status(400).json({
        error: 'INVALID_JSON',
        message: 'Malformed JSON request body',
        requestId
      });
      return;
    }

    defaultLogger.error('Unhandled API error', {
      requestId,
      path: req.originalUrl,
      method: req.method,
      error: err
    });

    res.status(500).json({
      error: 'INTERNAL_ERROR',
      message:
        process.env.NODE_ENV === 'production'
          ? 'An unexpected internal error occurred'
          : err instanceof Error
          ? err.message
          : 'Internal server error',
      requestId
    });
  });

  return { app, auditStore, auditEngine, verifier, authzEngine, rbacEngine, abacEngine, checkpointManager, tenants };
}
