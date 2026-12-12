export function getOpenApiSpec(serverUrl = 'http://localhost:3000') {
  return {
    openapi: '3.1.0',
    info: {
      title: 'TrustLedger Identity, Authorization & Audit Log API',
      version: '1.1.0',
      description:
        'Multi-tenant RBAC/ABAC authorization, privacy-aware PII masking, and SHA-256 tamper-evident audit logging API.',
      license: {
        name: 'Apache-2.0'
      }
    },
    servers: [{ url: serverUrl, description: 'Reference Server' }],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
          description: 'HS256 signed JWT containing sub, tenantId, and roles claims.'
        },
        apiKeyAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'x-api-key',
          description: 'Service-to-service API key credential.'
        }
      },
      schemas: {
        ErrorResponse: {
          type: 'object',
          required: ['error', 'message'],
          properties: {
            error: { type: 'string' },
            message: { type: 'string' },
            field: { type: 'string' },
            requestId: { type: 'string' }
          }
        },
        InvoiceCreateRequest: {
          type: 'object',
          required: ['amount'],
          properties: {
            invoiceId: { type: 'string', example: 'inv-888' },
            amount: { type: 'number', minimum: 0, example: 199.99 },
            customerEmail: { type: 'string', format: 'email' },
            creditCard: { type: 'string' },
            cvv: { type: 'string' },
            billingAddress: { type: 'string' }
          }
        },
        AuditEvent: {
          type: 'object',
          properties: {
            audit_id: { type: 'string', format: 'uuid' },
            tenant_id: { type: 'string' },
            timestamp: { type: 'string', format: 'date-time' },
            principal_id: { type: 'string' },
            principal_type: { type: 'string', enum: ['human', 'service', 'system', 'anonymous'] },
            action: { type: 'string' },
            resource_type: { type: 'string' },
            resource_id: { type: ['string', 'null'] },
            decision: { type: 'string', enum: ['ALLOW', 'DENY'] },
            previous_hash: { type: 'string' },
            event_hash: { type: 'string' },
            masked_payload: { type: ['object', 'null'] }
          }
        },
        VerificationResult: {
          type: 'object',
          properties: {
            tenant_id: { type: 'string' },
            verified: { type: 'boolean' },
            total_events: { type: 'integer' },
            genesis_hash: { type: 'string' },
            head_hash: { type: ['string', 'null'] },
            verified_against_head: { type: 'boolean' },
            verified_against_checkpoint: { type: 'boolean' },
            warnings: { type: 'array', items: { type: 'string' } },
            duration_ms: { type: 'number' },
            checked_at: { type: 'string', format: 'date-time' }
          }
        }
      }
    },
    security: [{ bearerAuth: [] }, { apiKeyAuth: [] }],
    paths: {
      '/health': {
        get: {
          summary: 'Service health and metrics snapshot',
          security: [],
          responses: {
            '200': { description: 'Service is healthy' }
          }
        }
      },
      '/api/invoices': {
        get: {
          summary: 'List invoices (requires invoice:read)',
          responses: {
            '200': { description: 'Invoice list' },
            '401': { description: 'Unauthenticated' },
            '403': { description: 'Forbidden' }
          }
        },
        post: {
          summary: 'Create invoice with automatic PII/PCI masking in audit log (requires invoice:create)',
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/InvoiceCreateRequest' }
              }
            }
          },
          responses: {
            '201': { description: 'Invoice created' },
            '400': { description: 'Validation error' },
            '403': { description: 'Forbidden' }
          }
        }
      },
      '/api/patients/{id}': {
        get: {
          summary: 'Get patient record enforcing ABAC department match (requires patient:read)',
          parameters: [
            { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
            { name: 'department', in: 'query', required: false, schema: { type: 'string' } }
          ],
          responses: {
            '200': { description: 'Patient record' },
            '400': { description: 'Validation error' },
            '403': { description: 'Forbidden' }
          }
        }
      },
      '/api/export': {
        post: {
          summary: 'Request data export (requires data:export)',
          responses: {
            '200': { description: 'Export job queued' },
            '403': { description: 'Forbidden' }
          }
        }
      },
      '/api/audit/events': {
        get: {
          summary: 'Query tenant audit events with filtering and pagination (requires audit:read)',
          parameters: [
            { name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 500 } },
            { name: 'offset', in: 'query', schema: { type: 'integer', minimum: 0 } },
            { name: 'decision', in: 'query', schema: { type: 'string', enum: ['ALLOW', 'DENY'] } },
            { name: 'action', in: 'query', schema: { type: 'string' } },
            { name: 'principalId', in: 'query', schema: { type: 'string' } },
            { name: 'resourceType', in: 'query', schema: { type: 'string' } },
            { name: 'search', in: 'query', schema: { type: 'string' } },
            { name: 'from', in: 'query', schema: { type: 'string', format: 'date-time' } },
            { name: 'to', in: 'query', schema: { type: 'string', format: 'date-time' } }
          ],
          responses: {
            '200': { description: 'Paginated audit events' },
            '400': { description: 'Invalid query parameters' },
            '403': { description: 'Forbidden' }
          }
        }
      },
      '/api/audit/verify': {
        get: {
          summary: 'Verify SHA-256 hash chain integrity for caller tenant (requires audit:verify)',
          responses: {
            '200': {
              description: 'Verification report',
              content: {
                'application/json': { schema: { $ref: '#/components/schemas/VerificationResult' } }
              }
            },
            '403': { description: 'Forbidden' }
          }
        }
      },
      '/api/audit/checkpoints': {
        get: {
          summary: 'List signed audit checkpoints (requires audit:read)',
          responses: { '200': { description: 'Checkpoint list' } }
        },
        post: {
          summary: 'Create a signed audit checkpoint anchor (requires audit:checkpoint)',
          responses: { '201': { description: 'Checkpoint created' } }
        }
      },
      '/api/roles': {
        get: { summary: 'List RBAC roles (requires role:read)', responses: { '200': { description: 'Roles' } } },
        post: { summary: 'Register RBAC role (requires role:create)', responses: { '201': { description: 'Role saved' } } }
      },
      '/api/role-bindings': {
        get: { summary: 'List tenant role bindings (requires role:read)', responses: { '200': { description: 'Bindings' } } },
        post: { summary: 'Assign role binding (requires role:create)', responses: { '201': { description: 'Binding saved' } } },
        delete: { summary: 'Revoke role binding (requires role:delete)', responses: { '200': { description: 'Binding revoked' } } }
      },
      '/api/policies': {
        get: { summary: 'List ABAC policies (requires policy:read)', responses: { '200': { description: 'Policies' } } },
        post: { summary: 'Create or update ABAC policy (requires policy:create)', responses: { '201': { description: 'Policy registered' } } }
      },
      '/api/policies/{policyId}': {
        patch: {
          summary: 'Enable or disable an ABAC policy version (requires policy:update)',
          parameters: [{ name: 'policyId', in: 'path', required: true, schema: { type: 'string' } }],
          responses: { '200': { description: 'Policy updated' } }
        }
      },
      '/api/tenants': {
        get: { summary: 'List registered tenants (requires tenant:read)', responses: { '200': { description: 'Tenants' } } },
        post: { summary: 'Register tenant (requires tenant:create)', responses: { '201': { description: 'Tenant created' } } }
      },
      '/api/tenants/{tenantId}': {
        patch: {
          summary: 'Update tenant status (requires tenant:update)',
          parameters: [{ name: 'tenantId', in: 'path', required: true, schema: { type: 'string' } }],
          responses: { '200': { description: 'Tenant updated' } }
        }
      }
    }
  };
}

export function renderDocsHtml(): string {
  const specJson = JSON.stringify(getOpenApiSpec(), null, 2);
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>TrustLedger API Documentation (OpenAPI 3.1)</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }
    .wrap { max-width: 1080px; margin: 0 auto; }
    h1 { margin: 0 0 8px; font-size: 26px; color: #f8fafc; }
    p { color: #94a3b8; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; background: rgba(16,185,129,0.15); color: #34d399; font-size: 12px; font-weight: 600; }
    .endpoint { background: #111827; border: 1px solid #1e293b; border-radius: 10px; padding: 14px 18px; margin-bottom: 12px; }
    .method { display: inline-block; min-width: 64px; text-align: center; font-weight: 700; font-size: 12px; padding: 3px 8px; border-radius: 6px; margin-right: 10px; background: #1d4ed8; color: #fff; }
    .method.POST { background: #047857; }
    .method.PATCH { background: #b45309; }
    .method.DELETE { background: #b91c1c; }
    .path { font-family: ui-monospace, monospace; font-size: 14px; color: #f8fafc; }
    .summary { color: #94a3b8; font-size: 13px; margin-top: 6px; }
    pre { background: #020617; border: 1px solid #1e293b; border-radius: 10px; padding: 16px; overflow: auto; max-height: 480px; font-size: 12px; color: #a5f3fc; }
    a { color: #38bdf8; }
  </style>
</head>
<body>
  <div class="wrap">
    <span class="badge">OpenAPI 3.1.0</span>
    <h1>TrustLedger Security &amp; Audit API</h1>
    <p>Raw OpenAPI JSON: <a href="/openapi.json">/openapi.json</a></p>
    <div id="endpoints"></div>
    <h2>Full OpenAPI Specification</h2>
    <pre>${specJson.replace(/</g, '&lt;')}</pre>
  </div>
  <script>
    const spec = ${specJson.replace(/</g, '\\u003c')};
    const container = document.getElementById('endpoints');
    for (const [path, methods] of Object.entries(spec.paths)) {
      for (const [method, op] of Object.entries(methods)) {
        const div = document.createElement('div');
        div.className = 'endpoint';
        const m = document.createElement('span');
        m.className = 'method ' + method.toUpperCase();
        m.textContent = method.toUpperCase();
        const p = document.createElement('span');
        p.className = 'path';
        p.textContent = path;
        const s = document.createElement('div');
        s.className = 'summary';
        s.textContent = op.summary || '';
        div.appendChild(m);
        div.appendChild(p);
        div.appendChild(s);
        container.appendChild(div);
      }
    }
  </script>
</body>
</html>`;
}
