# Practical API Examples

Start the Express reference server (local development with JWT authentication):

```bash
npm run build
JWT_SECRET=dev-only-jwt-secret-at-least-32-chars \
CHECKPOINT_SIGNING_SECRET=dev-only-checkpoint-secret-32-chars \
MASKING_PSEUDONYMIZATION_KEY=dev-only-masking-secret-32-chars \
npm run start:example
```

Open interactive API documentation at `http://localhost:3000/docs` or fetch the OpenAPI 3.1 JSON at `http://localhost:3000/openapi.json`.

## 1. Mint an HS256 JWT for Testing

```bash
node -e "
const { signHs256Jwt } = require('./dist/packages/core/src/index.js');
const token = signHs256Jwt({
  sub: 'alice-admin',
  tenantId: 'tenant-alpha',
  roles: ['admin'],
  attributes: { department: 'finance', clearance: 'standard' },
  exp: Math.floor(Date.now() / 1000) + 3600
}, 'dev-only-jwt-secret-at-least-32-chars');
console.log(token);
"
```

Store the output in `$TOKEN`:

```bash
export TOKEN="<paste-jwt-here>"
```

## 2. Create an Invoice (Automatic PII & PCI Masking)

```bash
curl -s -X POST http://localhost:3000/api/invoices \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "invoiceId": "inv-2026-01",
    "amount": 499.50,
    "customerEmail": "alice.buyer@example.com",
    "creditCard": "4111 2222 3333 4444",
    "cvv": "842",
    "billingAddress": "100 Main St"
  }' | jq
```

## 3. Query Filtered & Paginated Audit Events

```bash
curl -s "http://localhost:3000/api/audit/events?limit=10&offset=0&decision=ALLOW&search=inv-2026" \
  -H "Authorization: Bearer $TOKEN" | jq
```

## 4. Verify Audit Chain Integrity & Anchor a Signed Checkpoint

```bash
# Create HMAC-SHA256 signed checkpoint
curl -s -X POST http://localhost:3000/api/audit/checkpoints \
  -H "Authorization: Bearer $TOKEN" | jq

# Verify full hash chain + head + checkpoint
curl -s http://localhost:3000/api/audit/verify \
  -H "Authorization: Bearer $TOKEN" | jq
```

## 5. Manage Tenants, Roles, and ABAC Policies

```bash
# Register a new tenant
curl -s -X POST http://localhost:3000/api/tenants \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"tenantId":"tenant-beta","name":"Beta Corp","status":"active"}' | jq

# Register an ABAC policy with IPv4 CIDR restriction
curl -s -X POST http://localhost:3000/api/policies \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "policyId": "corp-vpn-only-export",
    "version": 1,
    "effect": "DENY",
    "priority": 90,
    "actions": ["data:export"],
    "resources": ["data"],
    "conditions": [
      {"attribute": "request.ip", "operator": "cidrMatches", "value": "10.0.0.0/8"}
    ],
    "description": "Block export from restricted CIDR range"
  }' | jq
```
