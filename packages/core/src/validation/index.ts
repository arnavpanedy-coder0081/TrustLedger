import { ConfigurationError, InputValidationError } from '../errors/index.js';

const IDENTIFIER_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function assertNonEmptyString(value: unknown, field: string, maxLength = 256): string {
  if (typeof value !== 'string') {
    throw new InputValidationError(`${field} must be a string`, field);
  }
  const trimmed = value.trim();
  if (!trimmed) {
    throw new InputValidationError(`${field} must not be empty`, field);
  }
  if (trimmed.length > maxLength) {
    throw new InputValidationError(`${field} exceeds maximum length of ${maxLength}`, field);
  }
  return trimmed;
}

export function validateTenantId(value: unknown, allowWildcard = false): string {
  const tenantId = assertNonEmptyString(value, 'tenantId', 128);
  if (allowWildcard && tenantId === '*') {
    return tenantId;
  }
  if (!IDENTIFIER_REGEX.test(tenantId)) {
    throw new InputValidationError(
      'tenantId may only contain alphanumeric characters, dots, underscores, colons, and hyphens',
      'tenantId'
    );
  }
  return tenantId;
}

export function validateIdentifier(value: unknown, field: string): string {
  const id = assertNonEmptyString(value, field, 128);
  if (!IDENTIFIER_REGEX.test(id)) {
    throw new InputValidationError(
      `${field} contains invalid characters (allowed: alphanumeric, ., _, :, -)`,
      field
    );
  }
  return id;
}

export function validateUuid(value: unknown, field = 'id'): string {
  const id = assertNonEmptyString(value, field, 64);
  if (!UUID_REGEX.test(id)) {
    throw new InputValidationError(`${field} must be a valid UUID`, field);
  }
  return id;
}

export function validateIsoTimestamp(value: unknown, field = 'timestamp'): string {
  const str = assertNonEmptyString(value, field, 64);
  const parsed = Date.parse(str);
  if (Number.isNaN(parsed)) {
    throw new InputValidationError(`${field} must be a valid ISO-8601 timestamp`, field);
  }
  return new Date(parsed).toISOString();
}

export function validatePagination(
  limitRaw: unknown,
  offsetRaw: unknown,
  maxLimit = 500,
  defaultLimit = 50
): { limit: number; offset: number } {
  let limit = defaultLimit;
  if (limitRaw !== undefined && limitRaw !== null && limitRaw !== '') {
    const parsedLimit = Number(limitRaw);
    if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > maxLimit) {
      throw new InputValidationError(`limit must be an integer between 1 and ${maxLimit}`, 'limit');
    }
    limit = parsedLimit;
  }

  let offset = 0;
  if (offsetRaw !== undefined && offsetRaw !== null && offsetRaw !== '') {
    const parsedOffset = Number(offsetRaw);
    if (!Number.isInteger(parsedOffset) || parsedOffset < 0) {
      throw new InputValidationError('offset must be a non-negative integer', 'offset');
    }
    offset = parsedOffset;
  }

  return { limit, offset };
}

/**
 * Strips CR, LF, and ASCII control characters from header values to prevent
 * HTTP response splitting and log injection.
 */
export function sanitizeHeaderValue(value: unknown, maxLength = 128): string | undefined {
  if (typeof value !== 'string') return undefined;
  const cleaned = value.replace(/[\r\n\x00-\x1F\x7F]/g, '').trim();
  if (!cleaned) return undefined;
  return cleaned.slice(0, maxLength);
}

const KNOWN_INSECURE_SECRETS = new Set([
  'role-audit-salt-key-default',
  'changeme',
  'secret',
  'default',
  'test-secret',
  'dev-secret'
]);

/**
 * Validates that a secret is strong and non-default when running in production.
 */
export function validateConfiguredSecret(
  secret: string | undefined,
  name: string,
  options: { requiredInProduction?: boolean; minLength?: number } = {}
): string | undefined {
  const isProd = process.env.NODE_ENV === 'production';
  const minLength = options.minLength ?? 16;

  if (!secret || !secret.trim()) {
    if (isProd && options.requiredInProduction) {
      throw new ConfigurationError(`${name} must be configured in production`);
    }
    return undefined;
  }

  const trimmed = secret.trim();
  if (isProd) {
    if (KNOWN_INSECURE_SECRETS.has(trimmed.toLowerCase())) {
      throw new ConfigurationError(`${name} uses an insecure default value in production`);
    }
    if (trimmed.length < minLength) {
      throw new ConfigurationError(`${name} must be at least ${minLength} characters in production`);
    }
  }

  return trimmed;
}
