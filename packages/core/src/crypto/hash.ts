import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { canonicalJson } from './canonical.js';
import type { AuditEvent } from '../types/index.js';

/**
 * Genesis hash representing the root of a tamper-evident audit stream (64 hex zeros).
 */
export const GENESIS_HASH = '0'.repeat(64);

/**
 * Computes a standard SHA-256 hash of a UTF-8 string, returning 64 lowercase hex characters.
 */
export function sha256(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

/**
 * Computes an HMAC-SHA256 signature or keyed hash.
 */
export function hmacSha256(key: string, data: string): string {
  return createHmac('sha256', key).update(data, 'utf8').digest('hex');
}

/**
 * Constant-time comparison for UTF-8 strings (e.g., hex digests or HMAC signatures).
 */
export function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export interface JwtVerifyOptions {
  secret: string;
  issuer?: string;
  audience?: string;
  clockToleranceSeconds?: number;
}

export interface VerifiedJwtClaims {
  sub: string;
  tid?: string;
  tenantId?: string;
  roles?: string[];
  type?: 'human' | 'service' | 'system';
  email?: string;
  name?: string;
  attributes?: Record<string, unknown>;
  iss?: string;
  aud?: string | string[];
  iat?: number;
  nbf?: number;
  exp?: number;
  jti?: string;
  [key: string]: unknown;
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecodeToString(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

/**
 * Signs an HS256 JWT token using Node's native crypto module.
 */
export function signHs256Jwt(claims: Record<string, unknown>, secret: string): string {
  if (!secret || secret.length < 16) {
    throw new Error('JWT signing secret must be at least 16 characters');
  }
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = base64UrlEncode(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const sig = createHmac('sha256', secret).update(signingInput, 'utf8').digest('base64url');
  return `${signingInput}.${sig}`;
}

/**
 * Strictly verifies an HS256 JWT token. Rejects `alg: none`, mismatched algorithms,
 * expired tokens, not-yet-valid tokens, and invalid issuer/audience claims.
 */
export function verifyHs256Jwt(token: string, options: JwtVerifyOptions): VerifiedJwtClaims {
  if (!options.secret) {
    throw new Error('JWT verification secret is required');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed JWT structure');
  }

  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  if (!headerB64 || !payloadB64 || !sigB64) {
    throw new Error('Malformed JWT segments');
  }

  let header: { alg?: string; typ?: string };
  let claims: VerifiedJwtClaims;
  try {
    header = JSON.parse(base64UrlDecodeToString(headerB64));
    claims = JSON.parse(base64UrlDecodeToString(payloadB64));
  } catch {
    throw new Error('Invalid JWT encoding');
  }

  if (header.alg !== 'HS256') {
    throw new Error(`Unsupported JWT algorithm: ${String(header.alg)}`);
  }

  const signingInput = `${headerB64}.${payloadB64}`;
  const expectedSig = createHmac('sha256', options.secret).update(signingInput, 'utf8').digest('base64url');
  if (!timingSafeEqualString(sigB64, expectedSig)) {
    throw new Error('Invalid JWT signature');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const tolerance = options.clockToleranceSeconds ?? 5;

  if (typeof claims.exp === 'number' && nowSec - tolerance >= claims.exp) {
    throw new Error('JWT token has expired');
  }
  if (typeof claims.nbf === 'number' && nowSec + tolerance < claims.nbf) {
    throw new Error('JWT token is not yet valid');
  }
  if (options.issuer && claims.iss !== options.issuer) {
    throw new Error('JWT issuer mismatch');
  }
  if (options.audience) {
    const aud = claims.aud;
    const matches = Array.isArray(aud) ? aud.includes(options.audience) : aud === options.audience;
    if (!matches) {
      throw new Error('JWT audience mismatch');
    }
  }
  if (!claims.sub || typeof claims.sub !== 'string') {
    throw new Error('JWT subject (sub) claim is required');
  }

  return claims;
}

/**
 * Generates a standard UUID v4.
 */
export function generateUuid(): string {
  return randomUUID();
}

/**
 * Strips hash fields and variable transient properties from an audit event
 * to prepare it for canonical representation.
 */
export function stripHashFields(event: Record<string, unknown>): Record<string, unknown> {
  const { event_hash, previous_hash, ...canonicalFields } = event;
  return canonicalFields;
}

/**
 * Computes the event_hash according to PRD Section 11:
 * event_hash = SHA256(canonical_json(event_without_hash_fields) + "|" + previous_hash)
 */
export function computeEventHash(
  eventWithoutHashFields: Record<string, unknown>,
  previousHash: string
): string {
  const canonicalStr = canonicalJson(stripHashFields(eventWithoutHashFields));
  const hashInput = `${canonicalStr}|${previousHash}`;
  return sha256(hashInput);
}

/**
 * Verifies if an audit event's event_hash matches its content and previous_hash.
 */
export function verifyEventHash(event: AuditEvent): boolean {
  const expectedHash = computeEventHash(event as unknown as Record<string, unknown>, event.previous_hash);
  return expectedHash === event.event_hash;
}
