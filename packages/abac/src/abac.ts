import {
  type Decision,
  type DecisionEffect,
  type DecisionTrace,
  canonicalJson,
  PolicyValidationError
} from '@role-audit/core';
import { matchesWildcard } from '@role-audit/rbac';
import type { Policy, PolicyCondition, EvaluationContext, ConditionOperator } from './types.js';

const DISALLOWED_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);
const VALID_OPERATORS = new Set<ConditionOperator>([
  'equals',
  'eq',
  'notEquals',
  'neq',
  'in',
  'notIn',
  'contains',
  'greaterThan',
  'gt',
  'greaterThanOrEqual',
  'gte',
  'lessThan',
  'lt',
  'lessThanOrEqual',
  'lte',
  'matches',
  'exists',
  'timeWindow',
  'cidrMatches'
]);

const MAX_REGEX_LENGTH = 256;
const MAX_REGEX_INPUT_LENGTH = 4096;
const NESTED_QUANTIFIER_REGEX = /(\([^)]*[+*][^)]*\)|\[[^\]]*[+*][^\]]*\])[+*?{]/;

export function isSafeRegexPattern(pattern: string): boolean {
  if (!pattern || pattern.length > MAX_REGEX_LENGTH) {
    return false;
  }
  if (NESTED_QUANTIFIER_REGEX.test(pattern)) {
    return false;
  }
  try {
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}

function normalizeIp(ip: string): string {
  const trimmed = ip.trim();
  if (trimmed.startsWith('::ffff:')) {
    return trimmed.slice(7);
  }
  return trimmed;
}

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    result = (result << 8) | num;
  }
  return result >>> 0;
}

export function matchIpOrCidr(actualIpRaw: string, targetPatternRaw: string): boolean {
  const actualIp = normalizeIp(actualIpRaw);
  const targetPattern = normalizeIp(targetPatternRaw);

  if (targetPattern === '*' || actualIp === targetPattern) {
    return true;
  }

  if (targetPattern.endsWith('.*')) {
    const prefix = targetPattern.slice(0, -1);
    return actualIp.startsWith(prefix);
  }

  const slashIdx = targetPattern.indexOf('/');
  if (slashIdx !== -1) {
    const networkStr = targetPattern.slice(0, slashIdx);
    const prefixBitsStr = targetPattern.slice(slashIdx + 1);
    if (!/^\d{1,2}$/.test(prefixBitsStr)) return false;
    const prefixBits = Number(prefixBitsStr);
    if (prefixBits < 0 || prefixBits > 32) return false;

    const actualNum = parseIpv4ToUint32(actualIp);
    const networkNum = parseIpv4ToUint32(networkStr);
    if (actualNum === null || networkNum === null) return false;

    if (prefixBits === 0) return true;
    const mask = (~0 << (32 - prefixBits)) >>> 0;
    return (actualNum & mask) === (networkNum & mask);
  }

  return false;
}

export function resolvePath(path: string, obj: unknown): unknown {
  if (!obj || typeof obj !== 'object' || !path) {
    return undefined;
  }
  const parts = path.split('.');
  let current: any = obj;
  for (const part of parts) {
    if (
      !part ||
      DISALLOWED_PATH_SEGMENTS.has(part) ||
      current === null ||
      current === undefined ||
      typeof current !== 'object' ||
      !Object.prototype.hasOwnProperty.call(current, part)
    ) {
      return undefined;
    }
    current = current[part];
  }
  return current;
}

export function resolveConditionValue(val: unknown, context: EvaluationContext): unknown {
  if (typeof val === 'string') {
    const prefixes = ['subject.', 'resource.', 'tenant.', 'request.', 'environment.', 'device.'];
    if (prefixes.some((p) => val.startsWith(p))) {
      return resolvePath(val, context);
    }
  }
  return val;
}

export function evaluateCondition(
  condition: PolicyCondition,
  context: EvaluationContext
): boolean {
  const actualVal = resolvePath(condition.attribute, context);
  const targetVal = resolveConditionValue(condition.value, context);
  const op = condition.operator;

  switch (op) {
    case 'equals':
    case 'eq':
      if (typeof actualVal === 'object' && actualVal !== null && typeof targetVal === 'object' && targetVal !== null) {
        return canonicalJson(actualVal) === canonicalJson(targetVal);
      }
      return actualVal === targetVal;

    case 'notEquals':
    case 'neq':
      if (typeof actualVal === 'object' && actualVal !== null && typeof targetVal === 'object' && targetVal !== null) {
        return canonicalJson(actualVal) !== canonicalJson(targetVal);
      }
      return actualVal !== targetVal;

    case 'in':
      if (Array.isArray(targetVal)) {
        return targetVal.includes(actualVal);
      }
      if (typeof targetVal === 'string' && typeof actualVal === 'string') {
        return targetVal.includes(actualVal);
      }
      return false;

    case 'notIn':
      if (Array.isArray(targetVal)) {
        return !targetVal.includes(actualVal);
      }
      if (typeof targetVal === 'string' && typeof actualVal === 'string') {
        return !targetVal.includes(actualVal);
      }
      return false;

    case 'contains':
      if (Array.isArray(actualVal)) {
        return actualVal.includes(targetVal);
      }
      if (typeof actualVal === 'string' && typeof targetVal === 'string') {
        return actualVal.includes(targetVal);
      }
      return false;

    case 'greaterThan':
    case 'gt':
      return typeof actualVal === 'number' && Number.isFinite(actualVal) && typeof targetVal === 'number' && Number.isFinite(targetVal) && actualVal > targetVal;

    case 'greaterThanOrEqual':
    case 'gte':
      return typeof actualVal === 'number' && Number.isFinite(actualVal) && typeof targetVal === 'number' && Number.isFinite(targetVal) && actualVal >= targetVal;

    case 'lessThan':
    case 'lt':
      return typeof actualVal === 'number' && Number.isFinite(actualVal) && typeof targetVal === 'number' && Number.isFinite(targetVal) && actualVal < targetVal;

    case 'lessThanOrEqual':
    case 'lte':
      return typeof actualVal === 'number' && Number.isFinite(actualVal) && typeof targetVal === 'number' && Number.isFinite(targetVal) && actualVal <= targetVal;

    case 'matches':
      if (typeof actualVal !== 'string' || typeof targetVal !== 'string') {
        return false;
      }
      if (actualVal.length > MAX_REGEX_INPUT_LENGTH || !isSafeRegexPattern(targetVal)) {
        return false;
      }
      try {
        const regex = new RegExp(targetVal);
        return regex.test(actualVal);
      } catch {
        return false;
      }

    case 'exists': {
      const exists = actualVal !== undefined && actualVal !== null && actualVal !== '';
      return targetVal === false ? !exists : exists;
    }

    case 'timeWindow': {
      if (typeof targetVal !== 'string') return false;
      const parts = targetVal.split('-');
      if (parts.length !== 2) return false;
      const [startStr, endStr] = parts as [string, string];
      const timeRe = /^(\d{1,2}):(\d{2})$/;
      const startMatch = timeRe.exec(startStr.trim());
      const endMatch = timeRe.exec(endStr.trim());
      if (!startMatch || !endMatch) return false;

      const startH = Number(startMatch[1]);
      const startM = Number(startMatch[2]);
      const endH = Number(endMatch[1]);
      const endM = Number(endMatch[2]);
      if (startH > 23 || startM > 59 || endH > 23 || endM > 59) return false;

      const rawTs =
        typeof actualVal === 'string' || actualVal instanceof Date
          ? actualVal
          : (context.request?.timestamp as string | undefined);
      const date = rawTs ? new Date(rawTs) : new Date();
      if (Number.isNaN(date.getTime())) return false;

      const currentMinutes = date.getUTCHours() * 60 + date.getUTCMinutes();
      const startMinutes = startH * 60 + startM;
      const endMinutes = endH * 60 + endM;

      if (startMinutes <= endMinutes) {
        return currentMinutes >= startMinutes && currentMinutes <= endMinutes;
      } else {
        return currentMinutes >= startMinutes || currentMinutes <= endMinutes;
      }
    }

    case 'cidrMatches': {
      if (typeof actualVal !== 'string' || typeof targetVal !== 'string') {
        return false;
      }
      return matchIpOrCidr(actualVal, targetVal);
    }

    default:
      return false;
  }
}

export class AbacEngine {
  private policies = new Map<string, Policy>();
  private cache = new Map<string, { decision: Decision; expiresAt: number }>();
  private cacheTtlMs = 60000;
  private maxCacheSize = 1000;

  constructor(options?: { cacheTtlMs?: number; maxCacheSize?: number }) {
    if (options?.cacheTtlMs !== undefined) {
      this.cacheTtlMs = options.cacheTtlMs;
    }
    if (options?.maxCacheSize !== undefined && options.maxCacheSize > 0) {
      this.maxCacheSize = options.maxCacheSize;
    }
  }

  public registerPolicy(policy: Policy): void {
    if (!policy || typeof policy.policyId !== 'string' || !policy.policyId.trim()) {
      throw new TypeError('Policy ID must not be empty');
    }
    if (!Number.isInteger(policy.version) || policy.version < 1) {
      throw new TypeError('Policy version must be a positive integer');
    }
    const upperEffect = typeof policy.effect === 'string' ? policy.effect.toUpperCase() : '';
    if (upperEffect !== 'ALLOW' && upperEffect !== 'DENY') {
      throw new PolicyValidationError('Policy effect must be ALLOW or DENY');
    }
    if (!Array.isArray(policy.actions) || policy.actions.length === 0 || policy.actions.some((action) => typeof action !== 'string' || !action.trim())) {
      throw new TypeError('Policy must define at least one non-empty action');
    }
    if (policy.resources?.some((resource) => typeof resource !== 'string' || !resource.trim())) {
      throw new TypeError('Policy resources must not contain empty values');
    }
    if (policy.priority !== undefined && (!Number.isFinite(policy.priority))) {
      throw new PolicyValidationError('Policy priority must be a finite number');
    }
    if (policy.conditions) {
      for (const condition of policy.conditions) {
        if (!condition.attribute || !condition.attribute.trim()) {
          throw new TypeError('Policy condition attributes must not be empty');
        }
        const segments = condition.attribute.split('.');
        if (segments.some((s) => DISALLOWED_PATH_SEGMENTS.has(s))) {
          throw new PolicyValidationError(`Forbidden attribute path segment in "${condition.attribute}"`);
        }
        if (!VALID_OPERATORS.has(condition.operator)) {
          throw new PolicyValidationError(`Unsupported ABAC condition operator: "${condition.operator}"`);
        }
        if (condition.operator === 'matches' && typeof condition.value === 'string' && !isSafeRegexPattern(condition.value)) {
          throw new PolicyValidationError(`Unsafe or invalid regex pattern in condition "${condition.attribute}"`);
        }
      }
    }

    this.policies.set(`${policy.policyId}:v${policy.version}`, { ...policy });
    this.clearCache();
  }

  public registerPolicies(policies: Policy[]): void {
    for (const p of policies) {
      this.registerPolicy(p);
    }
  }

  public removePolicy(policyId: string, version?: number): number {
    let removed = 0;
    if (version !== undefined) {
      if (this.policies.delete(`${policyId}:v${version}`)) {
        removed = 1;
      }
    } else {
      for (const key of Array.from(this.policies.keys())) {
        if (key.startsWith(`${policyId}:v`)) {
          this.policies.delete(key);
          removed++;
        }
      }
    }
    if (removed > 0) {
      this.clearCache();
    }
    return removed;
  }

  public setPolicyDisabled(policyId: string, version: number, disabled: boolean): boolean {
    const key = `${policyId}:v${version}`;
    const existing = this.policies.get(key);
    if (!existing) return false;
    this.policies.set(key, { ...existing, disabled });
    this.clearCache();
    return true;
  }

  public getPolicies(tenantId?: string): Policy[] {
    const all = Array.from(this.policies.values());
    if (!tenantId || tenantId === '*') {
      return all;
    }
    return all.filter((p) => !p.tenantId || p.tenantId === '*' || p.tenantId === tenantId);
  }

  public clearCache(): void {
    this.cache.clear();
  }

  private buildCacheKey(context: EvaluationContext): string {
    const req = context.request
      ? {
          ip: context.request.ip,
          userAgent: context.request.userAgent,
          httpMethod: context.request.httpMethod,
          httpPath: context.request.httpPath,
          timestamp: context.request.timestamp
        }
      : undefined;

    return canonicalJson({
      subject: context.subject,
      tenant: context.tenant,
      action: context.action,
      resource: context.resource,
      request: req,
      environment: context.environment,
      device: context.device
    });
  }

  private setCacheEntry(key: string, decision: Decision, expiresAt: number): void {
    if (this.cache.has(key)) {
      this.cache.delete(key);
    } else if (this.cache.size >= this.maxCacheSize) {
      // Evict oldest entry (Map preserves insertion order)
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey !== undefined) {
        this.cache.delete(oldestKey);
      }
    }
    this.cache.set(key, { decision, expiresAt });
  }

  public evaluate(context: EvaluationContext): Decision {
    const tenantId = context.tenant.tenantId;
    const action = context.action;
    const resourceType = context.resource?.type || '*';

    const cacheKey = this.cacheTtlMs > 0 ? this.buildCacheKey(context) : '';
    const now = Date.now();
    if (this.cacheTtlMs > 0) {
      const cached = this.cache.get(cacheKey);
      if (cached) {
        if (cached.expiresAt > now) {
          // Refresh LRU position
          this.cache.delete(cacheKey);
          this.cache.set(cacheKey, cached);
          return { ...cached.decision, timestamp: new Date(now).toISOString() };
        }
        this.cache.delete(cacheKey);
      }
    }

    // Filter relevant policies
    const candidatePolicies = Array.from(this.policies.values()).filter((policy) => {
      if (policy.disabled) return false;

      if (policy.tenantId && policy.tenantId !== '*' && policy.tenantId !== tenantId) {
        return false;
      }

      const matchesAction = policy.actions.some((a) => matchesWildcard(a, action));
      if (!matchesAction) return false;

      if (policy.resources && policy.resources.length > 0) {
        const matchesResource = policy.resources.some((r) => matchesWildcard(r, resourceType));
        if (!matchesResource) return false;
      }

      if (policy.roles && policy.roles.length > 0) {
        const hasRole = policy.roles.some((r) => context.subject.roles?.includes(r));
        if (!hasRole) return false;
      }

      return true;
    });

    candidatePolicies.sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));

    const traces: DecisionTrace[] = [];
    const matchedConditions: string[] = [];
    let hasAllow = false;
    let allowedPolicy: Policy | undefined;
    let explicitDenyReason: string | undefined;

    for (const policy of candidatePolicies) {
      const normalizedEffect: DecisionEffect = policy.effect.toUpperCase() === 'ALLOW' ? 'ALLOW' : 'DENY';
      let conditionsMet = true;
      const policyMatchedConditions: string[] = [];

      if (policy.conditions && policy.conditions.length > 0) {
        for (const cond of policy.conditions) {
          const pass = evaluateCondition(cond, context);
          if (!pass) {
            conditionsMet = false;
            break;
          }
          policyMatchedConditions.push(
            `${cond.attribute} ${cond.operator} ${JSON.stringify(cond.value)}`
          );
        }
      }

      if (conditionsMet) {
        traces.push({
          policyId: policy.policyId,
          policyVersion: policy.version,
          effect: normalizedEffect,
          reason: policy.description || `Policy ${policy.policyId} conditions satisfied`,
          matchedConditions: policyMatchedConditions
        });

        matchedConditions.push(...policyMatchedConditions);

        if (normalizedEffect === 'DENY') {
          explicitDenyReason = `Explicit DENY triggered by ABAC policy "${policy.policyId}" (v${policy.version})`;
          break;
        } else {
          hasAllow = true;
          if (!allowedPolicy) {
            allowedPolicy = policy;
          }
        }
      }
    }

    let result: Decision;

    if (explicitDenyReason) {
      result = {
        effect: 'DENY',
        reason: explicitDenyReason,
        matchedConditions,
        traces,
        timestamp: new Date().toISOString()
      };
    } else if (hasAllow && allowedPolicy) {
      result = {
        effect: 'ALLOW',
        policyId: allowedPolicy.policyId,
        policyVersion: allowedPolicy.version,
        reason: `Access granted by ABAC policy "${allowedPolicy.policyId}" (v${allowedPolicy.version})`,
        matchedConditions,
        traces,
        timestamp: new Date().toISOString()
      };
    } else {
      result = {
        effect: 'DENY',
        reason: `No matching ABAC allow policy found for action "${action}" on resource "${resourceType}"`,
        matchedConditions: [],
        traces,
        timestamp: new Date().toISOString()
      };
    }

    if (this.cacheTtlMs > 0) {
      this.setCacheEntry(cacheKey, result, now + this.cacheTtlMs);
    }

    return result;
  }
}

export const defaultAbacEngine = new AbacEngine();
