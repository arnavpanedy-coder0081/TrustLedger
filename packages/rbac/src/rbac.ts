import {
  type Principal,
  type Decision,
  type DecisionTrace,
  PolicyValidationError
} from '@role-audit/core';
import type { Permission, Role, RoleBinding } from './types.js';

export function parsePermissionString(permStr: string): Permission {
  if (typeof permStr !== 'string' || !permStr.trim()) {
    throw new PolicyValidationError('Permission string must not be empty');
  }
  const trimmed = permStr.trim();
  const isExplicitDeny = trimmed.startsWith('!');
  const cleanStr = isExplicitDeny ? trimmed.slice(1) : trimmed;
  if (!cleanStr) {
    throw new PolicyValidationError('Permission string after "!" must not be empty');
  }

  const colonIdx = cleanStr.indexOf(':');
  if (colonIdx === -1) {
    return {
      resource: cleanStr,
      action: '*',
      effect: isExplicitDeny ? 'DENY' : 'ALLOW'
    };
  }

  const resource = cleanStr.slice(0, colonIdx);
  const action = cleanStr.slice(colonIdx + 1);
  if (!resource || !action) {
    throw new PolicyValidationError(`Malformed permission string: "${permStr}"`);
  }

  return {
    resource,
    action,
    effect: isExplicitDeny ? 'DENY' : 'ALLOW'
  };
}

export function matchesWildcard(pattern: string, actual: string): boolean {
  if (pattern === '*' || pattern === actual) {
    return true;
  }
  if (pattern.endsWith('*')) {
    const prefix = pattern.slice(0, -1);
    return actual.startsWith(prefix);
  }
  return false;
}

const DEFAULT_ROLE_NAMES = new Set(['viewer', 'analyst', 'manager', 'admin', 'auditor']);

export class RbacEngine {
  private roles = new Map<string, Role>();
  private roleBindings: RoleBinding[] = [];

  constructor() {
    this.registerDefaultRoles();
  }

  private registerDefaultRoles(): void {
    this.registerRole({
      name: 'viewer',
      description: 'Read-only access across domain resources',
      permissions: ['*:read']
    });

    this.registerRole({
      name: 'analyst',
      description: 'Read, export, and report capabilities',
      permissions: ['*:read', '*:export', '*:analyze'],
      inherits: ['viewer']
    });

    this.registerRole({
      name: 'manager',
      description: 'Management operations over tenant resources, reads, creates, and updates',
      permissions: ['*:read', '*:create', '*:update', '*:export'],
      inherits: ['analyst']
    });

    this.registerRole({
      name: 'admin',
      description: 'Full administrative access across all tenant resources',
      permissions: ['*:*'],
      inherits: ['manager']
    });

    this.registerRole({
      name: 'auditor',
      description: 'Read access to audit logs, security policies, and verification tooling',
      permissions: [
        'audit:read',
        'audit:verify',
        'policy:read',
        'report:read',
        '*:read'
      ]
    });
  }

  public registerRole(role: Role): void {
    if (!role || typeof role.name !== 'string' || !role.name.trim()) {
      throw new PolicyValidationError('Role name must be a non-empty string');
    }
    if (!Array.isArray(role.permissions) || role.permissions.length === 0) {
      throw new PolicyValidationError(`Role "${role.name}" must define at least one permission`);
    }
    for (const perm of role.permissions) {
      if (typeof perm === 'string') {
        parsePermissionString(perm);
      } else if (!perm.resource?.trim() || !perm.action?.trim()) {
        throw new PolicyValidationError(`Role "${role.name}" contains an invalid permission object`);
      }
    }

    const normalizedName = role.name.trim();
    const normalizedTenant = role.tenantId?.trim() || undefined;
    const key = normalizedTenant ? `${normalizedTenant}:${normalizedName}` : normalizedName;
    this.roles.set(key, {
      ...role,
      name: normalizedName,
      tenantId: normalizedTenant
    });
  }

  public deleteRole(roleName: string, tenantId?: string): boolean {
    if (!tenantId && DEFAULT_ROLE_NAMES.has(roleName)) {
      throw new PolicyValidationError(`Built-in role "${roleName}" cannot be deleted`);
    }
    const key = tenantId ? `${tenantId}:${roleName}` : roleName;
    return this.roles.delete(key);
  }

  public listRoles(tenantId?: string): Role[] {
    const all = Array.from(this.roles.values());
    if (!tenantId || tenantId === '*') {
      return all;
    }
    return all.filter((r) => !r.tenantId || r.tenantId === '*' || r.tenantId === tenantId);
  }

  public registerRoleBinding(binding: RoleBinding): void {
    if (!binding.principalId?.trim() || !binding.roleName?.trim() || !binding.tenantId?.trim()) {
      throw new PolicyValidationError('RoleBinding requires non-empty principalId, roleName, and tenantId');
    }
    if (binding.expiresAt && Number.isNaN(Date.parse(binding.expiresAt))) {
      throw new PolicyValidationError('RoleBinding expiresAt must be a valid ISO timestamp');
    }
    const existsIdx = this.roleBindings.findIndex(
      (b) =>
        b.principalId === binding.principalId &&
        b.roleName === binding.roleName &&
        b.tenantId === binding.tenantId
    );
    if (existsIdx !== -1) {
      this.roleBindings[existsIdx] = { ...binding };
    } else {
      this.roleBindings.push({ ...binding });
    }
  }

  public revokeRoleBinding(principalId: string, roleName: string, tenantId: string): boolean {
    const before = this.roleBindings.length;
    this.roleBindings = this.roleBindings.filter(
      (b) => !(b.principalId === principalId && b.roleName === roleName && b.tenantId === tenantId)
    );
    return this.roleBindings.length < before;
  }

  public listRoleBindings(tenantId?: string): RoleBinding[] {
    if (!tenantId || tenantId === '*') {
      return [...this.roleBindings];
    }
    return this.roleBindings.filter((b) => b.tenantId === tenantId || b.tenantId === '*');
  }

  public getRole(roleName: string, tenantId?: string): Role | undefined {
    if (tenantId) {
      const tenantKey = `${tenantId}:${roleName}`;
      if (this.roles.has(tenantKey)) {
        return this.roles.get(tenantKey);
      }
    }
    return this.roles.get(roleName);
  }

  public getEffectivePermissions(roleName: string, tenantId?: string): Permission[] {
    const visited = new Set<string>();
    const permissions: Permission[] = [];

    const resolve = (currentName: string) => {
      const role = this.getRole(currentName, tenantId);
      if (!role) {
        return;
      }
      const visitKey = `${role.tenantId ?? '*'}:${role.name}`;
      if (visited.has(visitKey)) {
        return;
      }
      visited.add(visitKey);

      for (const p of role.permissions) {
        if (typeof p === 'string') {
          permissions.push(parsePermissionString(p));
        } else {
          permissions.push({
            ...p,
            effect: p.effect ?? 'ALLOW'
          });
        }
      }

      if (role.inherits) {
        for (const inherited of role.inherits) {
          resolve(inherited);
        }
      }
    };

    resolve(roleName);
    return permissions;
  }

  public getRolesForPrincipal(principal: Principal, tenantId: string): string[] {
    const activeRoles = new Set<string>();

    // Only apply principal.roles if principal isn't bound to a different tenant
    const principalTenantMatches =
      !principal.tenantId ||
      principal.tenantId === '*' ||
      tenantId === '*' ||
      principal.tenantId === tenantId;

    if (principalTenantMatches && Array.isArray(principal.roles)) {
      for (const r of principal.roles) {
        if (typeof r === 'string' && r.trim()) {
          activeRoles.add(r.trim());
        }
      }
    }

    const nowMs = Date.now();
    for (const b of this.roleBindings) {
      if (b.principalId === principal.id && (b.tenantId === tenantId || b.tenantId === '*')) {
        if (!b.expiresAt || Date.parse(b.expiresAt) > nowMs) {
          activeRoles.add(b.roleName);
        }
      }
    }

    return Array.from(activeRoles);
  }

  public evaluate(
    principal: Principal,
    tenantId: string,
    resource: string,
    action: string
  ): Decision {
    const traces: DecisionTrace[] = [];
    const matchedConditions: string[] = [];
    const userRoles = this.getRolesForPrincipal(principal, tenantId);

    if (userRoles.length === 0) {
      return {
        effect: 'DENY',
        reason: 'Principal has no assigned roles for this tenant',
        timestamp: new Date().toISOString(),
        traces: []
      };
    }

    const colonIdx = action.indexOf(':');
    const actionBare = colonIdx !== -1 ? action.slice(colonIdx + 1) : action;
    const actionResourcePrefix = colonIdx !== -1 ? action.slice(0, colonIdx) : resource;
    const effectiveResource = resource === '*' ? actionResourcePrefix : resource;

    let hasAllow = false;
    let explicitDenyReason: string | undefined;

    for (const roleName of userRoles) {
      const perms = this.getEffectivePermissions(roleName, tenantId);

      for (const perm of perms) {
        const resourceMatch = matchesWildcard(perm.resource, effectiveResource);

        const actionMatch =
          matchesWildcard(perm.action, action) ||
          matchesWildcard(perm.action, actionBare);

        if (resourceMatch && actionMatch) {
          const matchDesc = `Role "${roleName}" permission "${perm.resource}:${perm.action}" -> ${perm.effect ?? 'ALLOW'}`;
          matchedConditions.push(matchDesc);

          traces.push({
            ruleId: perm.id || `${perm.resource}:${perm.action}`,
            effect: perm.effect ?? 'ALLOW',
            reason: matchDesc
          });

          if (perm.effect === 'DENY') {
            explicitDenyReason = `Explicit DENY triggered by role "${roleName}" on "${perm.resource}:${perm.action}"`;
            break;
          } else {
            hasAllow = true;
          }
        }
      }

      if (explicitDenyReason) {
        break;
      }
    }

    if (explicitDenyReason) {
      return {
        effect: 'DENY',
        reason: explicitDenyReason,
        matchedConditions,
        traces,
        timestamp: new Date().toISOString()
      };
    }

    if (hasAllow) {
      return {
        effect: 'ALLOW',
        reason: `Access granted by matching role permissions: ${matchedConditions.join(', ')}`,
        matchedConditions,
        traces,
        timestamp: new Date().toISOString()
      };
    }

    return {
      effect: 'DENY',
      reason: `No matching role permissions found for action "${action}" on resource "${resource}"`,
      matchedConditions: [],
      traces,
      timestamp: new Date().toISOString()
    };
  }
}

export const defaultRbacEngine = new RbacEngine();
