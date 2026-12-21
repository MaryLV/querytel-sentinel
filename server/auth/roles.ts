import type { Analyst, IncidentStatus } from '../../src/shared/types/security.ts';

export type SocRole = Analyst['role'];

export type AuthPermission =
  | 'workspace:read'
  | 'notifications:write'
  | 'detections:triage'
  | 'incidents:write'
  | 'incidents:workflow'
  | 'incidents:assign'
  | 'intelligence:write'
  | 'intelligence:review'
  | 'intelligence:provider_lookup'
  | 'sandbox:run'
  | 'reports:export'
  | 'audit:read'
  | 'detection_rules:admin'
  | 'datasets:import'
  | 'auth:manage';

export const KNOWN_SOC_ROLES: ReadonlySet<SocRole> = new Set<SocRole>([
  'tier1_analyst',
  'tier2_responder',
  'threat_hunter',
  'soc_lead',
]);

/**
 * Incident lifecycle transitions that require responder/lead workflow authority
 * (`incidents:workflow`) rather than basic Tier 1 triage permissions.
 */
export const ELEVATED_INCIDENT_STATUSES: ReadonlySet<IncidentStatus> = new Set<IncidentStatus>([
  'containment',
  'eradication',
  'recovery',
  'resolved',
  'closed',
]);

/**
 * Explicit least-privilege capability mapping for Querytel Sentinel SOC roles.
 * Default-deny: any unknown or missing role resolves to an empty permission set.
 *
 * Separation note: These roles represent human SOC analysts only. Future
 * machine-to-machine integrations (e.g., Splunk HEC) must use a dedicated
 * service-principal identity table and separate permission middleware rather
 * than impersonating a human analyst role.
 */
export const SOC_ROLE_PERMISSIONS: Readonly<Record<SocRole, ReadonlySet<AuthPermission>>> =
  Object.freeze({
    tier1_analyst: new Set<AuthPermission>([
      'workspace:read',
      'notifications:write',
      'detections:triage',
      'incidents:write',
      'intelligence:write',
      'sandbox:run',
    ]),
    tier2_responder: new Set<AuthPermission>([
      'workspace:read',
      'notifications:write',
      'detections:triage',
      'incidents:write',
      'incidents:workflow',
      'incidents:assign',
      'intelligence:write',
      'sandbox:run',
      'reports:export',
      'audit:read',
    ]),
    threat_hunter: new Set<AuthPermission>([
      'workspace:read',
      'notifications:write',
      'detections:triage',
      'incidents:write',
      'intelligence:write',
      'intelligence:review',
      'intelligence:provider_lookup',
      'sandbox:run',
      'reports:export',
      'audit:read',
    ]),
    soc_lead: new Set<AuthPermission>([
      'workspace:read',
      'notifications:write',
      'detections:triage',
      'incidents:write',
      'incidents:workflow',
      'incidents:assign',
      'intelligence:write',
      'intelligence:review',
      'intelligence:provider_lookup',
      'sandbox:run',
      'reports:export',
      'audit:read',
      'detection_rules:admin',
      'datasets:import',
      'auth:manage',
    ]),
  });

export function isKnownSocRole(role: unknown): role is SocRole {
  return typeof role === 'string' && KNOWN_SOC_ROLES.has(role as SocRole);
}

/**
 * Returns the explicit list of permissions granted to a human SOC role.
 * Unknown or missing roles return an empty array (default-deny).
 */
export function getPermissionsForRole(role: unknown): AuthPermission[] {
  if (!isKnownSocRole(role)) {
    return [];
  }
  return Array.from(SOC_ROLE_PERMISSIONS[role]);
}

/**
 * Default-deny permission check for SOC roles.
 */
export function hasPermission(role: unknown, permission: AuthPermission): boolean {
  if (!isKnownSocRole(role)) {
    return false;
  }
  return SOC_ROLE_PERMISSIONS[role].has(permission);
}

/**
 * Default-deny role membership check. Unknown roles are always rejected.
 */
export function hasAnyAllowedRole(
  role: unknown,
  allowedRoles: readonly SocRole[],
): boolean {
  if (!isKnownSocRole(role)) {
    return false;
  }
  return allowedRoles.includes(role);
}
