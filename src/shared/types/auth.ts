import type { Analyst } from './security';

export type AuthPermission =
  | 'workspace:read'
  | 'notifications:write'
  | 'detections:triage'
  | 'detection_rules:admin'
  | 'incidents:write'
  | 'incidents:workflow'
  | 'incidents:assign'
  | 'intelligence:write'
  | 'intelligence:review'
  | 'intelligence:provider_lookup'
  | 'sandbox:run'
  | 'datasets:import'
  | 'reports:export'
  | 'audit:read'
  | 'auth:manage';

export interface AuthSessionPayload {
  authenticated: boolean;
  analyst: Analyst | null;
  expiresAt: string | null;
  permissions: AuthPermission[];
}

export interface AuthLoginResponse {
  analyst: Analyst;
  expiresAt: string;
  permissions: AuthPermission[];
}

export const ANALYST_ROLE_LABELS: Record<Analyst['role'], string> = {
  tier1_analyst: 'Tier 1 Analyst',
  tier2_responder: 'Tier 2 Responder',
  threat_hunter: 'Threat Hunter',
  soc_lead: 'SOC Lead',
};

export function hasAuthPermission(
  authenticated: boolean,
  permissions: readonly AuthPermission[],
  permission: AuthPermission,
): boolean {
  if (!authenticated) {
    return false;
  }
  return permissions.includes(permission);
}
