import {
  Activity,
  BarChart3,
  Box,
  FileCheck2,
  LayoutDashboard,
  Radar,
  ShieldAlert,
  Upload,
  type LucideIcon,
} from 'lucide-react';
import type { ModuleId } from '../shared/types/security';

export interface NavigationModule {
  id: ModuleId;
  label: string;
  shortLabel: string;
  path: string;
  description: string;
  icon: LucideIcon;
  section: 'operations' | 'intelligence' | 'governance';
}

export const SENTINEL_MODULES: NavigationModule[] = [
  {
    id: 'dashboard',
    label: 'Security Operations Dashboard',
    shortLabel: 'Operations Dashboard',
    path: '#dashboard',
    description: 'Platform overview, data-origin partitioning, and module readiness.',
    icon: LayoutDashboard,
    section: 'operations',
  },
  {
    id: 'threat-detection',
    label: 'Threat Detection',
    shortLabel: 'Threat Detection',
    path: '#threat-detection',
    description: 'Simulated telemetry stream, rule evaluation, and MITRE mapping.',
    icon: Radar,
    section: 'operations',
  },
  {
    id: 'incident-investigation',
    label: 'Incident Investigation',
    shortLabel: 'Incident Investigation',
    path: '#incident-investigation',
    description: 'Simulated incident triage queue and correlated investigation dossiers.',
    icon: ShieldAlert,
    section: 'operations',
  },
  {
    id: 'dataset-imports',
    label: 'Dataset Imports',
    shortLabel: 'Dataset Imports',
    path: '#dataset-imports',
    description:
      'Import and inspect historical public security log datasets with explicit provenance.',
    icon: Upload,
    section: 'operations',
  },
  {
    id: 'threat-intelligence',
    label: 'Threat Intelligence',
    shortLabel: 'Threat Intelligence',
    path: '#threat-intelligence',
    description: 'Indicator of Compromise (IOC) repository and feed provenance.',
    icon: Activity,
    section: 'intelligence',
  },
  {
    id: 'security-analytics',
    label: 'Security Analytics',
    shortLabel: 'Security Analytics',
    path: '#security-analytics',
    description: 'Event distribution charts and organizational risk assessments.',
    icon: BarChart3,
    section: 'intelligence',
  },
  {
    id: 'audit-reporting',
    label: 'Audit & Reporting',
    shortLabel: 'Audit & Reporting',
    path: '#audit-reporting',
    description: 'Action audit trail and structured compliance report readiness.',
    icon: FileCheck2,
    section: 'governance',
  },
  {
    id: 'zero-day-sandbox',
    label: 'Zero-Day Sandbox',
    shortLabel: 'Zero-Day Sandbox',
    path: '#zero-day-sandbox',
    description: 'Integrated static/simulated payload inspection and artifact verdicts.',
    icon: Box,
    section: 'intelligence',
  },
];

export function getModuleById(id: ModuleId): NavigationModule {
  return SENTINEL_MODULES.find((item) => item.id === id) ?? SENTINEL_MODULES[0];
}

export function resolveModuleFromHash(hash: string): ModuleId {
  const cleaned = hash.replace(/^#\/?/, '').trim();
  const matched = SENTINEL_MODULES.find((item) => item.id === cleaned);
  return matched ? matched.id : 'dashboard';
}
