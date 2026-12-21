import type {
  DataOrigin,
  DatasetImportStatus,
  DetectionAlertStatus,
  DetectionCategory,
  IncidentCategory,
  IncidentPriority,
  IncidentStatus,
  InvestigationTaskStatus,
  RiskAssessment,
  SandboxInvestigationStatus,
  SandboxModuleStatus,
  SandboxRiskClassification,
  SandboxScan,
  SandboxVerdict,
  SecurityEvent,
  SeverityLevel,
  ThreatIndicatorType,
  ThreatReputation,
} from '../shared/types/security';

export const SOC_COLORS = {
  // Surfaces & Typography
  bgMain: '#0B1220',
  bgPanel: '#111C2E',
  border: '#263449',
  textPrimary: '#E6EDF7',
  textSecondary: '#94A3B8',

  // Semantic Palette
  critical: '#EF4444',
  high: '#F97316',
  medium: '#EAB308',
  low: '#3B82F6',
  healthy: '#22C55E',
  info: '#06B6D4',
  ai: '#A78BFA',
  blocked: '#F43F5E',
  externalIntel: '#D946EF',
  publicDataset: '#F59E0B',
  active: '#38BDF8',
} as const;

export const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  critical: SOC_COLORS.critical,
  high: SOC_COLORS.high,
  medium: SOC_COLORS.medium,
  low: '#3B82F6',
  info: SOC_COLORS.info,
};

export const SEVERITY_TEXT_CLASSES: Record<SeverityLevel, string> = {
  critical: 'text-[#EF4444]',
  high: 'text-[#F97316]',
  medium: 'text-[#EAB308]',
  low: 'text-[#3B82F6]',
  info: 'text-[#06B6D4]',
};

export const SEVERITY_SWATCH_CLASSES: Record<Exclude<SeverityLevel, 'info'>, string> = {
  critical: 'bg-[#EF4444]',
  high: 'bg-[#F97316]',
  medium: 'bg-[#EAB308]',
  low: 'bg-[#3B82F6]',
};

export const ORIGIN_STYLES: Record<
  DataOrigin,
  { label: string; fullLabel: string; textClass: string }
> = {
  SIMULATED: {
    label: 'SIMULATED',
    fullLabel: 'Simulated Telemetry',
    textClass: 'text-[#06B6D4]',
  },
  PUBLIC_DATASET: {
    label: 'PUBLIC DATASET',
    fullLabel: 'Historical Public Dataset',
    textClass: 'text-[#F59E0B]',
  },
  LOCAL_TELEMETRY: {
    label: 'LOCAL TELEMETRY',
    fullLabel: 'Local Telemetry',
    textClass: 'text-[#22C55E]',
  },
  EXTERNAL_THREAT_INTEL: {
    label: 'EXTERNAL INTEL',
    fullLabel: 'External Threat Intelligence',
    textClass: 'text-[#D946EF]',
  },
  AI_GENERATED: {
    label: 'AI GENERATED',
    fullLabel: 'AI Generated',
    textClass: 'text-[#A78BFA]',
  },
};

export const DATASET_IMPORT_STATUS_LABELS: Record<DatasetImportStatus, string> = {
  completed: 'Completed',
  completed_with_warnings: 'Completed with Warnings',
  duplicate_skipped: 'Duplicate Skipped',
  failed: 'Failed',
};

export const DATASET_IMPORT_STATUS_COLORS: Record<DatasetImportStatus, string> = {
  completed: SOC_COLORS.healthy,
  completed_with_warnings: SOC_COLORS.publicDataset,
  duplicate_skipped: SOC_COLORS.info,
  failed: SOC_COLORS.critical,
};

export const DATASET_IMPORT_STATUS_TEXT_CLASSES: Record<DatasetImportStatus, string> = {
  completed: 'text-[#22C55E]',
  completed_with_warnings: 'text-[#F59E0B]',
  duplicate_skipped: 'text-[#06B6D4]',
  failed: 'text-[#EF4444]',
};

export const CATEGORY_COLORS: Record<SecurityEvent['category'], string> = {
  network_anomaly: SOC_COLORS.high,
  data_exfiltration: SOC_COLORS.blocked,
  endpoint_execution: SOC_COLORS.ai,
  authentication: SOC_COLORS.medium,
  policy_violation: SOC_COLORS.low,
};

export function getAnalyticsCategoryColor(categoryLabel: string): string {
  const normalized = categoryLabel.toLowerCase().replace(/\s+/g, '_');
  if (normalized in CATEGORY_COLORS) {
    return CATEGORY_COLORS[normalized as SecurityEvent['category']];
  }
  return SOC_COLORS.info;
}

export const DISPOSITION_TEXT_CLASSES: Record<
  NonNullable<SecurityEvent['disposition']>,
  string
> = {
  allowed: 'text-[#22C55E]',
  blocked: 'text-[#F43F5E]',
  flagged: 'text-[#F97316]',
};

export const RISK_TIER_TEXT_CLASSES: Record<RiskAssessment['riskTier'], string> = {
  critical: 'text-[#EF4444]',
  elevated: 'text-[#F97316]',
  moderate: 'text-[#EAB308]',
  guarded: 'text-[#22C55E]',
};

export const SANDBOX_VERDICT_TEXT_CLASSES: Record<SandboxScan['verdict'], string> = {
  malicious: 'text-[#EF4444]',
  suspicious: 'text-[#F97316]',
  benign: 'text-[#22C55E]',
  pending: 'text-[#38BDF8]',
};

export const SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES: Record<SandboxVerdict, string> = {
  malicious: 'text-[#EF4444]',
  suspicious: 'text-[#F97316]',
  benign: 'text-[#22C55E]',
  inconclusive: 'text-[#EAB308]',
  pending: 'text-[#38BDF8]',
};

export const SANDBOX_INVESTIGATION_VERDICT_LABELS: Record<SandboxVerdict, string> = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  benign: 'Benign',
  inconclusive: 'Inconclusive',
  pending: 'Pending',
};

export const SANDBOX_RISK_CLASS_TEXT_CLASSES: Record<SandboxRiskClassification, string> = {
  Critical: 'text-[#EF4444]',
  High: 'text-[#F97316]',
  Medium: 'text-[#EAB308]',
  Low: 'text-[#3B82F6]',
  Informational: 'text-[#06B6D4]',
};

export const SANDBOX_INVESTIGATION_STATUS_TEXT_CLASSES: Record<
  SandboxInvestigationStatus,
  string
> = {
  queued: 'text-[#94A3B8]',
  running: 'text-[#38BDF8]',
  completed: 'text-[#22C55E]',
  partial: 'text-[#EAB308]',
  blocked: 'text-[#F43F5E]',
  failed: 'text-[#EF4444]',
};

export const SANDBOX_MODULE_STATUS_TEXT_CLASSES: Record<SandboxModuleStatus, string> = {
  pending: 'text-[#94A3B8]',
  completed: 'text-[#22C55E]',
  partial: 'text-[#EAB308]',
  unavailable: 'text-[#94A3B8]',
  not_configured: 'text-[#06B6D4]',
  blocked: 'text-[#F43F5E]',
  simulated: 'text-[#06B6D4]',
  error: 'text-[#EF4444]',
};

export const DETECTION_CATEGORY_LABELS: Record<DetectionCategory, string> = {
  brute_force_auth: 'Brute-Force Auth',
  repeated_failed_logins: 'Repeated Failed Logins',
  suspicious_login_pattern: 'Suspicious Login Pattern',
  unusual_network_traffic: 'Unusual Network Traffic',
  port_scanning: 'Port Scanning',
  suspicious_outbound: 'Suspicious Outbound',
  malware_indicators: 'Malware Indicators',
  firewall_denied_activity: 'Firewall Denied Activity',
  repeated_suspicious_destinations: 'Repeated Suspicious Dest',
  multi_event_attack_sequence: 'Multi-Event Attack Sequence',
};

export const DETECTION_CATEGORY_COLORS: Record<DetectionCategory, string> = {
  brute_force_auth: SOC_COLORS.high,
  repeated_failed_logins: SOC_COLORS.medium,
  suspicious_login_pattern: SOC_COLORS.info,
  unusual_network_traffic: SOC_COLORS.active,
  port_scanning: SOC_COLORS.low,
  suspicious_outbound: SOC_COLORS.blocked,
  malware_indicators: SOC_COLORS.ai,
  firewall_denied_activity: SOC_COLORS.blocked,
  repeated_suspicious_destinations: SOC_COLORS.externalIntel,
  multi_event_attack_sequence: SOC_COLORS.critical,
};

export const DETECTION_CATEGORY_TEXT_CLASSES: Record<DetectionCategory, string> = {
  brute_force_auth: 'text-[#F97316]',
  repeated_failed_logins: 'text-[#EAB308]',
  suspicious_login_pattern: 'text-[#06B6D4]',
  unusual_network_traffic: 'text-[#38BDF8]',
  port_scanning: 'text-[#3B82F6]',
  suspicious_outbound: 'text-[#F43F5E]',
  malware_indicators: 'text-[#A78BFA]',
  firewall_denied_activity: 'text-[#F43F5E]',
  repeated_suspicious_destinations: 'text-[#D946EF]',
  multi_event_attack_sequence: 'text-[#EF4444]',
};

export const DETECTION_STATUS_LABELS: Record<DetectionAlertStatus, string> = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  investigating: 'Investigating',
  resolved: 'Resolved',
};

export const DETECTION_STATUS_CLASSES: Record<DetectionAlertStatus, string> = {
  open: 'text-[#EF4444]',
  acknowledged: 'text-[#EAB308]',
  investigating: 'text-[#38BDF8]',
  resolved: 'text-[#22C55E]',
};

export const INCIDENT_STATUS_LABELS: Record<IncidentStatus, string> = {
  new: 'New',
  open: 'Open',
  investigating: 'Investigating',
  containment: 'Containment',
  eradication: 'Eradication',
  recovery: 'Recovery',
  resolved: 'Resolved',
  closed: 'Closed',
};

export const INCIDENT_STATUS_COLORS: Record<IncidentStatus, string> = {
  new: SOC_COLORS.info,
  open: SOC_COLORS.critical,
  investigating: SOC_COLORS.active,
  containment: SOC_COLORS.high,
  eradication: SOC_COLORS.blocked,
  recovery: SOC_COLORS.ai,
  resolved: SOC_COLORS.healthy,
  closed: SOC_COLORS.textSecondary,
};

export const INCIDENT_STATUS_TEXT_CLASSES: Record<IncidentStatus, string> = {
  new: 'text-[#06B6D4]',
  open: 'text-[#EF4444]',
  investigating: 'text-[#38BDF8]',
  containment: 'text-[#F97316]',
  eradication: 'text-[#F43F5E]',
  recovery: 'text-[#A78BFA]',
  resolved: 'text-[#22C55E]',
  closed: 'text-[#94A3B8]',
};

export const INCIDENT_PRIORITY_LABELS: Record<IncidentPriority, string> = {
  p1: 'P1 · Critical',
  p2: 'P2 · High',
  p3: 'P3 · Medium',
  p4: 'P4 · Low',
};

export const INCIDENT_PRIORITY_CLASSES: Record<IncidentPriority, string> = {
  p1: 'text-[#EF4444]',
  p2: 'text-[#F97316]',
  p3: 'text-[#EAB308]',
  p4: 'text-[#3B82F6]',
};

export const INCIDENT_CATEGORY_LABELS: Record<IncidentCategory, string> = {
  intrusion_lateral_movement: 'Lateral Movement',
  data_exfiltration: 'Data Exfiltration',
  credential_attack: 'Credential Attack',
  malware_execution: 'Malware Execution',
  reconnaissance_scanning: 'Recon & Scanning',
  policy_anomaly: 'Policy Anomaly',
  multi_stage_attack: 'Multi-Stage Attack',
};

export const TASK_STATUS_LABELS: Record<InvestigationTaskStatus, string> = {
  pending: 'Pending',
  in_progress: 'In Progress',
  completed: 'Completed',
  blocked: 'Blocked',
};

export const TASK_STATUS_CLASSES: Record<InvestigationTaskStatus, string> = {
  pending: 'text-[#94A3B8]',
  in_progress: 'text-[#38BDF8]',
  completed: 'text-[#22C55E]',
  blocked: 'text-[#F43F5E]',
};

export const IOC_TYPE_LABELS: Record<ThreatIndicatorType, string> = {
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  ip: 'IP Address',
  domain: 'Domain',
  url: 'URL',
  hash_md5: 'MD5',
  hash_sha1: 'SHA-1',
  hash_sha256: 'SHA-256',
  cve: 'CVE',
};

export const IOC_TYPE_COLORS: Record<ThreatIndicatorType, string> = {
  ipv4: SOC_COLORS.externalIntel,
  ipv6: SOC_COLORS.ai,
  ip: SOC_COLORS.externalIntel,
  domain: SOC_COLORS.info,
  url: SOC_COLORS.high,
  hash_md5: SOC_COLORS.medium,
  hash_sha1: SOC_COLORS.active,
  hash_sha256: SOC_COLORS.blocked,
  cve: SOC_COLORS.low,
};

export const REPUTATION_LABELS: Record<ThreatReputation, string> = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  clean: 'Clean',
  unknown: 'Unknown',
};

export const REPUTATION_COLORS: Record<ThreatReputation, string> = {
  malicious: SOC_COLORS.critical,
  suspicious: SOC_COLORS.high,
  clean: SOC_COLORS.healthy,
  unknown: SOC_COLORS.textSecondary,
};

export const REPUTATION_TEXT_CLASSES: Record<ThreatReputation, string> = {
  malicious: 'text-[#EF4444]',
  suspicious: 'text-[#F97316]',
  clean: 'text-[#22C55E]',
  unknown: 'text-[#94A3B8]',
};

export const REPUTATION_SWATCH_CLASSES: Record<ThreatReputation, string> = {
  malicious: 'bg-[#EF4444]',
  suspicious: 'bg-[#F97316]',
  clean: 'bg-[#22C55E]',
  unknown: 'bg-[#94A3B8]',
};
