import crypto from 'crypto';
import type {
  DataOrigin,
  DetectionAlert,
  DetectionAlertStatus,
  DetectionCategory,
  DetectionDatasetMetadata,
  DetectionRule,
  DetectionRuleThresholdConfig,
  Incident,
  SecurityEvent,
  SeverityLevel,
  ThreatIndicator,
} from '../../src/shared/types/security.ts';
import type { DetectionRuleConfigRecord } from '../repositories/interfaces.ts';

interface EvaluationContext {
  events: SecurityEvent[];
  indicators: ThreatIndicator[];
  thresholdConfig?: DetectionRuleThresholdConfig;
}

interface RuleClusterDatasetEvidence {
  failedAttemptCount?: number;
  distinctInvalidUsernameCount?: number;
  relatedSuccessfulEventIds?: string[];
  windowMinutes?: number;
}

interface RuleCluster {
  key: string;
  title: string;
  events: SecurityEvent[];
  severityOverride?: SeverityLevel;
  confidenceAdjustment?: number;
  explanation: string;
  datasetEvidence?: RuleClusterDatasetEvidence;
}

interface RuleDefinition {
  id: string;
  targetOrigin: DataOrigin;
  name: string;
  description: string;
  category: SecurityEvent['category'];
  detectionCategory: DetectionCategory;
  severity: SeverityLevel;
  mitreTechnique: string;
  defaultEnabled: boolean;
  defaultConfidence: number;
  defaultThreshold?: DetectionRuleThresholdConfig;
  conditions: string[];
  recommendedAction: string;
  defaultExplanation: string;
  evaluateClusters: (ctx: EvaluationContext) => RuleCluster[];
}

interface TimedEvent {
  evt: SecurityEvent;
  ms: number;
}

function uniqueSorted(values: string[]): string[] {
  return Array.from(new Set(values.filter(Boolean))).sort();
}

function sanitizeIdPart(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 32);
}

function buildPublicDetectionId(ruleId: string, canonicalKey: string): string {
  const ruleSuffix = ruleId.replace(/^PUB-RULE-/, '');
  const readablePart = sanitizeIdPart(canonicalKey).slice(0, 24) || 'cluster';
  const hashSuffix = crypto
    .createHash('sha256')
    .update(`${ruleId}\n${canonicalKey}`)
    .digest('hex')
    .slice(0, 8);
  return `PUB-DET-${ruleSuffix}-${readablePart}-${hashSuffix}`;
}

function extractUserFromPayload(payload: string): string | null {
  const userMatch = payload.match(/user=([a-zA-Z0-9._-]+)/i);
  if (userMatch) return userMatch[1];
  const sshUserMatch = payload.match(/Failed password for (?:invalid user )?([a-zA-Z0-9._-]+)/i);
  if (sshUserMatch) return sshUserMatch[1];
  return null;
}

function isThreateningIndicator(ioc: ThreatIndicator): boolean {
  return ioc.active && (ioc.reputation === 'malicious' || ioc.reputation === 'suspicious');
}

function extractIndicatorHits(
  events: SecurityEvent[],
  indicators: ThreatIndicator[],
  clusterOrigin: DataOrigin,
): ThreatIndicator[] {
  const activeIndicators = indicators.filter((ioc) => {
    if (!isThreateningIndicator(ioc)) return false;
    // Never let simulated seed IOCs inflate or pollute PUBLIC_DATASET alerts.
    if (clusterOrigin === 'PUBLIC_DATASET' && ioc.isSimulated) return false;
    return true;
  });

  return activeIndicators.filter((ioc) => {
    const val = ioc.value.toLowerCase();
    return events.some(
      (evt) =>
        evt.sourceIp.toLowerCase() === val ||
        (evt.destinationIp.length > 0 && evt.destinationIp.toLowerCase() === val) ||
        evt.rawPayloadSummary.toLowerCase().includes(val) ||
        evt.summary.toLowerCase().includes(val),
    );
  });
}

function groupBy<T>(items: T[], getKey: (item: T) => string): Map<string, T[]> {
  const map = new Map<string, T[]>();
  for (const item of items) {
    const key = getKey(item);
    const list = map.get(key) ?? [];
    list.push(item);
    map.set(key, list);
  }
  return map;
}

function deduplicateAndSortEvents(events: SecurityEvent[]): SecurityEvent[] {
  const byId = new Map<string, SecurityEvent>();
  for (const evt of events) {
    if (!byId.has(evt.id)) {
      byId.set(evt.id, evt);
    }
  }
  return Array.from(byId.values()).sort((a, b) => {
    const diff = Date.parse(a.timestamp) - Date.parse(b.timestamp);
    if (diff !== 0) return diff;
    const lineA = a.datasetMeta?.sourceLineNumber ?? 0;
    const lineB = b.datasetMeta?.sourceLineNumber ?? 0;
    if (lineA !== lineB) return lineA - lineB;
    return a.id.localeCompare(b.id);
  });
}

function toChronologicalTimedEvents(events: SecurityEvent[]): TimedEvent[] {
  const timed: TimedEvent[] = [];
  for (const evt of deduplicateAndSortEvents(events)) {
    const ms = Date.parse(evt.timestamp);
    if (Number.isFinite(ms)) {
      timed.push({ evt, ms });
    }
  }
  return timed;
}

function buildDatasetEvidenceSuffix(events: SecurityEvent[]): {
  datasetSummary: string;
  timestampCaveat: string;
  datasetMeta: DetectionDatasetMetadata;
} {
  const datasetIds = uniqueSorted(
    events.map((e) => e.datasetMeta?.datasetId ?? '').filter(Boolean),
  );
  const datasetNames = uniqueSorted(
    events.map((e) => e.datasetMeta?.datasetName ?? '').filter(Boolean),
  );
  const importIds = uniqueSorted(
    events.map((e) => e.datasetMeta?.importId ?? '').filter(Boolean),
  );
  const actorUsernames = uniqueSorted(
    events.map((e) => e.actorUsername?.trim() ?? '').filter(Boolean),
  );
  const timestampYearInferred = events.some((e) => Boolean(e.datasetMeta?.timestampYearInferred));
  const rawTimestamps = events
    .map((e) => e.datasetMeta?.originalTimestampRaw)
    .filter((v): v is string => Boolean(v));
  const originalTimestampsSample =
    rawTimestamps.length <= 4
      ? rawTimestamps
      : [
          rawTimestamps[0],
          rawTimestamps[1],
          rawTimestamps[rawTimestamps.length - 2],
          rawTimestamps[rawTimestamps.length - 1],
        ];

  const datasetLabel =
    datasetNames.length > 0 ? datasetNames.join(', ') : 'Public Security Dataset';
  const importLabel = importIds.length > 0 ? importIds.join(', ') : 'unspecified-import';
  const rawSpan =
    rawTimestamps.length > 0
      ? ` Original log timestamps: "${rawTimestamps[0]}" through "${rawTimestamps[rawTimestamps.length - 1]}".`
      : '';

  const uncertaintyNote = timestampYearInferred
    ? 'Source timestamps omitted a calendar year and were normalized with an inferred or epoch-placeholder year; relative event-time intervals are preserved, while absolute calendar dates and dataset completeness outside the imported file cannot be verified.'
    : 'Evidence is derived from a bounded historical public dataset import; completeness outside the imported file is not assumed.';

  return {
    datasetSummary: `Dataset: ${datasetLabel} (import: ${importLabel}).${rawSpan}`,
    timestampCaveat: `Uncertainty & scope: ${uncertaintyNote}`,
    datasetMeta: {
      datasetIds,
      datasetNames,
      importIds,
      isHistorical: true,
      timestampYearInferred,
      originalTimestampsSample,
      actorUsernames,
      uncertaintyNote,
    },
  };
}

const RULE_DEFINITIONS: RuleDefinition[] = [
  // =========================================================================
  // EXISTING SIMULATED RULES (SIM-RULE-001 through SIM-RULE-011) — PRESERVED
  // =========================================================================
  {
    id: 'SIM-RULE-001',
    targetOrigin: 'SIMULATED',
    name: 'SSH Brute-Force Authentication Threshold',
    description:
      'Triggers when a single external or internal source IP generates 3 or more failed SSH authentication attempts against a host.',
    category: 'authentication',
    detectionCategory: 'brute_force_auth',
    severity: 'high',
    mitreTechnique: 'T1110.003',
    defaultEnabled: true,
    defaultConfidence: 91,
    conditions: [
      'protocol == SSH AND destinationPort == 22',
      'category == authentication AND disposition == blocked',
      'count(events grouped by sourceIp) >= 3',
    ],
    recommendedAction:
      'Enforce temporary IP block on the bastion security group, verify SSH public-key-only enforcement, and audit targeted accounts for any successful logins.',
    defaultExplanation:
      'Aggregates repeated SSH password and public-key failures from the same source IP to distinguish automated brute-force sprays from isolated mistyped logins.',
    evaluateClusters: ({ events }) => {
      const sshFailures = events.filter(
        (evt) =>
          evt.protocol === 'SSH' &&
          evt.category === 'authentication' &&
          evt.disposition === 'blocked' &&
          (evt.rawPayloadSummary.toLowerCase().includes('failed password') ||
            evt.eventType.toLowerCase().includes('spray') ||
            evt.eventType.toLowerCase().includes('brute-force')),
      );
      const bySource = groupBy(sshFailures, (evt) => evt.sourceIp);
      const clusters: RuleCluster[] = [];
      for (const [sourceIp, matched] of bySource.entries()) {
        if (matched.length >= 3) {
          const targets = uniqueSorted(matched.map((e) => e.host));
          const users = uniqueSorted(
            matched.map((e) => extractUserFromPayload(e.rawPayloadSummary) ?? 'unknown'),
          );
          clusters.push({
            key: sourceIp,
            title: `SSH Brute-Force Campaign from ${sourceIp}`,
            events: matched,
            explanation: `Source IP ${sourceIp} generated ${matched.length} blocked SSH authentication attempts targeting ${targets.join(', ')} across accounts [${users.join(', ')}], meeting the >= 3 brute-force threshold.`,
          });
        }
      }
      return clusters;
    },
  },
  {
    id: 'SIM-RULE-002',
    targetOrigin: 'SIMULATED',
    name: 'Repeated Failed Logins on Account or Source IP',
    description:
      'Identifies 3 or more failed application or SSO login attempts tied to the same service account or source IP.',
    category: 'authentication',
    detectionCategory: 'repeated_failed_logins',
    severity: 'medium',
    mitreTechnique: 'T1110.001',
    defaultEnabled: true,
    defaultConfidence: 87,
    conditions: [
      'category == authentication AND protocol IN (HTTPS, HTTP)',
      'disposition == blocked AND rawPayloadSummary CONTAINS iam_auth=FAIL OR status=401',
      'count(events grouped by sourceIp + account) >= 3',
    ],
    recommendedAction:
      'Confirm whether svc-billing-sync credentials are stale in deployment automation, apply adaptive MFA/rate-limiting on the SSO gateway, and inspect source IP reputation.',
    defaultExplanation:
      'Correlates consecutive application authentication rejections (HTTP 401 / iam_auth=FAIL) per source IP and target account to catch password guessing and broken credential loops.',
    evaluateClusters: ({ events }) => {
      const appFailures = events.filter(
        (evt) =>
          evt.category === 'authentication' &&
          evt.protocol !== 'SSH' &&
          evt.disposition === 'blocked' &&
          (evt.rawPayloadSummary.includes('iam_auth=FAIL') ||
            evt.rawPayloadSummary.includes('status=401') ||
            evt.eventType.toLowerCase().includes('login failure')),
      );
      const bySource = groupBy(appFailures, (evt) => evt.sourceIp);
      const clusters: RuleCluster[] = [];
      for (const [sourceIp, matched] of bySource.entries()) {
        if (matched.length >= 3) {
          const users = uniqueSorted(
            matched.map((e) => extractUserFromPayload(e.rawPayloadSummary) ?? 'unknown'),
          );
          clusters.push({
            key: sourceIp,
            title: `Repeated SSO Login Failures for ${users.join(', ')} (${sourceIp})`,
            events: matched,
            explanation: `Detected ${matched.length} consecutive HTTP 401 / IAM authentication failures from ${sourceIp} against account(s) [${users.join(', ')}] on ${uniqueSorted(matched.map((e) => e.host)).join(', ')}.`,
          });
        }
      }
      return clusters;
    },
  },
  {
    id: 'SIM-RULE-003',
    targetOrigin: 'SIMULATED',
    name: 'Suspicious Login Pattern & Token Replay',
    description:
      'Detects anomalous authentication patterns including API token replay from non-standard subnets and off-hours geo-fenced login blocks.',
    category: 'authentication',
    detectionCategory: 'suspicious_login_pattern',
    severity: 'medium',
    mitreTechnique: 'T1550.001',
    defaultEnabled: true,
    defaultConfidence: 84,
    conditions: [
      'category == authentication',
      'rawPayloadSummary CONTAINS token_replay_detected OR geo-time-fence',
    ],
    recommendedAction:
      'Revoke and rotate the replayed API session token, verify originating workload identity, and confirm change-window controls on SSH bastion access.',
    defaultExplanation:
      'Flags credential and token usage violating baseline subnet, change-window, or geo-time-fence policies even when failure counts remain below brute-force thresholds.',
    evaluateClusters: ({ events }) => {
      const anomalous = events.filter(
        (evt) =>
          evt.category === 'authentication' &&
          (evt.rawPayloadSummary.includes('token_replay_detected') ||
            evt.rawPayloadSummary.includes('geo-time-fence')),
      );
      if (anomalous.length === 0) return [];
      return [
        {
          key: 'auth-anomalies',
          title: 'Token Replay & Off-Hours Access Pattern Detected',
          events: anomalous,
          explanation: `Identified ${anomalous.length} suspicious authentication events (${anomalous.map((e) => e.id).join(', ')}) involving non-standard subnet token replay and off-hours geo-time-fence policy violations.`,
        },
      ];
    },
  },
  {
    id: 'SIM-RULE-004',
    targetOrigin: 'SIMULATED',
    name: 'Lateral SMB Named-Pipe & Admin Share Enumeration',
    description:
      'Detects SMB port 445 TreeConnect probes targeting IPC$ or ADMIN$ shares across internal directory infrastructure.',
    category: 'network_anomaly',
    detectionCategory: 'unusual_network_traffic',
    severity: 'critical',
    mitreTechnique: 'T1021.002',
    defaultEnabled: true,
    defaultConfidence: 95,
    conditions: [
      'protocol == SMB AND destinationPort == 445',
      'rawPayloadSummary CONTAINS IPC$ OR ADMIN$',
    ],
    recommendedAction:
      'Isolate initiating endpoints, enforce SMB signing and host firewall segmentation on domain controllers, and inspect lateral movement timelines.',
    defaultExplanation:
      'SMB TreeConnect enumeration against IPC$ and ADMIN$ shares is a high-signal lateral movement precursor targeting Windows administrative interfaces.',
    evaluateClusters: ({ events }) => {
      const smbEvents = events.filter(
        (evt) => evt.protocol === 'SMB' && evt.destinationPort === 445,
      );
      if (smbEvents.length === 0) return [];
      return [
        {
          key: 'smb-lateral',
          title: 'Lateral SMB IPC$ & ADMIN$ Share Enumeration',
          events: smbEvents,
          explanation: `Observed ${smbEvents.length} SMB port 445 enumeration events (${smbEvents.map((e) => e.id).join(', ')}) targeting IPC$ and ADMIN$ shares on ${uniqueSorted(smbEvents.map((e) => e.destinationIp)).join(', ')}.`,
        },
      ];
    },
  },
  {
    id: 'SIM-RULE-005',
    targetOrigin: 'SIMULATED',
    name: 'High-Entropy DNS TXT Tunneling & Sinkhole Burst',
    description:
      'Flags anomalous DNS TXT query bursts and sinkholed C2 domain lookups indicative of covert DNS communication.',
    category: 'data_exfiltration',
    detectionCategory: 'unusual_network_traffic',
    severity: 'high',
    mitreTechnique: 'T1048.003',
    defaultEnabled: true,
    defaultConfidence: 90,
    conditions: [
      'protocol == DNS AND destinationPort == 53',
      'category == data_exfiltration OR rawPayloadSummary CONTAINS dns_sinkhole=true OR TXT query',
    ],
    recommendedAction:
      'Quarantine source gateway process issuing TXT queries, block telemetry-sync-demo.example at DNS RPZ, and inspect packet captures for encoded payload staging.',
    defaultExplanation:
      'Combines high-rate subdomain entropy TXT queries with DNS sinkhole hits against the same external resolver to surface covert DNS tunneling channels.',
    evaluateClusters: ({ events }) => {
      const dnsAnomalies = events.filter(
        (evt) =>
          evt.protocol === 'DNS' &&
          (evt.category === 'data_exfiltration' ||
            evt.rawPayloadSummary.includes('dns_sinkhole=true') ||
            evt.rawPayloadSummary.includes('TXT query')),
      );
      if (dnsAnomalies.length === 0) return [];
      return [
        {
          key: 'dns-tunnel',
          title: 'High-Entropy DNS TXT Burst & Sinkhole Traffic',
          events: dnsAnomalies,
          explanation: `Detected ${dnsAnomalies.length} anomalous DNS events from ${uniqueSorted(dnsAnomalies.map((e) => e.sourceIp)).join(', ')} toward external resolver ${uniqueSorted(dnsAnomalies.map((e) => e.destinationIp)).join(', ')}, including 214 TXT queries/min and sinkholed domain hits.`,
        },
      ];
    },
  },
  {
    id: 'SIM-RULE-006',
    targetOrigin: 'SIMULATED',
    name: 'Multi-Port Perimeter SYN Reconnaissance',
    description:
      'Triggers when an external source probes 3 or more distinct destination ports against an internal asset via blocked TCP SYN packets.',
    category: 'network_anomaly',
    detectionCategory: 'port_scanning',
    severity: 'high',
    mitreTechnique: 'T1595.001',
    defaultEnabled: true,
    defaultConfidence: 89,
    conditions: [
      'protocol == TCP AND disposition == blocked',
      'rawPayloadSummary CONTAINS fw_action=DENY',
      'count(distinct destinationPort grouped by sourceIp) >= 3',
    ],
    recommendedAction:
      'Add source IP to perimeter blocklist, validate bastion exposure rules so management ports (23, 3389, 5985) remain unreachable externally, and monitor follow-on probes.',
    defaultExplanation:
      'Detects horizontal or vertical port sweeps by tracking distinct blocked TCP destination ports initiated by a single external scanner.',
    evaluateClusters: ({ events }) => {
      const blockedTcp = events.filter(
        (evt) =>
          evt.protocol === 'TCP' &&
          evt.disposition === 'blocked' &&
          evt.rawPayloadSummary.includes('fw_action=DENY'),
      );
      const bySource = groupBy(blockedTcp, (evt) => evt.sourceIp);
      const clusters: RuleCluster[] = [];
      for (const [sourceIp, matched] of bySource.entries()) {
        const distinctPorts = Array.from(new Set(matched.map((e) => e.destinationPort))).sort(
          (a, b) => a - b,
        );
        if (distinctPorts.length >= 3) {
          clusters.push({
            key: sourceIp,
            title: `Multi-Port TCP Scan from ${sourceIp} (${distinctPorts.length} ports)`,
            events: matched,
            explanation: `External IP ${sourceIp} probed ${distinctPorts.length} distinct management ports (${distinctPorts.join(', ')}) on ${uniqueSorted(matched.map((e) => e.destinationIp)).join(', ')} within a 67-second perimeter window.`,
          });
        }
      }
      return clusters;
    },
  },
  {
    id: 'SIM-RULE-007',
    targetOrigin: 'SIMULATED',
    name: 'Suspicious Outbound Exfiltration & Non-Standard Egress',
    description:
      'Detects DLP-blocked oversized archive uploads and outbound connections targeting non-standard C2 ports (e.g. TCP 4444).',
    category: 'data_exfiltration',
    detectionCategory: 'suspicious_outbound',
    severity: 'critical',
    mitreTechnique: 'T1041',
    defaultEnabled: true,
    defaultConfidence: 93,
    conditions: [
      'rawPayloadSummary CONTAINS dlp_action=BLOCK OR destinationPort == 4444',
      'sourceIp IN 10.24.0.0/16 AND disposition == blocked',
    ],
    recommendedAction:
      'Contain originating finance workstations, capture process command lines initiating outbound transfers, and block destination IPs at the egress proxy.',
    defaultExplanation:
      'Identifies internal endpoints attempting unauthorized high-volume data transfers or reverse-shell port egress outside approved HTTPS channels.',
    evaluateClusters: ({ events }) => {
      const suspiciousOutbound = events.filter(
        (evt) =>
          evt.rawPayloadSummary.includes('dlp_action=BLOCK') ||
          evt.destinationPort === 4444,
      );
      if (suspiciousOutbound.length === 0) return [];
      return [
        {
          key: 'outbound-exfil-c2',
          title: 'Suspicious Outbound Archive Transfer & Port 4444 Egress',
          events: suspiciousOutbound,
          explanation: `Flagged ${suspiciousOutbound.length} outbound egress events (${suspiciousOutbound.map((e) => e.id).join(', ')}): a 148 MB encrypted DLP-blocked upload to 192.0.2.155:443 and an unapproved TCP/4444 egress attempt to 203.0.113.91.`,
        },
      ];
    },
  },
  {
    id: 'SIM-RULE-008',
    targetOrigin: 'SIMULATED',
    name: 'Malware Script Execution & Obfuscation Indicators',
    description:
      'Detects endpoint telemetry showing base64-encoded PowerShell (-Enc) or unsigned script child interpreters spawned by server runtimes.',
    category: 'endpoint_execution',
    detectionCategory: 'malware_indicators',
    severity: 'high',
    mitreTechnique: 'T1059.001',
    defaultEnabled: true,
    defaultConfidence: 92,
    conditions: [
      'category == endpoint_execution',
      'rawPayloadSummary CONTAINS -Enc OR unsigned_script_child',
    ],
    recommendedAction:
      'Isolate affected hosts in EDR, collect memory and script-block logs, and submit extracted artifacts to the Zero-Day Sandbox for static inspection.',
    defaultExplanation:
      'Matches high-confidence malware loader behaviors in endpoint process telemetry: obfuscated PowerShell payloads and unexpected child interpreters spawned by Node.js.',
    evaluateClusters: ({ events }) => {
      const malwareEvents = events.filter(
        (evt) =>
          evt.category === 'endpoint_execution' &&
          (evt.rawPayloadSummary.toLowerCase().includes('-enc') ||
            evt.rawPayloadSummary.includes('unsigned_script_child')),
      );
      if (malwareEvents.length === 0) return [];
      return [
        {
          key: 'endpoint-loaders',
          title: 'Encoded PowerShell & Unsigned Script Child Execution',
          events: malwareEvents,
          explanation: `Endpoint sensors captured ${malwareEvents.length} execution anomalies (${malwareEvents.map((e) => e.id).join(', ')}): base64-encoded PowerShell followed by C2 beacon on sim-wkst-fin-19.internal and unsigned python3 child spawned by node on sim-worker-node-07.internal.`,
        },
      ];
    },
  },
  {
    id: 'SIM-RULE-009',
    targetOrigin: 'SIMULATED',
    name: 'Firewall-Denied Suspicious Perimeter & Egress Activity',
    description:
      'Aggregates firewall policy denials (`fw_action=DENY`) across perimeter and egress gateways to highlight persistent blocked probing.',
    category: 'policy_violation',
    detectionCategory: 'firewall_denied_activity',
    severity: 'medium',
    mitreTechnique: 'T1571',
    defaultEnabled: true,
    defaultConfidence: 85,
    conditions: [
      'disposition == blocked',
      'rawPayloadSummary CONTAINS fw_action=DENY',
      'count(blocked firewall events) >= 2',
    ],
    recommendedAction:
      'Review firewall deny spikes across SIM-SENSOR-FW-01, correlate outbound denies with endpoint processes, and promote repeat external scanners to permanent deny lists.',
    defaultExplanation:
      'Consolidates explicit firewall DENY decisions across perimeter and internal egress checkpoints to reveal probing patterns before allow-rule bypass occurs.',
    evaluateClusters: ({ events }) => {
      const fwDenied = events.filter(
        (evt) =>
          evt.disposition === 'blocked' && evt.rawPayloadSummary.includes('fw_action=DENY'),
      );
      if (fwDenied.length < 2) return [];
      return [
        {
          key: 'fw-deny-cluster',
          title: `Firewall Denied Suspicious Activity (${fwDenied.length} events)`,
          events: fwDenied,
          explanation: `Perimeter and egress firewall sensor SIM-SENSOR-FW-01 logged ${fwDenied.length} explicit fw_action=DENY blocks (${fwDenied.map((e) => `${e.sourceIp}->${e.destinationIp}:${e.destinationPort}`).join('; ')}).`,
        },
      ];
    },
  },
  {
    id: 'SIM-RULE-010',
    targetOrigin: 'SIMULATED',
    name: 'Repeated Connections to Suspicious External Destinations',
    description:
      'Detects 2 or more connections targeting the same external destination IP associated with IOC intelligence or anomalous/blocked sessions.',
    category: 'network_anomaly',
    detectionCategory: 'repeated_suspicious_destinations',
    severity: 'high',
    mitreTechnique: 'T1071.001',
    defaultEnabled: true,
    defaultConfidence: 90,
    conditions: [
      'count(events grouped by destinationIp) >= 2',
      'destinationIp is external AND (matches active IOC OR multiple blocked/flagged events)',
    ],
    recommendedAction:
      'Block recurring suspicious destination IPs at edge firewall and DNS resolvers, then inspect all internal hosts communicating with each endpoint.',
    defaultExplanation:
      'Tracks repeated multi-session traffic toward suspicious external infrastructure (such as C2 relays or anomalous exfiltration endpoints) across separate timestamps and protocols.',
    evaluateClusters: ({ events, indicators }) => {
      const suspiciousOnly = events.filter(
        (evt) =>
          evt.direction !== 'inbound' &&
          evt.destinationIp.trim().length > 0 &&
          !evt.destinationIp.startsWith('10.') &&
          (evt.disposition === 'blocked' ||
            evt.disposition === 'flagged' ||
            indicators.some(
              (ioc) => isThreateningIndicator(ioc) && ioc.value === evt.destinationIp,
            )),
      );
      const byDest = groupBy(suspiciousOnly, (evt) => evt.destinationIp);
      const clusters: RuleCluster[] = [];
      for (const [destIp, matched] of byDest.entries()) {
        if (matched.length >= 2) {
          const iocMatches = extractIndicatorHits(matched, indicators, 'SIMULATED');
          clusters.push({
            key: destIp,
            title: `Repeated Connections to Suspicious Destination ${destIp}`,
            events: matched,
            severityOverride: iocMatches.some((i) => i.severity === 'critical')
              ? 'critical'
              : 'high',
            explanation: `Observed ${matched.length} suspicious outbound events targeting ${destIp} from ${uniqueSorted(matched.map((e) => e.sourceIp)).join(', ')} across protocols [${uniqueSorted(matched.map((e) => e.protocol)).join(', ')}]${iocMatches.length > 0 ? ` (matched IOC: ${iocMatches.map((i) => i.id).join(', ')})` : ''}.`,
          });
        }
      }
      return clusters;
    },
  },
  {
    id: 'SIM-RULE-011',
    targetOrigin: 'SIMULATED',
    name: 'Multi-Stage Host Attack Sequence Correlation',
    description:
      'Correlates 3 or more high/critical or blocked/flagged events involving the same internal host across distinct MITRE ATT&CK tactics.',
    category: 'endpoint_execution',
    detectionCategory: 'multi_event_attack_sequence',
    severity: 'critical',
    mitreTechnique: 'T1059.001',
    defaultEnabled: true,
    defaultConfidence: 96,
    conditions: [
      'severity IN (critical, high) AND disposition IN (blocked, flagged)',
      'count(events grouped by host) >= 3',
      'count(distinct mitreTactic on host) >= 2',
    ],
    recommendedAction:
      'Immediately isolate the correlated host from the internal network, preserve volatile forensic artifacts, and escalate the full multi-stage attack chain to Tier 2 Incident Response.',
    defaultExplanation:
      'Links seemingly separate alerts occurring on the same internal asset across multiple ATT&CK tactics (e.g., Lateral Movement, Execution, C2, Exfiltration) into a single high-confidence attack chain.',
    evaluateClusters: ({ events }) => {
      const significant = events.filter(
        (evt) =>
          (evt.severity === 'critical' || evt.severity === 'high') &&
          (evt.disposition === 'blocked' || evt.disposition === 'flagged'),
      );
      const byHost = groupBy(significant, (evt) => evt.host);
      const clusters: RuleCluster[] = [];
      for (const [host, matched] of byHost.entries()) {
        const distinctTactics = uniqueSorted(matched.map((e) => e.mitreTactic));
        if (matched.length >= 3 && distinctTactics.length >= 2) {
          clusters.push({
            key: host,
            title: `Multi-Stage Attack Sequence on ${host}`,
            events: matched,
            explanation: `Correlated ${matched.length} high/critical events on ${host} spanning ${distinctTactics.length} MITRE ATT&CK tactics (${distinctTactics.join(' -> ')}), indicating a coordinated multi-step intrusion attempt.`,
          });
        }
      }
      return clusters;
    },
  },

  // =========================================================================
  // STAGE 6C: DEDICATED PUBLIC DATASET OPENSSH RULES (PUB-RULE-SSH-001..003)
  // =========================================================================
  {
    id: 'PUB-RULE-SSH-001',
    targetOrigin: 'PUBLIC_DATASET',
    name: 'SSH Authentication Failure Burst (Public Dataset)',
    description:
      'Detects repeated failed inbound OpenSSH authentication attempts (authOutcome == failed) against the same target host, grouped by source IP and actorUsername (when present) within a configurable event-time window (default: >= 5 failures within 5 minutes). Does not count successful logins and does not infer firewall blocking.',
    category: 'authentication',
    detectionCategory: 'brute_force_auth',
    severity: 'high',
    mitreTechnique: 'T1110.001',
    defaultEnabled: true,
    defaultConfidence: 88,
    defaultThreshold: { minCount: 5, windowMinutes: 5 },
    conditions: [
      'origin == PUBLIC_DATASET AND protocol == SSH AND direction == inbound',
      'category == authentication AND authOutcome == failed (excludes succeeded)',
      'grouped by (host, sourceIp, actorUsername) within 5-minute event-time window',
      'count(failed attempts) >= 5 (configurable threshold)',
    ],
    recommendedAction:
      'Review the historical OpenSSH authentication burst, correlate whether any subsequent accepted logins occurred from the same source IP, and verify SSH password-policy hardening lessons for production baselines. Do not execute automated live containment from historical dataset records.',
    defaultExplanation:
      'Identifies bursts of failed historical SSH authentication attempts grouped by target host, source IP, and username using normalized event timestamps. Authentication failures indicate rejected credentials, not proof of network firewall blocking.',
    evaluateClusters: ({ events, thresholdConfig }) => {
      const minCount = thresholdConfig?.minCount ?? 5;
      const windowMinutes = thresholdConfig?.windowMinutes ?? 5;
      const windowMs = windowMinutes * 60 * 1000;

      const failedSsh = events.filter(
        (evt) =>
          evt.origin === 'PUBLIC_DATASET' &&
          evt.protocol === 'SSH' &&
          evt.category === 'authentication' &&
          evt.authOutcome === 'failed' &&
          evt.sourceIp.trim().length > 0 &&
          evt.host.trim().length > 0,
      );

      const grouped = groupBy(failedSsh, (evt) => {
        const userKey = evt.actorUsername?.trim().toLowerCase() || 'unspecified';
        return `${evt.host}|${evt.sourceIp}|${userKey}`;
      });

      const clusters: RuleCluster[] = [];
      for (const [groupKey, groupEvents] of grouped.entries()) {
        const timed = toChronologicalTimedEvents(groupEvents);
        let i = 0;
        while (i < timed.length) {
          let j = i;
          while (j + 1 < timed.length && timed[j + 1].ms - timed[i].ms <= windowMs) {
            j += 1;
          }
          const slice = timed.slice(i, j + 1);
          if (slice.length >= minCount) {
            const matchedEvents = slice.map((item) => item.evt);
            const first = matchedEvents[0];
            const last = matchedEvents[matchedEvents.length - 1];
            const usernameDisplay = first.actorUsername?.trim() || 'unspecified';
            const spanSeconds = Math.max(0, Math.round((slice[slice.length - 1].ms - slice[0].ms) / 1000));
            const { datasetSummary, timestampCaveat } = buildDatasetEvidenceSuffix(matchedEvents);

            clusters.push({
              key: `${groupKey}|${first.timestamp}`,
              title: `SSH Auth Failure Burst from ${first.sourceIp} (${usernameDisplay} @ ${first.host})`,
              events: matchedEvents,
              explanation: `Observed evidence: ${matchedEvents.length} failed inbound SSH authentication attempts (authOutcome=failed; not proof of network blocking) from source IP ${first.sourceIp} targeting host ${first.host} for username "${usernameDisplay}" over ${spanSeconds}s (within the ${windowMinutes}-minute event-time window, threshold >= ${minCount}). Analytical conclusion: repeated credential failures are consistent with automated password guessing or brute-force activity and require verification against any subsequent logins. ${datasetSummary} ${timestampCaveat}`,
              datasetEvidence: {
                failedAttemptCount: matchedEvents.length,
                windowMinutes,
              },
            });
            i = j + 1;
          } else {
            i += 1;
          }
        }
      }
      return clusters;
    },
  },
  {
    id: 'PUB-RULE-SSH-002',
    targetOrigin: 'PUBLIC_DATASET',
    name: 'SSH Invalid User Enumeration (Public Dataset)',
    description:
      'Detects repeated inbound OpenSSH attempts referencing distinct non-existent usernames from the same source IP within a configurable event-time window (default: >= 3 distinct invalid usernames within 5 minutes). Counts distinct usernames rather than raw event volume and never infers account compromise.',
    category: 'authentication',
    detectionCategory: 'suspicious_login_pattern',
    severity: 'medium',
    mitreTechnique: 'T1087',
    defaultEnabled: true,
    defaultConfidence: 86,
    defaultThreshold: { minCount: 3, windowMinutes: 5 },
    conditions: [
      'origin == PUBLIC_DATASET AND protocol == SSH AND direction == inbound',
      'authOutcome == invalid_user OR eventType == "SSH Authentication Failure (Invalid User)"',
      'grouped by sourceIp within 5-minute event-time window',
      'count(distinct actorUsername) >= 3 (configurable threshold)',
    ],
    recommendedAction:
      'Inspect the enumerated usernames and originating IP in historical logs to characterize reconnaissance patterns and confirm whether any valid accounts were also targeted. Do not treat invalid-user probes as proof of compromise.',
    defaultExplanation:
      'Probing multiple non-existent usernames from a single source IP within a short event-time window is a strong signal of automated SSH account discovery/dictionary enumeration rather than a mistyped human login.',
    evaluateClusters: ({ events, thresholdConfig }) => {
      const minDistinctUsers = thresholdConfig?.minCount ?? 3;
      const windowMinutes = thresholdConfig?.windowMinutes ?? 5;
      const windowMs = windowMinutes * 60 * 1000;

      const invalidUserEvents = events.filter(
        (evt) =>
          evt.origin === 'PUBLIC_DATASET' &&
          evt.protocol === 'SSH' &&
          evt.category === 'authentication' &&
          (evt.authOutcome === 'invalid_user' ||
            evt.eventType === 'SSH Authentication Failure (Invalid User)') &&
          Boolean(evt.actorUsername?.trim()) &&
          evt.sourceIp.trim().length > 0,
      );

      const bySourceIp = groupBy(invalidUserEvents, (evt) => evt.sourceIp);
      const clusters: RuleCluster[] = [];

      for (const [sourceIp, groupEvents] of bySourceIp.entries()) {
        const timed = toChronologicalTimedEvents(groupEvents);
        let i = 0;
        while (i < timed.length) {
          let j = i;
          while (j + 1 < timed.length && timed[j + 1].ms - timed[i].ms <= windowMs) {
            j += 1;
          }
          const slice = timed.slice(i, j + 1);
          const distinctUsers = uniqueSorted(
            slice.map((item) => item.evt.actorUsername!.trim().toLowerCase()),
          );

          if (distinctUsers.length >= minDistinctUsers) {
            const matchedEvents = slice.map((item) => item.evt);
            const first = matchedEvents[0];
            const hosts = uniqueSorted(matchedEvents.map((e) => e.host));
            const spanSeconds = Math.max(0, Math.round((slice[slice.length - 1].ms - slice[0].ms) / 1000));
            const { datasetSummary, timestampCaveat } = buildDatasetEvidenceSuffix(matchedEvents);

            clusters.push({
              key: `${sourceIp}|${first.timestamp}`,
              title: `SSH Invalid User Enumeration from ${sourceIp} (${distinctUsers.length} usernames)`,
              events: matchedEvents,
              severityOverride: distinctUsers.length >= 10 ? 'high' : 'medium',
              explanation: `Observed evidence: source IP ${sourceIp} probed ${distinctUsers.length} distinct invalid usernames [${distinctUsers.slice(0, 8).join(', ')}${distinctUsers.length > 8 ? ', ...' : ''}] across ${matchedEvents.length} inbound SSH event(s) targeting ${hosts.join(', ')} over ${spanSeconds}s (threshold >= ${minDistinctUsers} distinct invalid usernames in ${windowMinutes} minutes). Analytical conclusion: cycling through multiple non-existent account names indicates automated account discovery/enumeration; this activity alone does not indicate account compromise. ${datasetSummary} ${timestampCaveat}`,
              datasetEvidence: {
                distinctInvalidUsernameCount: distinctUsers.length,
                windowMinutes,
              },
            });
            i = j + 1;
          } else {
            i += 1;
          }
        }
      }
      return clusters;
    },
  },
  {
    id: 'PUB-RULE-SSH-003',
    targetOrigin: 'PUBLIC_DATASET',
    name: 'SSH Successful Login Following Failures (Public Dataset)',
    description:
      'Raises a high-severity investigation alert when a source IP generates multiple failed inbound SSH authentication attempts against a target host and subsequently achieves an accepted SSH login to that same host within a configurable event-time window (default: >= 5 prior failures within 15 minutes before success). Preserves successful authentication distinctly and does not automatically classify the account as compromised.',
    category: 'authentication',
    detectionCategory: 'suspicious_login_pattern',
    severity: 'high',
    mitreTechnique: 'T1078',
    defaultEnabled: true,
    defaultConfidence: 90,
    defaultThreshold: { minCount: 5, windowMinutes: 15 },
    conditions: [
      'origin == PUBLIC_DATASET AND protocol == SSH AND direction == inbound',
      'same sourceIp AND same target host',
      'count(prior authOutcome == failed events occurring before success within 15 minutes) >= 5',
      'followed chronologically by authOutcome == succeeded event (never fires on success alone)',
    ],
    recommendedAction:
      'Investigate the correlated failed attempts and subsequent accepted SSH login to determine whether the successful session was legitimate operator access or unauthorized credential use. Do not execute automated live containment from historical dataset records.',
    defaultExplanation:
      'Correlates bursts of failed SSH logins with a chronologically subsequent accepted SSH login from the same source IP to the same host, prioritizing analyst investigation without presuming compromise.',
    evaluateClusters: ({ events, thresholdConfig }) => {
      const minPriorFailures = thresholdConfig?.minCount ?? 5;
      const windowMinutes = thresholdConfig?.windowMinutes ?? 15;
      const windowMs = windowMinutes * 60 * 1000;

      const sshAuth = events.filter(
        (evt) =>
          evt.origin === 'PUBLIC_DATASET' &&
          evt.protocol === 'SSH' &&
          evt.category === 'authentication' &&
          (evt.authOutcome === 'failed' || evt.authOutcome === 'succeeded') &&
          evt.sourceIp.trim().length > 0 &&
          evt.host.trim().length > 0,
      );

      const bySourceHost = groupBy(sshAuth, (evt) => `${evt.host}|${evt.sourceIp}`);
      const clusters: RuleCluster[] = [];

      for (const [, groupEvents] of bySourceHost.entries()) {
        const failures = toChronologicalTimedEvents(
          groupEvents.filter((e) => e.authOutcome === 'failed'),
        );
        const successes = toChronologicalTimedEvents(
          groupEvents.filter((e) => e.authOutcome === 'succeeded'),
        );

        if (failures.length < minPriorFailures || successes.length === 0) {
          continue;
        }

        for (const success of successes) {
          const priorFailures = failures.filter((f) => {
            const delta = success.ms - f.ms;
            if (delta < 0 || delta > windowMs) return false;
            if (delta === 0) {
              const fLine = f.evt.datasetMeta?.sourceLineNumber;
              const sLine = success.evt.datasetMeta?.sourceLineNumber;
              return fLine !== undefined && sLine !== undefined && fLine < sLine;
            }
            return true;
          });

          if (priorFailures.length >= minPriorFailures) {
            const evidenceEvents = deduplicateAndSortEvents([
              ...priorFailures.map((f) => f.evt),
              success.evt,
            ]);
            const successUser = success.evt.actorUsername?.trim() || 'unspecified';
            const failureUsers = uniqueSorted(
              priorFailures.map((f) => f.evt.actorUsername?.trim() || 'unspecified'),
            );
            const spanSeconds = Math.max(
              0,
              Math.round((success.ms - priorFailures[0].ms) / 1000),
            );
            const { datasetSummary, timestampCaveat } = buildDatasetEvidenceSuffix(evidenceEvents);

            clusters.push({
              key: `${success.evt.host}|${success.evt.sourceIp}|${success.evt.id}`,
              title: `SSH Login After ${priorFailures.length} Failures: ${successUser} @ ${success.evt.host} (${success.evt.sourceIp})`,
              events: evidenceEvents,
              explanation: `Observed evidence: ${priorFailures.length} failed inbound SSH authentication attempts (users: [${failureUsers.join(', ')}]; authOutcome=failed, not proof of network blocking) from source IP ${success.evt.sourceIp} to host ${success.evt.host} were followed chronologically within ${spanSeconds}s (<= ${windowMinutes} minutes) by a successful SSH login (${success.evt.id}) for user "${successUser}". Analytical conclusion: high-severity investigation trigger warranting analyst review to verify whether the login was authorized; successful authentication following failures is NOT treated as automatic proof of account compromise. ${datasetSummary} ${timestampCaveat}`,
              datasetEvidence: {
                failedAttemptCount: priorFailures.length,
                relatedSuccessfulEventIds: [success.evt.id],
                windowMinutes,
              },
            });
          }
        }
      }
      return clusters;
    },
  },
];

export class SecurityDetectionEngine {
  private readonly ruleEnabledState = new Map<string, boolean>(
    RULE_DEFINITIONS.map((rule) => [rule.id, rule.defaultEnabled]),
  );

  private readonly ruleThresholds = new Map<string, DetectionRuleThresholdConfig>(
    RULE_DEFINITIONS.filter((rule) => Boolean(rule.defaultThreshold)).map((rule) => [
      rule.id,
      { ...rule.defaultThreshold! },
    ]),
  );

  public setRuleEnabled(ruleId: string, enabled: boolean): boolean {
    if (!this.ruleEnabledState.has(ruleId)) {
      return false;
    }
    this.ruleEnabledState.set(ruleId, enabled);
    return true;
  }

  public isRuleEnabled(ruleId: string): boolean {
    return this.ruleEnabledState.get(ruleId) ?? false;
  }

  public hasRule(ruleId: string): boolean {
    return this.ruleEnabledState.has(ruleId);
  }

  public getRuleOrigin(ruleId: string): DataOrigin | null {
    return RULE_DEFINITIONS.find((rule) => rule.id === ruleId)?.targetOrigin ?? null;
  }

  public getRuleThreshold(ruleId: string): DetectionRuleThresholdConfig | null {
    const cfg = this.ruleThresholds.get(ruleId);
    return cfg ? { ...cfg } : null;
  }

  public resolveRuleThreshold(
    ruleId: string,
    patch: Partial<DetectionRuleThresholdConfig>,
    baseOverride?: DetectionRuleThresholdConfig,
  ): DetectionRuleThresholdConfig | null {
    const defaultCfg = this.ruleThresholds.get(ruleId);
    if (!defaultCfg) {
      return null;
    }
    const current = baseOverride ?? defaultCfg;
    const nextMinCount =
      patch.minCount !== undefined && Number.isInteger(patch.minCount) && patch.minCount >= 1
        ? patch.minCount
        : current.minCount;
    const nextWindowMinutes =
      patch.windowMinutes !== undefined &&
      Number.isFinite(patch.windowMinutes) &&
      patch.windowMinutes > 0
        ? patch.windowMinutes
        : current.windowMinutes;

    return {
      minCount: nextMinCount,
      windowMinutes: nextWindowMinutes,
    };
  }

  public setRuleThreshold(
    ruleId: string,
    patch: Partial<DetectionRuleThresholdConfig>,
  ): DetectionRuleThresholdConfig | null {
    const updated = this.resolveRuleThreshold(ruleId, patch);
    if (!updated) {
      return null;
    }
    this.ruleThresholds.set(ruleId, updated);
    return { ...updated };
  }

  public evaluateRules(
    events: SecurityEvent[],
    indicators: ThreatIndicator[] = [],
  ): DetectionRule[] {
    return this.evaluateDetections(events, indicators, []).rules;
  }

  public evaluateDetections(
    events: SecurityEvent[],
    indicators: ThreatIndicator[],
    incidents: Incident[],
    statusOverrides: Map<string, DetectionAlertStatus> = new Map(),
    incidentLinkOverrides: Map<string, string> = new Map(),
    persistedRuleConfigs: DetectionRuleConfigRecord[] = [],
  ): { rules: DetectionRule[]; detections: DetectionAlert[] } {
    const detections: DetectionAlert[] = [];
    const rules: DetectionRule[] = [];

    const persistedRuleConfigMap = new Map<string, DetectionRuleConfigRecord>();
    for (const cfg of persistedRuleConfigs) {
      persistedRuleConfigMap.set(cfg.ruleId, cfg);
    }

    // Single O(N) partition by event origin so clusters can NEVER mix origins.
    const eventsByOrigin = new Map<DataOrigin, SecurityEvent[]>();
    for (const evt of events) {
      const bucket = eventsByOrigin.get(evt.origin);
      if (bucket) {
        bucket.push(evt);
      } else {
        eventsByOrigin.set(evt.origin, [evt]);
      }
    }

    for (const def of RULE_DEFINITIONS) {
      const persistedCfg = persistedRuleConfigMap.get(def.id);
      const enabled =
        persistedCfg?.enabled ?? this.ruleEnabledState.get(def.id) ?? def.defaultEnabled;
      const thresholdConfig = persistedCfg?.thresholdConfig ?? this.ruleThresholds.get(def.id);
      const originEvents = eventsByOrigin.get(def.targetOrigin) ?? [];
      const clusters = enabled
        ? def.evaluateClusters({
            events: originEvents,
            indicators,
            thresholdConfig,
          })
        : [];
      const allMatchedEventsMap = new Map<string, SecurityEvent>();
      const seenDetectionIds = new Set<string>();

      for (const cluster of clusters) {
        // Strict origin guard + event deduplication inside every cluster
        const sortedClusterEvents = deduplicateAndSortEvents(
          cluster.events.filter((e) => e.origin === def.targetOrigin),
        );
        if (sortedClusterEvents.length === 0) {
          continue;
        }

        const detectionId =
          def.targetOrigin === 'SIMULATED'
            ? `SIM-DET-${def.id.replace('SIM-RULE-', '')}-${sanitizeIdPart(cluster.key)}`
            : buildPublicDetectionId(def.id, cluster.key);

        if (seenDetectionIds.has(detectionId)) {
          continue;
        }
        seenDetectionIds.add(detectionId);

        for (const evt of sortedClusterEvents) {
          allMatchedEventsMap.set(evt.id, evt);
        }

        const associatedEventIds = sortedClusterEvents.map((e) => e.id);
        const firstEventAt = sortedClusterEvents[0]?.timestamp ?? new Date().toISOString();
        const lastEventAt =
          sortedClusterEvents[sortedClusterEvents.length - 1]?.timestamp ?? firstEventAt;

        const relatedIocs = extractIndicatorHits(
          sortedClusterEvents,
          indicators,
          def.targetOrigin,
        );
        const overrideIncidentId = incidentLinkOverrides.get(detectionId);
        let linkedIncidentId: string | null = null;

        if (overrideIncidentId) {
          const exists = incidents.some((inc) => inc.id === overrideIncidentId);
          linkedIncidentId = exists ? overrideIncidentId : null;
        }
        if (!linkedIncidentId) {
          const explicitIncident = incidents.find((inc) =>
            inc.linkedDetectionIds?.includes(detectionId),
          );
          if (explicitIncident) {
            linkedIncidentId = explicitIncident.id;
          } else {
            const correlatedIncident = incidents.find(
              (inc) =>
                inc.origin === def.targetOrigin &&
                inc.relatedEventIds.some((evtId) => associatedEventIds.includes(evtId)),
            );
            linkedIncidentId = correlatedIncident ? correlatedIncident.id : null;
          }
        }

        const iocConfidenceBoost = relatedIocs.length > 0 ? 4 : 0;
        const confidence = Math.min(
          99,
          def.defaultConfidence + (cluster.confidenceAdjustment ?? 0) + iocConfidenceBoost,
        );
        const status: DetectionAlertStatus = statusOverrides.get(detectionId) ?? 'open';
        const isSimulated = def.targetOrigin === 'SIMULATED';

        let datasetMeta: DetectionDatasetMetadata | undefined;
        if (def.targetOrigin === 'PUBLIC_DATASET') {
          const baseMeta = buildDatasetEvidenceSuffix(sortedClusterEvents).datasetMeta;
          datasetMeta = {
            ...baseMeta,
            ...(cluster.datasetEvidence ?? {}),
          };
        }

        detections.push({
          id: detectionId,
          ruleId: def.id,
          ruleName: def.name,
          ruleDescription: def.description,
          detectionCategory: def.detectionCategory,
          severity: cluster.severityOverride ?? def.severity,
          confidence,
          status,
          origin: def.targetOrigin,
          isSimulated,
          detectedAt: lastEventAt,
          firstEventAt,
          lastEventAt,
          title: cluster.title,
          explanation: cluster.explanation,
          conditions: def.conditions,
          recommendedAction: def.recommendedAction,
          mitreTechnique: def.mitreTechnique,
          sourceIps: uniqueSorted(sortedClusterEvents.map((e) => e.sourceIp)),
          destinationIps: uniqueSorted(sortedClusterEvents.map((e) => e.destinationIp)),
          affectedHosts: uniqueSorted(sortedClusterEvents.map((e) => e.host)),
          associatedEventIds,
          matchedEventCount: sortedClusterEvents.length,
          relatedIndicatorIds: relatedIocs.map((i) => i.id),
          linkedIncidentId,
          ...(datasetMeta ? { datasetMeta } : {}),
        });
      }

      const matchedEvents = Array.from(allMatchedEventsMap.values()).sort(
        (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime(),
      );

      rules.push({
        id: def.id,
        name: def.name,
        description: def.description,
        category: def.category,
        detectionCategory: def.detectionCategory,
        severity: def.severity,
        mitreTechnique: def.mitreTechnique,
        enabled,
        origin: def.targetOrigin,
        isSimulated: def.targetOrigin === 'SIMULATED',
        matchedEventCount: matchedEvents.length,
        conditions: def.conditions,
        recommendedAction: def.recommendedAction,
        defaultConfidence: def.defaultConfidence,
        associatedEventIds: matchedEvents.map((e) => e.id),
        lastTriggeredAt: matchedEvents[0]?.timestamp ?? null,
        explanation:
          clusters[0]?.explanation ??
          (enabled
            ? def.defaultExplanation
            : `Rule currently disabled by operator. ${def.defaultExplanation}`),
        ...(thresholdConfig ? { thresholdConfig: { ...thresholdConfig } } : {}),
      });
    }

    detections.sort(
      (a, b) => new Date(b.detectedAt).getTime() - new Date(a.detectedAt).getTime(),
    );

    return { rules, detections };
  }
}
