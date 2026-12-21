import crypto from 'node:crypto';
import type {
  SandboxAnalysisModule,
  SandboxEvidence,
  SandboxFinding,
  SandboxTarget,
} from '../../../src/shared/types/security.ts';

const SUSPICIOUS_PATH_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'account-update',
  'webscr',
  'banking',
  'oauth-confirm',
  'wallet-connect',
  'seed-phrase',
  'ingest-beacon',
  'c2',
  'payload',
  'dropper',
  'cmd',
  'shell',
];

const HIGH_RISK_TLDS = new Set([
  'zip',
  'mov',
  'top',
  'xyz',
  'click',
  'gq',
  'tk',
  'ml',
  'cf',
  'ga',
  'work',
  'cfd',
]);

const DOUBLE_EXTENSION_REGEX = /\.[a-z0-9]{2,5}\.(?:exe|scr|bat|cmd|ps1|vbs|js|msi|hta|zip|iso|lnk)$/i;

function makeId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex')}`;
}

function shannonEntropy(input: string): number {
  if (!input) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function runUrlScannerModule(target: SandboxTarget): SandboxAnalysisModule {
  const startedAt = new Date().toISOString();
  const findings: SandboxFinding[] = [];
  const labels = target.hostname.split('.').filter(Boolean);
  const tld = !target.isIpLiteral && labels.length > 1 ? labels[labels.length - 1] : null;
  const pathAndQuery = `${target.pathname}${target.query}`;
  const pathEntropy = shannonEntropy(pathAndQuery);

  const addFinding = (
    title: string,
    description: string,
    severity: SandboxFinding['severity'],
    confidence: number,
    evidenceLabel: string,
    evidenceValue: string,
    evidenceDetail: string,
    reliability: SandboxEvidence['reliability'] = 'high',
  ) => {
    const ts = new Date().toISOString();
    const ev: SandboxEvidence = {
      id: makeId('EV-URL'),
      type: 'url_structure',
      label: evidenceLabel,
      value: evidenceValue,
      detail: evidenceDetail,
      provenance: 'LOCAL_TELEMETRY',
      reliability,
      collectedAt: ts,
    };
    findings.push({
      id: makeId('FND-URL'),
      moduleId: 'url_scanner',
      title,
      description,
      severity,
      confidence,
      evidence: [ev],
      source: 'Querytel Sentinel URL Scanner (Static Lexical Engine)',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  };

  if (target.scheme === 'http') {
    addFinding(
      'Unencrypted HTTP Transport Scheme',
      'Target URL uses plaintext HTTP rather than HTTPS, exposing traffic to interception or tampering and commonly seen in disposable infrastructure.',
      'medium',
      90,
      'URL Scheme',
      'http://',
      `Target normalized URL ${target.normalizedUrl} does not enforce TLS encryption.`,
    );
  }

  if (target.isIpLiteral) {
    addFinding(
      'Direct IP Literal Hostname Used',
      'Target URL connects directly to a raw IP address instead of a registered domain name, a frequent pattern in command-and-control or transient staging servers.',
      'medium',
      85,
      'IP Literal Host',
      target.hostname,
      `Detected IPv${target.ipVersion ?? 4} literal authority without DNS hostname.`,
    );
  }

  if (labels.some((label) => label.startsWith('xn--'))) {
    addFinding(
      'Internationalized Domain Name (Punycode) Detected',
      'Hostname contains an xn-- punycode label that may represent homograph or lookalike characters used in phishing campaigns.',
      'high',
      82,
      'Punycode Hostname',
      target.hostname,
      `Normalized ASCII hostname includes punycode label(s): ${labels
        .filter((l) => l.startsWith('xn--'))
        .join(', ')}.`,
    );
  }

  if (!target.isIpLiteral && labels.length >= 4) {
    addFinding(
      'Deep Subdomain Nesting Detected',
      `Hostname contains ${labels.length} DNS labels (${target.hostname}), which can be used to obscure the true registrable domain or mimic trusted brands.`,
      'medium',
      70,
      'Subdomain Depth',
      `${labels.length} labels`,
      `Labels observed: ${labels.join(' . ')}`,
      'medium',
    );
  }

  if (tld && HIGH_RISK_TLDS.has(tld)) {
    addFinding(
      'Frequently Abused Top-Level Domain',
      `Target uses the '.${tld}' TLD, which has elevated abuse density in phishing and malware staging campaigns (contextual signal only, not proof of malice).`,
      'low',
      55,
      'TLD Classification',
      `.${tld}`,
      `Hostname ${target.hostname} ends in .${tld}.`,
      'low',
    );
  }

  if (DOUBLE_EXTENSION_REGEX.test(target.pathname)) {
    addFinding(
      'Suspicious Double File Extension in URL Path',
      'URL path ends with a disguised double extension frequently associated with Trojanized document or payload lures.',
      'high',
      88,
      'URL Path Pattern',
      target.pathname,
      `Matched double-extension executable/archive pattern in '${target.pathname}'.`,
    );
  }

  const lowerFull = `${target.hostname}${pathAndQuery}`.toLowerCase();
  const matchedKeywords = SUSPICIOUS_PATH_KEYWORDS.filter((kw) => lowerFull.includes(kw));
  if (matchedKeywords.length > 0) {
    addFinding(
      'Credential or Malware Staging Keywords in URL',
      `URL contains high-signal lure or staging tokens (${matchedKeywords.join(', ')}). Requires corroboration with content or threat intelligence.`,
      matchedKeywords.length >= 2 ? 'medium' : 'low',
      65,
      'Lexical Token Match',
      matchedKeywords.join(', '),
      `Matched static URL tokens in ${target.normalizedUrl}.`,
      'medium',
    );
  }

  if (target.normalizedUrl.length > 140 || (pathAndQuery.length > 40 && pathEntropy >= 4.5)) {
    addFinding(
      'High-Entropy or Obfuscated URL Path/Query',
      `URL path/query exhibits elevated length (${target.normalizedUrl.length} chars) or Shannon entropy (${pathEntropy} bits/char), consistent with encoded parameters or tracking/exfiltration tokens.`,
      'low',
      60,
      'URL Entropy & Length',
      `length=${target.normalizedUrl.length}, entropy=${pathEntropy}`,
      `Path/query snippet length: ${pathAndQuery.length} chars.`,
      'medium',
    );
  }

  if (findings.length === 0) {
    addFinding(
      'No Static Lexical Anomalies Identified',
      'Static URL lexical inspection did not detect obfuscated encodings, double extensions, punycode labels, or plaintext HTTP. Absence of lexical anomalies does not verify target safety.',
      'info',
      75,
      'Normalized URL',
      target.normalizedUrl,
      `Scheme=${target.scheme}, Host=${target.hostname}, Port=${target.port}.`,
      'medium',
    );
  }

  const completedAt = new Date().toISOString();
  return {
    moduleId: 'url_scanner',
    name: 'URL Scanner',
    status: 'completed',
    provenance: 'LOCAL_TELEMETRY',
    startedAt,
    completedAt,
    summary: `Completed static lexical URL inspection on ${target.normalizedUrl} (${findings.length} finding${findings.length === 1 ? '' : 's'}).`,
    limitations: [
      'Static lexical analysis inspects URL syntax and structure only; it cannot determine runtime page behavior or server reputation alone.',
    ],
    findings,
    metadata: {
      scheme: target.scheme,
      port: target.port,
      hostname: target.hostname,
      isIpLiteral: target.isIpLiteral,
      labelCount: labels.length,
      tld: tld ?? null,
      urlLength: target.normalizedUrl.length,
      pathEntropy,
    },
  };
}
