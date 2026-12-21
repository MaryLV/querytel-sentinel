import net from 'net';
import type {
  AuthEventOutcome,
  DeduplicationStrategyMode,
  SecurityEvent,
  SeverityLevel,
} from '../../../src/shared/types/security.ts';
import {
  buildSafeRawExcerpt,
  computeSha256,
  sanitizeLogLineText,
} from '../ingestionGuard.ts';
import {
  DatasetIngestionError,
  INGESTION_LIMITS,
  type ISecurityLogAdapter,
  type ParsedBatchResult,
  type RawIngestionInput,
} from '../types.ts';

const MONTH_MAP: Record<string, number> = {
  Jan: 0,
  Feb: 1,
  Mar: 2,
  Apr: 3,
  May: 4,
  Jun: 5,
  Jul: 6,
  Aug: 7,
  Sep: 8,
  Oct: 9,
  Nov: 10,
  Dec: 11,
};

/**
 * Deterministic sentinel year used when RFC 3164 OpenSSH syslog entries omit
 * a calendar year and no verified referenceYear is provided by the caller.
 * Never defaults to Date.now() and never guesses an unverified historical year.
 */
export const YEARLESS_SYSLOG_PLACEHOLDER_YEAR = 1970;

const PRIVILEGED_USERNAMES = new Set([
  'root',
  'admin',
  'administrator',
  'ubuntu',
  'ec2-user',
  'postgres',
  'mysql',
  'oracle',
]);

// Linear-time anchored header regexes (no nested quantifiers / ReDoS-safe)
const RFC3164_SSH_HEADER_RE =
  /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+([^\s:]{1,128})\s+sshd\[(\d{1,10})\]:\s+(.+)$/;

const ISO_SSH_HEADER_RE =
  /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+([^\s:]{1,128})\s+sshd\[(\d{1,10})\]:\s+(.+)$/;

// OpenSSH message matchers (linear-time, bounded)
const FAILED_PASSWORD_RE =
  /^Failed (password|publickey|keyboard-interactive\/pam|none) for (invalid user )?([^\s]{1,96}) from ([^\s]{1,64}) port (\d{1,5})\b/;

const ACCEPTED_AUTH_RE =
  /^Accepted (password|publickey|keyboard-interactive\/pam|gssapi-with-mic) for ([^\s]{1,96}) from ([^\s]{1,64}) port (\d{1,5})\b/;

const INVALID_USER_RE =
  /^Invalid user ([^\s]{1,96}) from ([^\s]{1,64})(?:\s+port (\d{1,5}))?/;

const MAX_AUTH_ATTEMPTS_RE =
  /^error: maximum authentication attempts exceeded for (invalid user )?([^\s]{1,96}) from ([^\s]{1,64}) port (\d{1,5})\b/;

const PAM_AUTH_FAILURE_RE =
  /^pam_unix\(sshd:auth\): authentication failure;.*rhost=([^\s;]{1,64})(?:.*user=([^\s;]{1,96}))?/;

const REVERSE_MAPPING_BREAKIN_RE =
  /^(?:reverse mapping checking getaddrinfo for [^\[]+\[([^\]]{1,64})\] failed|Address ([^\s]{1,64}) maps to [^\s]+, but this does not map back to the address).*POSSIBLE BREAK-IN ATTEMPT/i;

const PREAUTH_DISCONNECT_RE =
  /^(?:Connection closed by|Received disconnect from|Disconnected from|Disconnecting:.*from|Did not receive identification string from)\s+(?:invalid user [^\s]+\s+|authenticating user [^\s]+\s+)?([^\s:]{1,64})(?::|\s+port (\d{1,5})|\s|$)/;

const KNOWN_NOISE_PATTERNS: readonly RegExp[] = [
  /^pam_unix\(sshd:session\): session (?:opened|closed) for user\b/,
  /^PAM \d+ more authentication failure/,
  /^PAM service\(sshd\) ignoring max retries/,
  /^message repeated \d+ times:/,
  /^input_userauth_request: invalid user\b/,
  /^Server listening on\b/,
  /^Received signal\b/,
  /^fatal: Read from socket failed:/,
  /^Connection reset by\b/,
  /^Postponed publickey\b/,
  /^Starting session:/,
  /^Close session:/,
];

interface ParsedHeader {
  originalTimestampRaw: string;
  isoTimestamp: string;
  timestampYearInferred: boolean;
  timestampNote: string;
  host: string;
  pid: string;
  message: string;
  monthIndex?: number;
}

interface ParsedMessageClassification {
  kind: 'event' | 'noise' | 'unrecognized';
  eventType?: string;
  category?: SecurityEvent['category'];
  severity?: SeverityLevel;
  disposition?: SecurityEvent['disposition'];
  authOutcome?: AuthEventOutcome;
  sourceIp?: string;
  sourcePort?: number;
  actorUsername?: string;
  mitreTactic?: string;
  mitreTechnique?: string;
  summary?: string;
}

function isValidIpLiteral(candidate: string | undefined): candidate is string {
  if (!candidate) return false;
  return net.isIP(candidate.trim()) !== 0;
}

function parsePort(raw: string | undefined): number {
  if (!raw) return 0;
  const num = Number(raw);
  return Number.isInteger(num) && num >= 0 && num <= 65535 ? num : 0;
}

function sanitizeUsername(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.trim().slice(0, 96);
  return cleaned.length > 0 ? cleaned : undefined;
}

function parseSshHeader(
  line: string,
  state: { currentYear: number; lastMonthIndex: number | null; callerReferenceYear: number | null },
): ParsedHeader | null {
  const isoMatch = line.match(ISO_SSH_HEADER_RE);
  if (isoMatch) {
    const [, rawTs, host, pid, message] = isoMatch;
    const parsedMs = Date.parse(rawTs);
    if (!Number.isFinite(parsedMs)) {
      return null;
    }
    return {
      originalTimestampRaw: rawTs,
      isoTimestamp: new Date(parsedMs).toISOString(),
      timestampYearInferred: false,
      timestampNote: 'Explicit full ISO-8601 timestamp parsed directly from source log line.',
      host,
      pid,
      message,
    };
  }

  const rfcMatch = line.match(RFC3164_SSH_HEADER_RE);
  if (!rfcMatch) {
    return null;
  }

  const [, monthStr, dayStr, hhStr, mmStr, ssStr, host, pid, message] = rfcMatch;
  const monthIdx = MONTH_MAP[monthStr];
  const day = Number(dayStr);
  const hour = Number(hhStr);
  const minute = Number(mmStr);
  const second = Number(ssStr);

  if (
    monthIdx === undefined ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    return null;
  }

  // Handle monotonic Dec -> Jan year rollover within a single multi-month syslog capture
  if (state.lastMonthIndex !== null && state.lastMonthIndex === 11 && monthIdx === 0) {
    state.currentYear += 1;
  }
  state.lastMonthIndex = monthIdx;

  const utcDate = new Date(
    Date.UTC(state.currentYear, monthIdx, day, hour, minute, second),
  );
  // Reject impossible calendar dates such as Feb 30
  if (utcDate.getUTCMonth() !== monthIdx || utcDate.getUTCDate() !== day) {
    return null;
  }

  const originalTimestampRaw = `${monthStr} ${dayStr.padStart(2, ' ')} ${hhStr}:${mmStr}:${ssStr}`;
  const timestampNote =
    state.callerReferenceYear !== null
      ? `Original RFC 3164 syslog timestamp ("${originalTimestampRaw}") omits calendar year; normalized using caller-provided referenceYear=${state.callerReferenceYear}.`
      : `Original RFC 3164 syslog timestamp ("${originalTimestampRaw}") omits calendar year; normalized using deterministic epoch placeholder year ${YEARLESS_SYSLOG_PLACEHOLDER_YEAR} (never current time and never an unverified year guess).`;

  return {
    originalTimestampRaw,
    isoTimestamp: utcDate.toISOString(),
    timestampYearInferred: true,
    timestampNote,
    host,
    pid,
    message,
    monthIndex: monthIdx,
  };
}

function classifyOpenSshMessage(message: string, host: string): ParsedMessageClassification {
  // 1. Failed password / authentication failure (NEVER marked disposition='blocked')
  const failedMatch = message.match(FAILED_PASSWORD_RE);
  if (failedMatch) {
    const [, authMethod, invalidPrefix, rawUser, rawIp, rawPort] = failedMatch;
    if (!isValidIpLiteral(rawIp)) {
      return { kind: 'unrecognized' };
    }
    const username = sanitizeUsername(rawUser);
    const isInvalidUser = Boolean(invalidPrefix);
    const isPrivileged = username ? PRIVILEGED_USERNAMES.has(username.toLowerCase()) : false;

    return {
      kind: 'event',
      eventType: isInvalidUser
        ? 'SSH Authentication Failure (Invalid User)'
        : 'SSH Authentication Failure',
      category: 'authentication',
      severity: isPrivileged ? 'high' : 'medium',
      // Authentication failure is NOT proof of network-level firewall blocking
      disposition: 'flagged',
      authOutcome: 'failed',
      sourceIp: rawIp,
      sourcePort: parsePort(rawPort),
      actorUsername: username,
      mitreTactic: 'Credential Access',
      mitreTechnique: isInvalidUser ? 'T1110.003' : 'T1110.001',
      summary: `Historical OpenSSH ${authMethod} authentication failure for ${isInvalidUser ? 'invalid user ' : 'account '}${username ?? 'unknown'} from ${rawIp} targeting host ${host}.`,
    };
  }

  // 2. Maximum authentication attempts exceeded
  const maxAuthMatch = message.match(MAX_AUTH_ATTEMPTS_RE);
  if (maxAuthMatch) {
    const [, invalidPrefix, rawUser, rawIp, rawPort] = maxAuthMatch;
    if (!isValidIpLiteral(rawIp)) {
      return { kind: 'unrecognized' };
    }
    const username = sanitizeUsername(rawUser);
    return {
      kind: 'event',
      eventType: 'SSH Max Authentication Attempts Exceeded',
      category: 'authentication',
      severity: 'high',
      disposition: 'flagged',
      authOutcome: 'failed',
      sourceIp: rawIp,
      sourcePort: parsePort(rawPort),
      actorUsername: username,
      mitreTactic: 'Credential Access',
      mitreTechnique: 'T1110.001',
      summary: `Historical OpenSSH maximum authentication attempts exceeded for ${invalidPrefix ? 'invalid user ' : ''}${username ?? 'unknown'} from ${rawIp} on host ${host}.`,
    };
  }

  // 3. Successful authentication (preserved separately; NEVER infers compromise alone)
  const acceptedMatch = message.match(ACCEPTED_AUTH_RE);
  if (acceptedMatch) {
    const [, authMethod, rawUser, rawIp, rawPort] = acceptedMatch;
    if (!isValidIpLiteral(rawIp)) {
      return { kind: 'unrecognized' };
    }
    const username = sanitizeUsername(rawUser);
    return {
      kind: 'event',
      eventType: 'SSH Authentication Succeeded',
      category: 'authentication',
      severity: 'info',
      disposition: 'allowed',
      authOutcome: 'succeeded',
      sourceIp: rawIp,
      sourcePort: parsePort(rawPort),
      actorUsername: username,
      mitreTactic: 'Initial Access',
      mitreTechnique: 'T1078',
      summary: `Historical OpenSSH ${authMethod} authentication succeeded for user ${username ?? 'unknown'} from ${rawIp} on host ${host}. Successful authentication alone does not indicate compromise.`,
    };
  }

  // 4. Invalid username probe
  const invalidUserMatch = message.match(INVALID_USER_RE);
  if (invalidUserMatch) {
    const [, rawUser, rawIp, rawPort] = invalidUserMatch;
    if (!isValidIpLiteral(rawIp)) {
      return { kind: 'unrecognized' };
    }
    const username = sanitizeUsername(rawUser);
    return {
      kind: 'event',
      eventType: 'SSH Invalid Username Probe',
      category: 'authentication',
      severity: 'medium',
      disposition: 'flagged',
      authOutcome: 'invalid_user',
      sourceIp: rawIp,
      sourcePort: parsePort(rawPort),
      actorUsername: username,
      mitreTactic: 'Discovery',
      mitreTechnique: 'T1087',
      summary: `Historical OpenSSH login probe referencing non-existent account "${username ?? 'unknown'}" from ${rawIp} on host ${host}.`,
    };
  }

  // 5. PAM authentication failure with remote host
  const pamFailMatch = message.match(PAM_AUTH_FAILURE_RE);
  if (pamFailMatch) {
    const [, rawIp, rawUser] = pamFailMatch;
    if (!isValidIpLiteral(rawIp)) {
      return { kind: 'noise' };
    }
    const username = sanitizeUsername(rawUser);
    return {
      kind: 'event',
      eventType: 'SSH PAM Authentication Failure',
      category: 'authentication',
      severity: username && PRIVILEGED_USERNAMES.has(username.toLowerCase()) ? 'high' : 'medium',
      disposition: 'flagged',
      authOutcome: 'failed',
      sourceIp: rawIp,
      sourcePort: 0,
      actorUsername: username,
      mitreTactic: 'Credential Access',
      mitreTechnique: 'T1110.001',
      summary: `Historical OpenSSH PAM authentication failure for ${username ?? 'unspecified account'} from ${rawIp} on host ${host}.`,
    };
  }

  // 6. Reverse-DNS mismatch / POSSIBLE BREAK-IN ATTEMPT warning
  const breakInMatch = message.match(REVERSE_MAPPING_BREAKIN_RE);
  if (breakInMatch) {
    const rawIp = breakInMatch[1] ?? breakInMatch[2];
    if (!isValidIpLiteral(rawIp)) {
      return { kind: 'unrecognized' };
    }
    return {
      kind: 'event',
      eventType: 'SSH Reverse-DNS Mismatch Warning',
      category: 'network_anomaly',
      severity: 'medium',
      disposition: 'flagged',
      authOutcome: 'warning',
      sourceIp: rawIp,
      sourcePort: 0,
      mitreTactic: 'Reconnaissance',
      mitreTechnique: 'T1595',
      summary: `Historical OpenSSH reverse-DNS verification warning ("POSSIBLE BREAK-IN ATTEMPT") for remote IP ${rawIp} connecting to host ${host}.`,
    };
  }

  // 7. Pre-auth disconnect / missing identification string
  const preauthMatch = message.match(PREAUTH_DISCONNECT_RE);
  if (preauthMatch) {
    const [, rawIp, rawPort] = preauthMatch;
    const isPreauthSignal =
      message.includes('[preauth]') || message.startsWith('Did not receive identification string');
    if (isPreauthSignal && isValidIpLiteral(rawIp)) {
      return {
        kind: 'event',
        eventType: 'SSH Pre-Auth Disconnect / Probe',
        category: 'network_anomaly',
        severity: 'low',
        disposition: 'flagged',
        authOutcome: 'preauth_disconnect',
        sourceIp: rawIp,
        sourcePort: parsePort(rawPort),
        mitreTactic: 'Reconnaissance',
        mitreTechnique: 'T1595.001',
        summary: `Historical OpenSSH pre-authentication disconnect or banner probe from ${rawIp} against host ${host}.`,
      };
    }
    return { kind: 'noise' };
  }

  // 8. Known non-security OpenSSH daemon / PAM session lines
  if (KNOWN_NOISE_PATTERNS.some((pattern) => pattern.test(message))) {
    return { kind: 'noise' };
  }

  return { kind: 'unrecognized' };
}

export class OpenSshLogAdapter implements ISecurityLogAdapter {
  public readonly adapterId = 'loghub_openssh';
  public readonly displayName = 'Loghub OpenSSH Syslog Adapter';
  public readonly targetOrigin = 'PUBLIC_DATASET' as const;
  public readonly isHistoricalSource = true;
  public readonly supportedExtensions = ['.log', '.txt'] as const;

  public parseBatch(input: RawIngestionInput): ParsedBatchResult {
    const lines = input.normalizedText.split('\n');
    const events: SecurityEvent[] = [];
    const warnings: string[] = [];

    let totalLinesRead = 0;
    let malformedLinesSkipped = 0;
    let ignoredNoiseLines = 0;
    let timestampYearInferredCount = 0;
    let timeSpanStart: string | null = null;
    let timeSpanEnd: string | null = null;

    const parserState = {
      currentYear: input.referenceYear ?? YEARLESS_SYSLOG_PLACEHOLDER_YEAR,
      lastMonthIndex: null as number | null,
      callerReferenceYear: input.referenceYear ?? null,
    };

    // Tracks occurrences of identical canonical lines within this import batch
    // so genuinely repeated authentication attempts are preserved.
    const occurrenceCounter = new Map<string, number>();
    const normalizedSourceId = input.sourceIdentifier.trim().toLowerCase();

    for (let idx = 0; idx < lines.length; idx++) {
      const rawLine = lines[idx];
      if (rawLine.trim().length === 0) {
        continue;
      }
      totalLinesRead += 1;

      if (rawLine.length > INGESTION_LIMITS.maxLineLength) {
        malformedLinesSkipped += 1;
        if (warnings.length < 15) {
          warnings.push(
            `Line ${input.sourceLineOffset + idx + 1} exceeded maximum length (${INGESTION_LIMITS.maxLineLength} chars) and was skipped.`,
          );
        }
        continue;
      }

      const sanitizedLine = sanitizeLogLineText(rawLine);
      if (!sanitizedLine) {
        continue;
      }

      const header = parseSshHeader(sanitizedLine, parserState);
      if (!header) {
        malformedLinesSkipped += 1;
        if (warnings.length < 15) {
          warnings.push(
            `Line ${input.sourceLineOffset + idx + 1} did not match supported OpenSSH syslog format and was skipped.`,
          );
        }
        continue;
      }

      const classified = classifyOpenSshMessage(header.message, header.host);
      if (classified.kind === 'noise') {
        ignoredNoiseLines += 1;
        continue;
      }
      if (classified.kind === 'unrecognized' || !classified.sourceIp) {
        malformedLinesSkipped += 1;
        if (warnings.length < 15) {
          warnings.push(
            `Line ${input.sourceLineOffset + idx + 1} contained an unrecognized or incomplete OpenSSH message and was skipped.`,
          );
        }
        continue;
      }

      if (events.length >= INGESTION_LIMITS.maxRecordsPerImport) {
        throw new DatasetIngestionError(
          `Import exceeded strict maximum limit of ${INGESTION_LIMITS.maxRecordsPerImport} parsed records per import.`,
          'RECORD_LIMIT_EXCEEDED',
          400,
        );
      }

      const absoluteLineNumber = input.sourceLineOffset + idx + 1;
      const canonicalLine = `${header.originalTimestampRaw} ${header.host} sshd[${header.pid}]: ${header.message}`;

      const occIndex = occurrenceCounter.get(canonicalLine) ?? 0;
      occurrenceCounter.set(canonicalLine, occIndex + 1);

      const contentOccurrenceFingerprint = computeSha256(
        [
          'v1',
          'content_occurrence',
          this.adapterId,
          normalizedSourceId,
          canonicalLine,
          String(occIndex),
        ].join('\n'),
      );

      const deduplicationMode: DeduplicationStrategyMode = input.hasStableSourceLineNumbers
        ? 'source_line_ref'
        : 'content_occurrence';

      const contentFingerprint = input.hasStableSourceLineNumbers
        ? computeSha256(
            [
              'v1',
              'source_line_ref',
              this.adapterId,
              normalizedSourceId,
              String(absoluteLineNumber),
              canonicalLine,
            ].join('\n'),
          )
        : contentOccurrenceFingerprint;

      const rawLogExcerpt = buildSafeRawExcerpt(
        sanitizedLine,
        INGESTION_LIMITS.maxRawExcerptLength,
      );

      if (header.timestampYearInferred) {
        timestampYearInferredCount += 1;
      }

      if (!timeSpanStart || Date.parse(header.isoTimestamp) < Date.parse(timeSpanStart)) {
        timeSpanStart = header.isoTimestamp;
      }
      if (!timeSpanEnd || Date.parse(header.isoTimestamp) > Date.parse(timeSpanEnd)) {
        timeSpanEnd = header.isoTimestamp;
      }

      const eventId = `DS-EVT-${contentFingerprint.slice(0, 12).toUpperCase()}`;

      events.push({
        id: eventId,
        timestamp: header.isoTimestamp,
        origin: 'PUBLIC_DATASET',
        isSimulated: false,
        sourceIp: classified.sourceIp,
        // OpenSSH server logs record only the local hostname, not a destination IP;
        // do NOT fabricate a destination IP address.
        destinationIp: '',
        sourcePort: classified.sourcePort ?? 0,
        destinationPort: 22,
        protocol: 'SSH',
        eventType: classified.eventType!,
        category: classified.category!,
        severity: classified.severity!,
        summary: classified.summary!,
        rawPayloadSummary: rawLogExcerpt,
        host: header.host,
        sensorId: 'DATASET-LOGHUB-OPENSSH',
        mitreTactic: classified.mitreTactic!,
        mitreTechnique: classified.mitreTechnique!,
        status: 'new',
        disposition: classified.disposition,
        direction: 'inbound',
        actorUsername: classified.actorUsername,
        authOutcome: classified.authOutcome,
        datasetMeta: {
          datasetId: input.datasetId,
          datasetName: input.datasetName,
          sourceAdapterId: this.adapterId,
          sourceIdentifier: input.sourceIdentifier,
          importId: input.importId,
          importedAt: input.importedAt,
          sourceLineNumber: input.hasStableSourceLineNumbers ? absoluteLineNumber : undefined,
          originalTimestampRaw: header.originalTimestampRaw,
          timestampYearInferred: header.timestampYearInferred,
          timestampNote: header.timestampNote,
          isHistorical: true,
          rawLogExcerpt,
          contentFingerprint,
          contentOccurrenceFingerprint,
          deduplicationMode,
          attribution: input.attribution,
        },
      });
    }

    if (timestampYearInferredCount > 0 && input.referenceYear === undefined) {
      warnings.push(
        `${timestampYearInferredCount} RFC 3164 syslog record(s) lacked a calendar year and were normalized with deterministic placeholder year ${YEARLESS_SYSLOG_PLACEHOLDER_YEAR}; original timestamp strings are preserved in datasetMeta.originalTimestampRaw.`,
      );
    }

    return {
      events,
      totalLinesRead,
      parsedEventsCount: events.length,
      malformedLinesSkipped,
      ignoredNoiseLines,
      timestampYearInferredCount,
      referenceYearUsed: input.referenceYear ?? null,
      timeSpanStart,
      timeSpanEnd,
      warnings,
    };
  }
}
