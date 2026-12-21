import type { SecurityEvent } from '../../shared/types/security';

/**
 * Formats an ISO-8601 timestamp with its full 4-digit year in UTC
 * (`YYYY-MM-DD HH:mm:ss UTC`) so historical dataset records (including
 * yearless 1970 placeholder timestamps) are never confused with current dates.
 */
export function formatFullUtcTimestamp(iso: string | null | undefined): string {
  if (!iso) {
    return '—';
  }
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) {
    return iso;
  }
  const normalized = new Date(parsed).toISOString();
  return `${normalized.slice(0, 10)} ${normalized.slice(11, 19)} UTC`;
}

/**
 * Formats the source network endpoint without inventing missing values
 * or appending `:0` when a source port is absent/zero (e.g. PAM syslog lines).
 */
export function formatEventSource(
  event: Pick<SecurityEvent, 'sourceIp' | 'sourcePort'>,
): string {
  const ip = event.sourceIp.trim();
  if (!ip) {
    return 'Source IP unavailable';
  }
  return event.sourcePort > 0 ? `${ip}:${event.sourcePort}` : ip;
}

/**
 * Formats the destination network endpoint honestly.
 * When `destinationIp` is empty (as in OpenSSH server logs that only record
 * the local hostname), avoids malformed output like `:22` and falls back to
 * the target host or an explicit unavailable label without fabricating an IP.
 */
export function formatEventDestination(
  event: Pick<SecurityEvent, 'destinationIp' | 'destinationPort' | 'host'>,
): string {
  const ip = event.destinationIp.trim();
  const port = event.destinationPort;

  if (ip) {
    return port > 0 ? `${ip}:${port}` : ip;
  }

  const host = event.host.trim();
  if (host) {
    return port > 0
      ? `${host} (dest IP unavailable · port ${port})`
      : `${host} (dest IP unavailable)`;
  }

  return port > 0
    ? `Destination IP unavailable (port ${port})`
    : 'Destination IP unavailable';
}
