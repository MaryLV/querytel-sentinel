import { AlertCircle, CheckCircle2, Globe, Loader2, ShieldAlert } from 'lucide-react';
import { useMemo, useState, type FormEvent } from 'react';
import { useAuth } from '../../context/AuthContext';
import { PermissionGateBanner } from '../auth/PermissionGateBanner';
import { ContentPanel } from '../ui/ContentPanel';
import { ApiClientError, sentinelApi } from '../../services/apiClient';
import type {
  SandboxInvestigation,
  SandboxInvestigationDetailPayload,
  SandboxPolicySummary,
} from '../../shared/types/security';

interface SandboxUrlSubmissionBarProps {
  existingInvestigations: SandboxInvestigation[];
  policy: SandboxPolicySummary | null;
  onInvestigationCreated: (detail: SandboxInvestigationDetailPayload) => void;
  onSelectExisting: (investigationId: string) => void;
}

const BLOCKED_LOCAL_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  '127.0.0.1',
  '0.0.0.0',
  '::1',
]);

function prevalidateUrlClientSide(raw: string): {
  ok: boolean;
  normalized?: string;
  reason?: string;
  isPolicyBlock?: boolean;
} {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, reason: 'Enter an http:// or https:// URL to investigate.' };
  }
  if (/[\u0000-\u001F\u007F\s]/.test(trimmed)) {
    return { ok: false, reason: 'URL cannot contain spaces or control characters.' };
  }
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (!schemeMatch) {
    return { ok: false, reason: 'Include an explicit http:// or https:// scheme.' };
  }
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return {
      ok: false,
      reason: `Scheme '${scheme}:' is blocked by security policy. Only http:// and https:// URLs are permitted.`,
      isPolicyBlock: true,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'URL syntax is malformed and cannot be parsed.' };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      reason: 'URLs containing embedded credentials (user:pass@host) are blocked by security policy.',
      isPolicyBlock: true,
    };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    BLOCKED_LOCAL_HOSTNAMES.has(host) ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost') ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(?:1[6-9]|2\d|3[0-1])\./.test(host)
  ) {
    return {
      ok: false,
      reason: `Host '${host}' targets localhost, private RFC1918, or cloud metadata address space and is blocked by SSRF security policy.`,
      isPolicyBlock: true,
    };
  }

  const port = parsed.port ? Number(parsed.port) : scheme === 'https' ? 443 : 80;
  if (port !== 80 && port !== 443) {
    return {
      ok: false,
      reason: `Port ${port} is outside the Sandbox inspection policy (allowed ports: 80, 443).`,
      isPolicyBlock: true,
    };
  }

  const canonical = new URL(parsed.toString());
  canonical.hash = '';
  if ((scheme === 'http' && port === 80) || (scheme === 'https' && port === 443)) {
    canonical.port = '';
  }

  return { ok: true, normalized: canonical.toString() };
}

export function SandboxUrlSubmissionBar({
  existingInvestigations,
  policy,
  onInvestigationCreated,
  onSelectExisting,
}: SandboxUrlSubmissionBarProps) {
  const { hasPermission, authenticated, openLoginModal, handleAuthError } = useAuth();
  const canRunSandbox = hasPermission('sandbox:run');
  const [urlInput, setUrlInput] = useState('');
  const [notes, setNotes] = useState('');
  const [allowExternalProviders, setAllowExternalProviders] = useState(true);
  const [allowAiAnalysis, setAllowAiAnalysis] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorIsPolicy, setErrorIsPolicy] = useState(false);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const clientCheck = useMemo(() => {
    if (!urlInput.trim()) return null;
    return prevalidateUrlClientSide(urlInput);
  }, [urlInput]);

  const duplicateExisting = useMemo(() => {
    if (!clientCheck?.ok || !clientCheck.normalized) return null;
    const normLower = clientCheck.normalized.toLowerCase();
    return (
      existingInvestigations.find(
        (inv) =>
          inv.status !== 'failed' &&
          inv.target.normalizedUrl.toLowerCase() === normLower,
      ) ?? null
    );
  }, [clientCheck, existingInvestigations]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canRunSandbox) {
      const msg = authenticated
        ? 'Your role does not include permission to run sandbox analyses.'
        : 'Sign in as an analyst to submit URLs for sandbox investigation.';
      setErrorMessage(msg);
      if (!authenticated) openLoginModal(msg);
      return;
    }
    setErrorMessage(null);
    setErrorIsPolicy(false);
    setSuccessMessage(null);

    const check = prevalidateUrlClientSide(urlInput);
    if (!check.ok) {
      setErrorMessage(check.reason ?? 'Invalid URL.');
      setErrorIsPolicy(Boolean(check.isPolicyBlock));
      return;
    }

    if (duplicateExisting) {
      setErrorMessage(
        `An active investigation (${duplicateExisting.id}) already exists for this normalized URL. Open it or re-analyze instead of creating a duplicate.`,
      );
      return;
    }

    setSubmitting(true);
    try {
      const response = await sentinelApi.createSandboxInvestigation({
        url: urlInput.trim(),
        notes: notes.trim() || undefined,
        runImmediately: true,
        allowExternalProviders,
        allowAiAnalysis,
      });
      setUrlInput('');
      setNotes('');
      setSuccessMessage(
        `Investigation ${response.data.investigation.id} created and analyzed (${response.data.investigation.verdict.toUpperCase()}, ${response.data.investigation.riskAssessment?.score ?? 0}/100).`,
      );
      onInvestigationCreated(response.data);
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status === 401 || err.status === 403) {
          setErrorMessage(handleAuthError(err));
        } else {
          setErrorMessage(err.message);
        }
        setErrorIsPolicy(
          err.status === 400 &&
            /blocked|policy|ssrf|private|loopback|metadata|scheme|port|credential/i.test(
              err.message,
            ),
        );
      } else {
        setErrorMessage(
          err instanceof Error ? err.message : 'Unable to start URL investigation.',
        );
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ContentPanel
      title="Submit Suspicious URL for Investigation"
      description="All URL validation and inspection execute strictly server-side through the SSRF-hardened inspection engine. The browser never fetches submitted URLs."
    >
      {!canRunSandbox ? (
        <PermissionGateBanner
          compact
          permission="sandbox:run"
          description={
            authenticated
              ? 'Your role cannot initiate new Zero-Day Sandbox investigations.'
              : 'Read-only visitor mode: browse historical simulated artifact scans (SIM-SBX-*) below. Live URL submission and investigation require analyst sign-in.'
          }
        />
      ) : (
      <form onSubmit={handleSubmit} className="space-y-3" noValidate>
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1 min-w-0">
            <Globe
              className="w-4 h-4 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="url"
              value={urlInput}
              onChange={(e) => {
                setUrlInput(e.target.value);
                setErrorMessage(null);
                setSuccessMessage(null);
              }}
              placeholder="https://suspicious-domain.example/login/verify"
              aria-label="Suspicious URL to investigate"
              disabled={submitting}
              className="w-full pl-9 pr-3 py-2.5 bg-[#0B1220] border border-[#263449] rounded-md font-mono text-xs text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#38BDF8] disabled:opacity-60"
            />
          </div>

          <input
            type="text"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Optional analyst context note..."
            aria-label="Optional analyst note"
            disabled={submitting}
            maxLength={300}
            className="w-full md:w-64 px-3 py-2.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#38BDF8] disabled:opacity-60"
          />

          <button
            type="submit"
            disabled={submitting || !urlInput.trim() || Boolean(duplicateExisting)}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-xs font-semibold text-[#0B1220] bg-[#38BDF8] hover:bg-[#38BDF8]/90 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {submitting ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                <span>Analyzing...</span>
              </>
            ) : (
              <span>Start Investigation</span>
            )}
          </button>
        </div>

        {/* Options + Policy summary line */}
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-[#94A3B8]">
          <div className="flex flex-wrap items-center gap-5">
            <label className="inline-flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={allowExternalProviders}
                onChange={(e) => setAllowExternalProviders(e.target.checked)}
                disabled={submitting}
                className="accent-[#D946EF]"
              />
              <span>Query configured external threat intel providers</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={allowAiAnalysis}
                onChange={(e) => setAllowAiAnalysis(e.target.checked)}
                disabled={submitting}
                className="accent-[#A78BFA]"
              />
              <span>Run Gemini AI evidence synthesis</span>
            </label>
          </div>
          {policy && (
            <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
              Ports: {policy.allowedPorts.join('/')} · Max {policy.maxRedirects} redirects ·{' '}
              {Math.round(policy.maxResponseBytes / 1024)} KB limit
            </span>
          )}
        </div>

        {/* Duplicate active URL warning */}
        {duplicateExisting && (
          <div className="px-3.5 py-2.5 rounded-md bg-[#0B1220] border border-[#EAB308]/50 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 text-[#EAB308]">
              <AlertCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>
                Active investigation <span className="font-mono font-semibold">{duplicateExisting.id}</span> already tracks this normalized URL.
              </span>
            </div>
            <button
              type="button"
              onClick={() => onSelectExisting(duplicateExisting.id)}
              className="px-3 py-1 text-xs font-medium text-[#38BDF8] hover:text-[#E6EDF7] border border-[#263449] rounded cursor-pointer whitespace-nowrap"
            >
              Open {duplicateExisting.id}
            </button>
          </div>
        )}

        {/* Inline client pre-validation preview (when user typed an invalid or blocked URL) */}
        {!errorMessage && clientCheck && !clientCheck.ok && (
          <div
            className={`px-3.5 py-2.5 rounded-md bg-[#0B1220] border flex items-start gap-2 text-xs ${
              clientCheck.isPolicyBlock
                ? 'border-[#F43F5E]/50 text-[#F43F5E]'
                : 'border-[#F97316]/50 text-[#F97316]'
            }`}
          >
            <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
            <span>{clientCheck.reason}</span>
          </div>
        )}

        {/* Server/Submit error banner */}
        {errorMessage && (
          <div
            role="alert"
            className={`px-3.5 py-2.5 rounded-md bg-[#0B1220] border flex items-start gap-2 text-xs ${
              errorIsPolicy
                ? 'border-[#F43F5E]/60 text-[#F43F5E]'
                : 'border-[#EF4444]/60 text-[#EF4444]'
            }`}
          >
            <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
            <div>
              <span className="font-semibold">
                {errorIsPolicy ? 'Blocked by Security Policy: ' : 'Submission Rejected: '}
              </span>
              <span>{errorMessage}</span>
            </div>
          </div>
        )}

        {/* Success banner */}
        {successMessage && (
          <div className="px-3.5 py-2.5 rounded-md bg-[#0B1220] border border-[#22C55E]/50 flex items-center gap-2 text-xs text-[#22C55E]">
            <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{successMessage}</span>
          </div>
        )}
      </form>
      )}
    </ContentPanel>
  );
}
