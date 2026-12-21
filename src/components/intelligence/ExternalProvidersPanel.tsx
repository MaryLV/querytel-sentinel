import { AlertTriangle, CheckCircle2, Globe, KeyRound, Loader2 } from 'lucide-react';
import { useState } from 'react';
import { IOC_TYPE_LABELS, REPUTATION_TEXT_CLASSES } from '../../config/theme';
import type {
  ExternalIntelligenceProviderId,
  ExternalProviderLookupResult,
  ExternalProviderStatus,
  ThreatIndicatorType,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { OriginLabel } from '../ui/StatusIndicators';

interface ExternalProvidersPanelProps {
  providers: ExternalProviderStatus[];
  onLookupProvider: (
    providerId: ExternalIntelligenceProviderId,
    payload: { type: ThreatIndicatorType; value: string },
  ) => Promise<ExternalProviderLookupResult>;
}

const ADAPTER_IOC_TYPES: ThreatIndicatorType[] = [
  'ipv4',
  'ipv6',
  'domain',
  'url',
  'hash_md5',
  'hash_sha1',
  'hash_sha256',
];

export function ExternalProvidersPanel({
  providers,
  onLookupProvider,
}: ExternalProvidersPanelProps) {
  const [selectedProviderId, setSelectedProviderId] =
    useState<ExternalIntelligenceProviderId>('virustotal');
  const [queryType, setQueryType] = useState<ThreatIndicatorType>('ipv4');
  const [queryValue, setQueryValue] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookupResult, setLookupResult] = useState<ExternalProviderLookupResult | null>(
    null,
  );

  const handleRunCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = queryValue.trim();
    if (!trimmed) {
      setLookupError('Enter a valid IP, domain, URL, or file hash to query.');
      return;
    }
    setSubmitting(true);
    setLookupError(null);
    try {
      const result = await onLookupProvider(selectedProviderId, {
        type: queryType,
        value: trimmed,
      });
      setLookupResult(result);
    } catch (err: unknown) {
      setLookupError(
        err instanceof Error ? err.message : 'External provider adapter lookup failed.',
      );
      setLookupResult(null);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ContentPanel
      title="Optional External Intelligence Adapters"
      description="Server-side provider adapters (VirusTotal, AbuseIPDB, URLhaus, AlienVault OTX). Runs seamlessly in simulated mode without API keys."
      actions={<OriginLabel origin="EXTERNAL_THREAT_INTEL" />}
    >
      <div className="space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 text-xs">
          {providers.map((provider) => (
            <div
              key={provider.providerId}
              className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449] flex flex-col justify-between gap-2.5"
            >
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-semibold text-[#E6EDF7]">
                    <Globe className="w-3.5 h-3.5 text-[#D946EF] shrink-0" aria-hidden="true" />
                    <span>{provider.name}</span>
                  </div>
                  <span
                    className={`font-mono text-[11px] font-medium ${
                      provider.configured ? 'text-[#22C55E]' : 'text-[#94A3B8]'
                    }`}
                  >
                    {provider.configured ? 'Configured' : 'No API Key'}
                  </span>
                </div>

                <p className="text-[#94A3B8] leading-relaxed">{provider.statusMessage}</p>
              </div>

              <div className="pt-2 border-t border-[#263449] space-y-1 text-[11px] text-[#94A3B8]">
                <div className="flex items-center justify-between gap-2">
                  <span>Env Variable:</span>
                  <span className="font-mono text-[#D946EF]">{provider.envVarName}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span>Supported:</span>
                  <span className="font-mono text-[#E6EDF7] truncate">
                    {provider.supportedTypes
                      .map((t) => IOC_TYPE_LABELS[t] ?? t)
                      .join(', ')}
                  </span>
                </div>
                <p className="text-[11px] text-[#94A3B8]/85">{provider.rateLimitPolicy}</p>
              </div>
            </div>
          ))}
        </div>

        {/* Optional Ad-Hoc Adapter Test Form */}
        <form
          onSubmit={handleRunCheck}
          className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449] space-y-3 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-medium text-[#E6EDF7]">
              <KeyRound className="w-3.5 h-3.5 text-[#D946EF]" aria-hidden="true" />
              <span>Run On-Demand Provider Adapter Check (Server-Side Only)</span>
            </div>
            <span className="text-[11px] text-[#94A3B8]">
              Queries vendor API directly if configured; returns graceful unconfigured notice otherwise.
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
            <select
              aria-label="External intelligence provider"
              value={selectedProviderId}
              onChange={(e) =>
                setSelectedProviderId(e.target.value as ExternalIntelligenceProviderId)
              }
              className="sm:col-span-3 px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#D946EF]"
            >
              {providers.map((p) => (
                <option key={p.providerId} value={p.providerId}>
                  {p.name}
                </option>
              ))}
            </select>

            <select
              aria-label="Indicator type for external lookup"
              value={queryType}
              onChange={(e) => setQueryType(e.target.value as ThreatIndicatorType)}
              className="sm:col-span-2 px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#D946EF]"
            >
              {ADAPTER_IOC_TYPES.map((t) => (
                <option key={t} value={t}>
                  {IOC_TYPE_LABELS[t]}
                </option>
              ))}
            </select>

            <input
              type="text"
              value={queryValue}
              onChange={(e) => setQueryValue(e.target.value)}
              placeholder="e.g., 185.220.101.45, evil-domain.example, or SHA-256 hash"
              aria-label="Indicator value for external lookup"
              className="sm:col-span-5 px-3 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-mono text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#D946EF]"
            />

            <button
              type="submit"
              disabled={submitting}
              className="sm:col-span-2 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded bg-[#D946EF]/15 hover:bg-[#D946EF]/25 border border-[#D946EF]/45 text-[#D946EF] font-medium cursor-pointer disabled:opacity-50"
            >
              {submitting ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Globe className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>Query Adapter</span>
            </button>
          </div>

          {lookupError && (
            <div className="p-2.5 rounded bg-[#EF4444]/10 border border-[#EF4444]/35 text-[#EF4444] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{lookupError}</span>
            </div>
          )}

          {lookupResult && (
            <div className="p-3 rounded bg-[#111C2E] border border-[#D946EF]/35 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {lookupResult.available ? (
                    <CheckCircle2 className="w-4 h-4 text-[#22C55E]" aria-hidden="true" />
                  ) : (
                    <KeyRound className="w-4 h-4 text-[#D946EF]" aria-hidden="true" />
                  )}
                  <span className="font-semibold text-[#E6EDF7]">
                    {lookupResult.providerName}
                  </span>
                  <OriginLabel origin={lookupResult.origin} />
                  {lookupResult.reputation && (
                    <span
                      className={`font-mono uppercase font-semibold ${
                        REPUTATION_TEXT_CLASSES[lookupResult.reputation]
                      }`}
                    >
                      {lookupResult.reputation}
                    </span>
                  )}
                </div>
                <span className="font-mono text-[11px] text-[#94A3B8]">
                  {lookupResult.errorCode ?? 'LIVE_RESPONSE'}
                </span>
              </div>
              <p className="text-[#94A3B8] leading-relaxed">{lookupResult.summary}</p>
            </div>
          )}
        </form>
      </div>
    </ContentPanel>
  );
}
