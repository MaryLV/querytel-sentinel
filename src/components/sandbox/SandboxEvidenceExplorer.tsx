import { useMemo, useState } from 'react';
import { ArrowRight, ExternalLink, Filter, Layers } from 'lucide-react';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';
import { REPUTATION_TEXT_CLASSES } from '../../config/theme';
import type {
  DataOrigin,
  SandboxEvidence,
  SandboxFinding,
  SandboxProviderResult,
  SeverityLevel,
} from '../../shared/types/security';

interface SandboxEvidenceExplorerProps {
  evidence: SandboxEvidence[];
  findings: SandboxFinding[];
  providerResults: SandboxProviderResult[];
}

interface EnrichedEvidenceRow {
  evidence: SandboxEvidence;
  findingId: string | null;
  findingTitle: string | null;
  source: string;
  severity: SeverityLevel | null;
  confidence: number | null;
}

const PROVENANCE_FILTERS: Array<{
  value: 'all' | DataOrigin;
  label: string;
  activeClass: string;
}> = [
  { value: 'all', label: 'All Sources', activeClass: 'bg-[#38BDF8]/15 text-[#38BDF8]' },
  {
    value: 'LOCAL_TELEMETRY',
    label: 'Observed Live/Static',
    activeClass: 'bg-[#22C55E]/15 text-[#22C55E]',
  },
  {
    value: 'SIMULATED',
    label: 'Simulated Corpus',
    activeClass: 'bg-[#06B6D4]/15 text-[#06B6D4]',
  },
  {
    value: 'EXTERNAL_THREAT_INTEL',
    label: 'External Intel',
    activeClass: 'bg-[#D946EF]/15 text-[#D946EF]',
  },
  {
    value: 'AI_GENERATED',
    label: 'AI Generated',
    activeClass: 'bg-[#A78BFA]/15 text-[#A78BFA]',
  },
];

const RELIABILITY_CLASSES: Record<SandboxEvidence['reliability'], string> = {
  high: 'text-[#22C55E]',
  medium: 'text-[#EAB308]',
  low: 'text-[#F97316]',
};

const PROVIDER_STATUS_CLASSES: Record<SandboxProviderResult['status'], string> = {
  available: 'text-[#22C55E]',
  simulated: 'text-[#06B6D4]',
  not_configured: 'text-[#94A3B8]',
  rate_limited: 'text-[#EAB308]',
  unsupported: 'text-[#94A3B8]',
  error: 'text-[#EF4444]',
};

function formatTime(iso: string): string {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms).toLocaleString();
}

export function SandboxEvidenceExplorer({
  evidence,
  findings,
  providerResults,
}: SandboxEvidenceExplorerProps) {
  const [provenanceFilter, setProvenanceFilter] = useState<'all' | DataOrigin>('all');
  const [typeFilter, setTypeFilter] = useState<string>('all');

  const enrichedRows = useMemo<EnrichedEvidenceRow[]>(() => {
    const findingByEvidenceId = new Map<string, SandboxFinding>();
    for (const f of findings) {
      for (const ev of f.evidence) {
        if (!findingByEvidenceId.has(ev.id)) {
          findingByEvidenceId.set(ev.id, f);
        }
      }
    }

    const seen = new Set<string>();
    const rows: EnrichedEvidenceRow[] = [];

    for (const ev of evidence) {
      if (seen.has(ev.id)) continue;
      seen.add(ev.id);
      const linkedFinding = findingByEvidenceId.get(ev.id) ?? null;
      rows.push({
        evidence: ev,
        findingId: linkedFinding?.id ?? null,
        findingTitle: linkedFinding?.title ?? null,
        source: linkedFinding?.source ?? ev.type.replace(/_/g, ' '),
        severity: linkedFinding?.severity ?? null,
        confidence: linkedFinding?.confidence ?? null,
      });
    }

    return rows;
  }, [evidence, findings]);

  const availableTypes = useMemo(() => {
    return Array.from(new Set(enrichedRows.map((r) => r.evidence.type))).sort();
  }, [enrichedRows]);

  const redirectHops = useMemo(() => {
    return enrichedRows
      .filter((r) => r.evidence.type === 'redirect_hop')
      .map((r) => r.evidence);
  }, [enrichedRows]);

  const filteredRows = useMemo(() => {
    return enrichedRows.filter((row) => {
      if (
        provenanceFilter !== 'all' &&
        row.evidence.provenance !== provenanceFilter
      ) {
        return false;
      }
      if (typeFilter !== 'all' && row.evidence.type !== typeFilter) {
        return false;
      }
      return true;
    });
  }, [enrichedRows, provenanceFilter, typeFilter]);

  return (
    <div className="space-y-4">
      {/* Redirect Chain Section (shown when observed) */}
      {redirectHops.length > 0 && (
        <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-2.5">
          <div className="flex items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
              <ExternalLink className="w-4 h-4 text-[#F97316]" aria-hidden="true" />
              <span>Observed HTTP Redirect Chain ({redirectHops.length} hops)</span>
            </div>
            <OriginLabel origin={redirectHops[0].provenance} />
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            {redirectHops.map((hop, idx) => (
              <div key={hop.id} className="flex items-center gap-2 max-w-full">
                <div className="px-2.5 py-1.5 rounded bg-[#111C2E] border border-[#263449] max-w-full">
                  <span className="text-[10px] text-[#94A3B8] block">
                    Hop {idx + 1} · {hop.label}
                  </span>
                  <span className="text-[#E6EDF7] break-all">{hop.value}</span>
                </div>
                {idx < redirectHops.length - 1 && (
                  <ArrowRight
                    className="w-3.5 h-3.5 text-[#F97316] shrink-0"
                    aria-hidden="true"
                  />
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Provenance & Evidence Type Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="group"
          aria-label="Filter evidence by provenance"
          className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
        >
          {PROVENANCE_FILTERS.map((opt) => (
            <button
              key={opt.value}
              type="button"
              onClick={() => setProvenanceFilter(opt.value)}
              className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                provenanceFilter === opt.value
                  ? opt.activeClass
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2 text-xs">
          <Filter className="w-3.5 h-3.5 text-[#94A3B8]" aria-hidden="true" />
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            aria-label="Filter evidence type"
            className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="all">All Evidence Types ({enrichedRows.length})</option>
            {availableTypes.map((t) => (
              <option key={t} value={t}>
                {t.replace(/_/g, ' ')}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Evidence Records List */}
      {filteredRows.length === 0 ? (
        <div className="p-5 rounded-md bg-[#0B1220] border border-[#263449] text-xs text-[#94A3B8]">
          No evidence items match the selected provenance or type filter.
        </div>
      ) : (
        <div className="overflow-x-auto rounded-md border border-[#263449] bg-[#0B1220]">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#263449] bg-[#111C2E] text-[11px] font-mono uppercase tracking-wider text-[#94A3B8]">
                <th className="py-2.5 px-3">Evidence / Value</th>
                <th className="py-2.5 px-3">Associated Finding &amp; Source</th>
                <th className="py-2.5 px-3">Severity / Conf.</th>
                <th className="py-2.5 px-3">Provenance</th>
                <th className="py-2.5 px-3">Collected</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#263449]">
              {filteredRows.map((row) => (
                <tr key={row.evidence.id} className="hover:bg-[#19263D]/35 align-top">
                  <td className="py-3 px-3 max-w-sm">
                    <div className="font-semibold text-[#E6EDF7]">
                      {row.evidence.label}
                    </div>
                    <div className="font-mono text-[11px] text-[#38BDF8] break-all mt-0.5">
                      {row.evidence.value}
                    </div>
                    <p className="text-[#94A3B8] mt-1 leading-relaxed">
                      {row.evidence.detail}
                    </p>
                    <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase text-[#94A3B8]">
                      <span>{row.evidence.type.replace(/_/g, ' ')}</span>
                      <span aria-hidden="true">·</span>
                      <span className={RELIABILITY_CLASSES[row.evidence.reliability]}>
                        {row.evidence.reliability} reliability
                      </span>
                    </div>
                  </td>
                  <td className="py-3 px-3">
                    {row.findingTitle ? (
                      <>
                        <div className="text-[#E6EDF7] font-medium">
                          {row.findingTitle}
                        </div>
                        <div className="font-mono text-[11px] text-[#94A3B8] mt-0.5">
                          {row.findingId} · {row.source}
                        </div>
                      </>
                    ) : (
                      <span className="text-[#94A3B8] font-mono text-[11px]">
                        Direct artifact · {row.source}
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    {row.severity ? (
                      <div className="space-y-1">
                        <SeverityIndicator severity={row.severity} />
                        {row.confidence !== null && (
                          <div className="font-mono text-[11px] tabular-nums text-[#94A3B8]">
                            {row.confidence}% conf.
                          </div>
                        )}
                      </div>
                    ) : (
                      <span className="text-[#94A3B8] font-mono text-[11px]">
                        Informational
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <OriginLabel origin={row.evidence.provenance} />
                  </td>
                  <td className="py-3 px-3 font-mono text-[11px] tabular-nums text-[#94A3B8] whitespace-nowrap">
                    {formatTime(row.evidence.collectedAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Threat Intelligence Provider Lookups */}
      {providerResults.length > 0 && (
        <div className="space-y-2 pt-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#E6EDF7]">
            <Layers className="w-4 h-4 text-[#D946EF]" aria-hidden="true" />
            <span>
              Threat Intelligence &amp; Internal Corpus Queries ({providerResults.length})
            </span>
          </div>
          <div className="overflow-x-auto rounded-md border border-[#263449] bg-[#0B1220]">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#263449] bg-[#111C2E] text-[11px] font-mono uppercase tracking-wider text-[#94A3B8]">
                  <th className="py-2 px-3">Provider</th>
                  <th className="py-2 px-3">Queried Value</th>
                  <th className="py-2 px-3">Status</th>
                  <th className="py-2 px-3">Reputation</th>
                  <th className="py-2 px-3">Provenance</th>
                  <th className="py-2 px-3">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#263449]">
                {providerResults.map((pr, idx) => (
                  <tr
                    key={`${pr.providerId}-${pr.queriedValue}-${idx}`}
                    className="hover:bg-[#19263D]/35 align-top"
                  >
                    <td className="py-2.5 px-3 font-medium text-[#E6EDF7] whitespace-nowrap">
                      {pr.providerName}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-[#38BDF8] break-all">
                      {pr.queriedValue}
                    </td>
                    <td
                      className={`py-2.5 px-3 font-mono text-[11px] uppercase whitespace-nowrap ${
                        PROVIDER_STATUS_CLASSES[pr.status]
                      }`}
                    >
                      {pr.status.replace(/_/g, ' ')}
                    </td>
                    <td
                      className={`py-2.5 px-3 font-mono text-[11px] uppercase whitespace-nowrap ${
                        REPUTATION_TEXT_CLASSES[pr.reputation]
                      }`}
                    >
                      {pr.reputation}
                      {pr.reputationScore !== null ? ` (${pr.reputationScore})` : ''}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <OriginLabel origin={pr.provenance} />
                    </td>
                    <td className="py-2.5 px-3 text-[#94A3B8]">{pr.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
