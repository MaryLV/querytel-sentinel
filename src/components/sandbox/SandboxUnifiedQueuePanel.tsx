import { ArrowDownUp, RotateCcw, Search } from 'lucide-react';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';
import { OriginLabel } from '../ui/StatusIndicators';
import {
  SANDBOX_INVESTIGATION_STATUS_TEXT_CLASSES,
  SANDBOX_INVESTIGATION_VERDICT_LABELS,
  SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES,
  SANDBOX_RISK_CLASS_TEXT_CLASSES,
  SANDBOX_VERDICT_TEXT_CLASSES,
} from '../../config/theme';
import type {
  SandboxInvestigation,
  SandboxInvestigationStatus,
  SandboxScan,
  SandboxVerdict,
} from '../../shared/types/security';

export type SandboxQueueRecordSelection =
  | { kind: 'url_investigation'; id: string }
  | { kind: 'legacy_scan'; id: string };

export type SandboxVerdictFilter = 'all' | 'malicious' | 'suspicious' | 'benign' | 'inconclusive';
export type SandboxRecordKindFilter = 'all' | 'url_investigation' | 'legacy_scan';

interface SandboxUnifiedQueuePanelProps {
  investigations: SandboxInvestigation[];
  legacyScans: SandboxScan[];
  selected: SandboxQueueRecordSelection | null;
  onSelect: (selection: SandboxQueueRecordSelection) => void;
  verdictFilter: SandboxVerdictFilter;
  onVerdictFilterChange: (value: SandboxVerdictFilter) => void;
  statusFilter: SandboxInvestigationStatus | 'all';
  onStatusFilterChange: (value: SandboxInvestigationStatus | 'all') => void;
  recordKindFilter: SandboxRecordKindFilter;
  onRecordKindFilterChange: (value: SandboxRecordKindFilter) => void;
  searchQuery: string;
  onSearchQueryChange: (value: string) => void;
  sortOrder: 'desc' | 'asc';
  onSortOrderToggle: () => void;
  onResetFilters: () => void;
}

const VERDICT_BUTTONS: Array<{
  value: SandboxVerdictFilter;
  label: string;
  activeClass: string;
}> = [
  { value: 'all', label: 'All Verdicts', activeClass: 'bg-[#38BDF8]/15 text-[#38BDF8]' },
  { value: 'malicious', label: 'Malicious', activeClass: 'bg-[#EF4444]/15 text-[#EF4444]' },
  { value: 'suspicious', label: 'Suspicious', activeClass: 'bg-[#F97316]/15 text-[#F97316]' },
  { value: 'benign', label: 'Benign', activeClass: 'bg-[#22C55E]/15 text-[#22C55E]' },
  { value: 'inconclusive', label: 'Inconclusive', activeClass: 'bg-[#EAB308]/15 text-[#EAB308]' },
];

type QueueEntry =
  | {
      kind: 'url_investigation';
      id: string;
      createdAt: string;
      verdict: SandboxVerdict;
      item: SandboxInvestigation;
    }
  | {
      kind: 'legacy_scan';
      id: string;
      createdAt: string;
      verdict: SandboxScan['verdict'];
      item: SandboxScan;
    };

function formatShortDate(iso: string): string {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function SandboxUnifiedQueuePanel({
  investigations,
  legacyScans,
  selected,
  onSelect,
  verdictFilter,
  onVerdictFilterChange,
  statusFilter,
  onStatusFilterChange,
  recordKindFilter,
  onRecordKindFilterChange,
  searchQuery,
  onSearchQueryChange,
  sortOrder,
  onSortOrderToggle,
  onResetFilters,
}: SandboxUnifiedQueuePanelProps) {
  const queryLower = searchQuery.trim().toLowerCase();

  const entries: QueueEntry[] = [];

  if (recordKindFilter === 'all' || recordKindFilter === 'url_investigation') {
    for (const inv of investigations) {
      if (verdictFilter !== 'all' && inv.verdict !== verdictFilter) continue;
      if (statusFilter !== 'all' && inv.status !== statusFilter) continue;
      if (queryLower) {
        const hay = `${inv.id} ${inv.target.normalizedUrl} ${inv.target.hostname} ${inv.linkedIncidentId ?? ''}`.toLowerCase();
        if (!hay.includes(queryLower)) continue;
      }
      entries.push({
        kind: 'url_investigation',
        id: inv.id,
        createdAt: inv.createdAt,
        verdict: inv.verdict,
        item: inv,
      });
    }
  }

  if (recordKindFilter === 'all' || recordKindFilter === 'legacy_scan') {
    for (const scan of legacyScans) {
      if (verdictFilter !== 'all' && scan.verdict !== verdictFilter) continue;
      if (statusFilter !== 'all') {
        const mappedStatus = scan.status === 'analyzing' ? 'running' : scan.status;
        if (mappedStatus !== statusFilter) continue;
      }
      if (queryLower) {
        const hay = `${scan.id} ${scan.targetLabel} ${scan.targetType} ${scan.environmentProfile}`.toLowerCase();
        if (!hay.includes(queryLower)) continue;
      }
      entries.push({
        kind: 'legacy_scan',
        id: scan.id,
        createdAt: scan.submittedAt,
        verdict: scan.verdict,
        item: scan,
      });
    }
  }

  entries.sort((a, b) => {
    const diff = Date.parse(a.createdAt) - Date.parse(b.createdAt);
    return sortOrder === 'desc' ? -diff : diff;
  });

  return (
    <div className="space-y-4">
      {/* Integrated Verdict, Record Type, Status, Search & Sort Toolbar */}
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* Preserved Verdict Filter Group */}
          <div
            role="group"
            aria-label="Filter sandbox verdicts"
            className="flex flex-wrap items-center gap-1 p-1 bg-[#111C2E] border border-[#263449] rounded-md"
          >
            {VERDICT_BUTTONS.map((opt) => (
              <button
                key={opt.value}
                type="button"
                onClick={() => onVerdictFilterChange(opt.value)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                  verdictFilter === opt.value
                    ? opt.activeClass
                    : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Record Type Partition Filter */}
            <select
              value={recordKindFilter}
              onChange={(e) =>
                onRecordKindFilterChange(e.target.value as SandboxRecordKindFilter)
              }
              aria-label="Filter record source type"
              className="px-3 py-1.5 bg-[#111C2E] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
            >
              <option value="all">All Record Types</option>
              <option value="url_investigation">URL Investigations</option>
              <option value="legacy_scan">Legacy Simulated Artifacts</option>
            </select>

            {/* Status Filter */}
            <select
              value={statusFilter}
              onChange={(e) =>
                onStatusFilterChange(e.target.value as SandboxInvestigationStatus | 'all')
              }
              aria-label="Filter investigation status"
              className="px-3 py-1.5 bg-[#111C2E] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
            >
              <option value="all">All Statuses</option>
              <option value="completed">Completed</option>
              <option value="partial">Partial</option>
              <option value="blocked">Blocked</option>
              <option value="queued">Queued</option>
              <option value="failed">Failed</option>
            </select>

            {/* Sort by Creation Date */}
            <button
              type="button"
              onClick={onSortOrderToggle}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-[#111C2E] border border-[#263449] hover:border-[#38BDF8]/60 rounded-md text-xs text-[#E6EDF7] cursor-pointer whitespace-nowrap"
            >
              <ArrowDownUp className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
              <span>{sortOrder === 'desc' ? 'Newest First' : 'Oldest First'}</span>
            </button>

            {/* Search */}
            <div className="relative">
              <Search
                className="w-3.5 h-3.5 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => onSearchQueryChange(e.target.value)}
                placeholder="Search URL, domain, or ID..."
                aria-label="Search sandbox queue"
                className="pl-8 pr-3 py-1.5 w-full sm:w-56 bg-[#111C2E] border border-[#263449] rounded-md text-xs text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#38BDF8]"
              />
            </div>
          </div>
        </div>
      </div>

      {/* Unified Queue List */}
      <ContentPanel
        title={`Investigation Queue (${entries.length})`}
        description="Select a URL investigation or historical simulated artifact scan to inspect full results."
        noPadding
      >
        {entries.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No sandbox records match current filters"
              description="Reset filters or submit a new HTTP/HTTPS URL above."
              action={
                <button
                  type="button"
                  onClick={onResetFilters}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5 text-[#38BDF8]" />
                  <span>Reset Filters</span>
                </button>
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-[#263449] max-h-[680px] overflow-y-auto">
            {entries.map((entry) => {
              const isSelected =
                selected?.kind === entry.kind && selected?.id === entry.id;

              if (entry.kind === 'url_investigation') {
                const inv = entry.item;
                const riskClass = inv.riskAssessment?.classification;
                const riskScore = inv.riskAssessment?.score;
                return (
                  <button
                    key={`url-${inv.id}`}
                    type="button"
                    onClick={() =>
                      onSelect({ kind: 'url_investigation', id: inv.id })
                    }
                    className={`w-full text-left px-4 py-3.5 transition-colors cursor-pointer ${
                      isSelected ? 'bg-[#38BDF8]/10' : 'hover:bg-[#19263D]/45'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs mb-1">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-mono font-semibold text-[#E6EDF7]">
                          {inv.id}
                        </span>
                        <span className="text-[11px] text-[#38BDF8] font-medium whitespace-nowrap">
                          URL Investigation
                        </span>
                      </div>
                      <span
                        className={`font-mono font-semibold uppercase whitespace-nowrap ${
                          SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES[inv.verdict]
                        }`}
                      >
                        {SANDBOX_INVESTIGATION_VERDICT_LABELS[inv.verdict]}
                      </span>
                    </div>

                    <p className="font-mono text-xs text-[#E6EDF7] truncate">
                      {inv.target.normalizedUrl}
                    </p>

                    <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] font-mono tabular-nums text-[#94A3B8]">
                      <span
                        className={SANDBOX_INVESTIGATION_STATUS_TEXT_CLASSES[inv.status]}
                      >
                        {inv.status}
                      </span>
                      <span aria-hidden="true">·</span>
                      {riskClass && riskScore !== undefined ? (
                        <span className={SANDBOX_RISK_CLASS_TEXT_CLASSES[riskClass]}>
                          {riskClass} ({riskScore}/100)
                        </span>
                      ) : (
                        <span>Unscored</span>
                      )}
                      <span aria-hidden="true">·</span>
                      <OriginLabel origin={inv.origin} />
                      <span aria-hidden="true">·</span>
                      <span>{formatShortDate(inv.createdAt)}</span>
                    </div>
                  </button>
                );
              }

              const scan = entry.item;
              return (
                <button
                  key={`legacy-${scan.id}`}
                  type="button"
                  onClick={() => onSelect({ kind: 'legacy_scan', id: scan.id })}
                  className={`w-full text-left px-4 py-3.5 transition-colors cursor-pointer ${
                    isSelected ? 'bg-[#38BDF8]/10' : 'hover:bg-[#19263D]/45'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs mb-1">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-mono font-semibold text-[#E6EDF7]">
                        {scan.id}
                      </span>
                      <span className="text-[11px] text-[#94A3B8] font-medium whitespace-nowrap">
                        Legacy Artifact Scan
                      </span>
                    </div>
                    <span
                      className={`font-mono font-semibold uppercase whitespace-nowrap ${
                        SANDBOX_VERDICT_TEXT_CLASSES[scan.verdict]
                      }`}
                    >
                      {scan.verdict}
                    </span>
                  </div>

                  <p className="font-mono text-xs text-[#E6EDF7] truncate">
                    {scan.targetLabel}
                  </p>

                  <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] font-mono tabular-nums text-[#94A3B8]">
                    <span>{scan.targetType}</span>
                    <span aria-hidden="true">·</span>
                    <span>Score: {scan.riskScore}/100</span>
                    <span aria-hidden="true">·</span>
                    <OriginLabel origin={scan.origin} />
                    <span aria-hidden="true">·</span>
                    <span>{formatShortDate(scan.submittedAt)}</span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </ContentPanel>
    </div>
  );
}
