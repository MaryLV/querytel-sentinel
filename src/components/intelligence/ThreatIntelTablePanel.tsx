import {
  AlertTriangle,
  CheckCircle2,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
} from 'lucide-react';
import { useState } from 'react';
import {
  IOC_TYPE_LABELS,
  REPUTATION_LABELS,
  REPUTATION_TEXT_CLASSES,
  SEVERITY_TEXT_CLASSES,
} from '../../config/theme';
import type {
  CreateIndicatorRequest,
  IndicatorCorrelationCounts,
  SeverityLevel,
  ThreatIndicator,
  ThreatIndicatorType,
  ThreatReputation,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState, ErrorState, LoadingState } from '../ui/StateViews';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';

export interface ThreatIntelFiltersState {
  type: string;
  reputation: string;
  severity: string;
  sourceFeed: string;
  search: string;
  sortBy: 'lastSeen' | 'reputationScore' | 'confidence' | 'severity';
  sortOrder: 'asc' | 'desc';
}

interface ThreatIntelTablePanelProps {
  indicators: ThreatIndicator[];
  correlationCounts: Record<string, IndicatorCorrelationCounts>;
  availableSources: string[];
  loading: boolean;
  error: string | null;
  filters: ThreatIntelFiltersState;
  selectedIndicatorId: string | null;
  creating: boolean;
  createError: string | null;
  onChangeFilters: (next: Partial<ThreatIntelFiltersState>) => void;
  onResetFilters: () => void;
  onRefresh: () => void;
  onSelectIndicator: (id: string) => void;
  onCreateIndicator: (payload: CreateIndicatorRequest) => Promise<boolean>;
}

const CREATE_TYPE_OPTIONS: ThreatIndicatorType[] = [
  'ipv4',
  'ipv6',
  'domain',
  'url',
  'hash_md5',
  'hash_sha1',
  'hash_sha256',
  'cve',
];

const CREATE_REPUTATIONS: ThreatReputation[] = [
  'unknown',
  'suspicious',
  'malicious',
  'clean',
];

const SEVERITIES: SeverityLevel[] = ['critical', 'high', 'medium', 'low', 'info'];

export function ThreatIntelTablePanel({
  indicators,
  correlationCounts,
  availableSources,
  loading,
  error,
  filters,
  selectedIndicatorId,
  creating,
  createError,
  onChangeFilters,
  onResetFilters,
  onRefresh,
  onSelectIndicator,
  onCreateIndicator,
}: ThreatIntelTablePanelProps) {
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [type, setType] = useState<ThreatIndicatorType>('ipv4');
  const [value, setValue] = useState('');
  const [reputation, setReputation] = useState<ThreatReputation>('unknown');
  const [severity, setSeverity] = useState<SeverityLevel>('info');
  const [confidence, setConfidence] = useState<number>(40);
  const [description, setDescription] = useState('');
  const [rationale, setRationale] = useState('');
  const [tagsRaw, setTagsRaw] = useState('');
  const [sourceFeed, setSourceFeed] = useState('Analyst Manual Submission (Simulated)');
  const [localValidationError, setLocalValidationError] = useState<string | null>(null);

  const handleReputationSelect = (nextRep: ThreatReputation) => {
    setReputation(nextRep);
    if (nextRep === 'malicious') {
      setSeverity('high');
      setConfidence(80);
    } else if (nextRep === 'suspicious') {
      setSeverity('medium');
      setConfidence(60);
    } else if (nextRep === 'clean') {
      setSeverity('info');
      setConfidence(85);
    } else {
      setSeverity('info');
      setConfidence(35);
    }
  };

  const handleSubmitCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedVal = value.trim();
    const trimmedDesc = description.trim();
    if (!trimmedVal || !trimmedDesc) {
      setLocalValidationError('Both indicator value and description are required.');
      return;
    }
    setLocalValidationError(null);

    const parsedTags = tagsRaw
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

    const ok = await onCreateIndicator({
      type,
      value: trimmedVal,
      reputation,
      reputationScore: reputation === 'unknown' ? null : undefined,
      severity,
      confidence,
      description: trimmedDesc,
      reputationRationale: rationale.trim() || undefined,
      sourceFeed: sourceFeed.trim() || undefined,
      tags: parsedTags,
    });

    if (ok) {
      setValue('');
      setDescription('');
      setRationale('');
      setTagsRaw('');
      setShowCreateForm(false);
    }
  };

  return (
    <ContentPanel
      className="lg:col-span-5"
      title={`IOC Repository (${indicators.length})`}
      description="Search by IP, domain, URL, or hash. Select an indicator to inspect evidence and correlations."
      actions={
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5 text-[#D946EF]" aria-hidden="true" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => setShowCreateForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#D946EF] bg-[#D946EF]/15 hover:bg-[#D946EF]/25 border border-[#D946EF]/40 rounded-md cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{showCreateForm ? 'Close Form' : 'Add IOC'}</span>
          </button>
        </div>
      }
      noPadding
    >
      {/* Inline IOC Creation Form */}
      {showCreateForm && (
        <form
          onSubmit={handleSubmitCreate}
          className="p-4 border-b border-[#263449] bg-[#0B1220]/90 space-y-3 text-xs"
        >
          <div className="flex items-center justify-between">
            <span className="font-semibold text-[#E6EDF7]">
              Submit Threat Indicator (Simulated)
            </span>
            <OriginLabel origin="SIMULATED" />
          </div>

          {(localValidationError || createError) && (
            <div className="p-2.5 rounded bg-[#EF4444]/10 border border-[#EF4444]/35 text-[#EF4444] flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{localValidationError ?? createError}</span>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div>
              <label htmlFor="create-ioc-type" className="block text-[#94A3B8] mb-1">
                IOC Type
              </label>
              <select
                id="create-ioc-type"
                value={type}
                onChange={(e) => setType(e.target.value as ThreatIndicatorType)}
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
              >
                {CREATE_TYPE_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {IOC_TYPE_LABELS[opt]}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="create-ioc-reputation" className="block text-[#94A3B8] mb-1">
                Initial Reputation
              </label>
              <select
                id="create-ioc-reputation"
                value={reputation}
                onChange={(e) =>
                  handleReputationSelect(e.target.value as ThreatReputation)
                }
                className={`w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-medium ${REPUTATION_TEXT_CLASSES[reputation]}`}
              >
                {CREATE_REPUTATIONS.map((rep) => (
                  <option key={rep} value={rep}>
                    {REPUTATION_LABELS[rep]}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="create-ioc-value" className="block text-[#94A3B8] mb-1">
              Indicator Value (strictly validated; URLs limited to http/https)
            </label>
            <input
              id="create-ioc-value"
              type="text"
              required
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="e.g., 203.0.113.45 or https://malicious.example/payload"
              className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-mono text-[#E6EDF7] placeholder:text-[#94A3B8]/60"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div>
              <label htmlFor="create-ioc-severity" className="block text-[#94A3B8] mb-1">
                Severity
              </label>
              <select
                id="create-ioc-severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as SeverityLevel)}
                className={`w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-medium ${SEVERITY_TEXT_CLASSES[severity]}`}
              >
                {SEVERITIES.map((sev) => (
                  <option key={sev} value={sev}>
                    {sev.charAt(0).toUpperCase() + sev.slice(1)}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="create-ioc-confidence" className="block text-[#94A3B8] mb-1">
                Confidence (5–100%)
              </label>
              <input
                id="create-ioc-confidence"
                type="number"
                min={5}
                max={100}
                value={confidence}
                onChange={(e) => setConfidence(Number(e.target.value))}
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-mono text-[#E6EDF7]"
              />
            </div>
          </div>

          <div>
            <label htmlFor="create-ioc-description" className="block text-[#94A3B8] mb-1">
              Description
            </label>
            <textarea
              id="create-ioc-description"
              required
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Document observed behavior, context, or investigation trigger..."
              className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div>
              <label htmlFor="create-ioc-tags" className="block text-[#94A3B8] mb-1">
                Tags (comma-separated)
              </label>
              <input
                id="create-ioc-tags"
                type="text"
                value={tagsRaw}
                onChange={(e) => setTagsRaw(e.target.value)}
                placeholder="c2, phishing, triage"
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
              />
            </div>

            <div>
              <label htmlFor="create-ioc-source" className="block text-[#94A3B8] mb-1">
                Source Feed Label
              </label>
              <input
                id="create-ioc-source"
                type="text"
                value={sourceFeed}
                onChange={(e) => setSourceFeed(e.target.value)}
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
              />
            </div>
          </div>

          <div>
            <label htmlFor="create-ioc-rationale" className="block text-[#94A3B8] mb-1">
              Classification Rationale (optional)
            </label>
            <input
              id="create-ioc-rationale"
              type="text"
              value={rationale}
              onChange={(e) => setRationale(e.target.value)}
              placeholder="Explain why this verdict was selected (default explanation generated if omitted)"
              className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
            />
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowCreateForm(false)}
              className="px-3 py-1.5 rounded bg-[#111C2E] border border-[#263449] text-[#94A3B8] hover:text-[#E6EDF7] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating}
              className="px-3.5 py-1.5 rounded bg-[#D946EF]/15 hover:bg-[#D946EF]/25 border border-[#D946EF]/40 text-[#D946EF] font-medium cursor-pointer disabled:opacity-50"
            >
              {creating ? 'Submitting...' : 'Save Indicator'}
            </button>
          </div>
        </form>
      )}

      {/* Search, Filter & Sort Controls */}
      <div className="p-4 border-b border-[#263449] space-y-2.5 text-xs bg-[#0B1220]/40">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[200px]">
            <Search
              className="w-3.5 h-3.5 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={filters.search}
              onChange={(e) => onChangeFilters({ search: e.target.value })}
              placeholder="Search IP, domain, URL, MD5/SHA hash, tag, actor..."
              aria-label="Search threat indicators"
              className="w-full pl-8 pr-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#D946EF]"
            />
          </div>
          <button
            type="button"
            onClick={onResetFilters}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#94A3B8] hover:text-[#E6EDF7] cursor-pointer"
          >
            <RotateCcw className="w-3 h-3" aria-hidden="true" />
            <span>Reset</span>
          </button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
          <select
            aria-label="Filter by IOC type"
            value={filters.type}
            onChange={(e) => onChangeFilters({ type: e.target.value })}
            className="px-2 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-[#E6EDF7]"
          >
            <option value="all">All IOC Types</option>
            {CREATE_TYPE_OPTIONS.map((t) => (
              <option key={t} value={t}>
                {IOC_TYPE_LABELS[t]}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by threat reputation"
            value={filters.reputation}
            onChange={(e) => onChangeFilters({ reputation: e.target.value })}
            className="px-2 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-[#E6EDF7]"
          >
            <option value="all">All Reputations</option>
            {(['malicious', 'suspicious', 'clean', 'unknown'] as ThreatReputation[]).map(
              (rep) => (
                <option key={rep} value={rep}>
                  {REPUTATION_LABELS[rep]}
                </option>
              ),
            )}
          </select>

          <select
            aria-label="Filter by severity"
            value={filters.severity}
            onChange={(e) => onChangeFilters({ severity: e.target.value })}
            className="px-2 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-[#E6EDF7]"
          >
            <option value="all">All Severities</option>
            {SEVERITIES.map((sev) => (
              <option key={sev} value={sev}>
                {sev.charAt(0).toUpperCase() + sev.slice(1)}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by intelligence source"
            value={filters.sourceFeed}
            onChange={(e) => onChangeFilters({ sourceFeed: e.target.value })}
            className="col-span-2 sm:col-span-2 px-2 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-[#E6EDF7]"
          >
            <option value="all">All Intelligence Sources</option>
            {availableSources.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </select>

          <select
            aria-label="Sort indicators"
            value={`${filters.sortBy}:${filters.sortOrder}`}
            onChange={(e) => {
              const [sortBy, sortOrder] = e.target.value.split(':') as [
                ThreatIntelFiltersState['sortBy'],
                'asc' | 'desc',
              ];
              onChangeFilters({ sortBy, sortOrder });
            }}
            className="px-2 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-[#E6EDF7]"
          >
            <option value="lastSeen:desc">Last Seen (Newest)</option>
            <option value="reputationScore:desc">Rep Score (High → Low)</option>
            <option value="confidence:desc">Confidence (High → Low)</option>
            <option value="severity:asc">Severity (Critical First)</option>
          </select>
        </div>
      </div>

      {/* Indicator Queue */}
      {loading && <LoadingState rows={5} label="Loading threat indicators..." />}
      {!loading && error && <ErrorState message={error} onRetry={onRefresh} />}

      {!loading && !error && indicators.length === 0 && (
        <EmptyState
          title="No matching threat indicators"
          description="No simulated IOCs match the active search or filter criteria."
          action={
            <button
              type="button"
              onClick={onResetFilters}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5 text-[#D946EF]" aria-hidden="true" />
              <span>Reset Filters</span>
            </button>
          }
        />
      )}

      {!loading && !error && indicators.length > 0 && (
        <div className="divide-y divide-[#263449] max-h-[780px] overflow-y-auto">
          {indicators.map((ioc) => {
            const isSelected = ioc.id === selectedIndicatorId;
            const counts = correlationCounts[ioc.id] ?? {
              eventCount: 0,
              detectionCount: 0,
              incidentCount: 0,
            };
            return (
              <button
                key={ioc.id}
                type="button"
                onClick={() => onSelectIndicator(ioc.id)}
                className={`w-full p-4 text-left transition-colors cursor-pointer space-y-2 ${
                  isSelected ? 'bg-[#D946EF]/10' : 'hover:bg-[#19263D]/35'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[#D946EF] font-semibold">
                      {ioc.id}
                    </span>
                    <span className="font-mono text-[#94A3B8] uppercase">
                      {IOC_TYPE_LABELS[ioc.type] ?? ioc.type}
                    </span>
                    <span
                      className={`font-semibold uppercase ${
                        REPUTATION_TEXT_CLASSES[ioc.reputation]
                      }`}
                    >
                      {REPUTATION_LABELS[ioc.reputation]}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <SeverityIndicator severity={ioc.severity} />
                    {ioc.reviewed && (
                      <CheckCircle2
                        className="w-3.5 h-3.5 text-[#22C55E]"
                        aria-label="Reviewed"
                      />
                    )}
                  </div>
                </div>

                <p className="font-mono text-xs text-[#E6EDF7] break-all font-medium">
                  {ioc.value}
                </p>

                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#94A3B8]">
                  <span className="font-mono tabular-nums">
                    Score:{' '}
                    <span className="text-[#E6EDF7]">
                      {ioc.reputationScore === null ? 'N/A' : `${ioc.reputationScore}/100`}
                    </span>{' '}
                    · Conf: <span className="text-[#E6EDF7]">{ioc.confidence}%</span>
                  </span>
                  <span className="font-mono tabular-nums">
                    {counts.eventCount} evt · {counts.detectionCount} det ·{' '}
                    <span className={counts.incidentCount > 0 ? 'text-[#38BDF8]' : ''}>
                      {counts.incidentCount} inc
                    </span>
                  </span>
                </div>

                <div className="flex items-center justify-between gap-2 text-[11px] text-[#94A3B8]">
                  <span className="truncate">
                    {ioc.threatActor ? (
                      <span className="text-[#A78BFA]">{ioc.threatActor}</span>
                    ) : (
                      'Unattributed'
                    )}{' '}
                    · {ioc.sourceFeed}
                  </span>
                  <OriginLabel origin={ioc.origin} />
                </div>
              </button>
            );
          })}
        </div>
      )}
    </ContentPanel>
  );
}
