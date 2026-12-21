import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  Globe,
  History,
  Link2,
  MessageSquarePlus,
  Shield,
  Tag,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import {
  IOC_TYPE_LABELS,
  REPUTATION_LABELS,
  REPUTATION_TEXT_CLASSES,
  SEVERITY_TEXT_CLASSES,
} from '../../config/theme';
import type {
  ExternalIntelligenceProviderId,
  ExternalProviderLookupResult,
  ModuleId,
  SeverityLevel,
  ThreatIndicatorDetailPayload,
  ThreatReputation,
  UpdateIndicatorRequest,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState, ErrorState, LoadingState } from '../ui/StateViews';
import { OriginLabel, OutcomeIndicator, SeverityIndicator } from '../ui/StatusIndicators';

interface ThreatIndicatorDetailPanelProps {
  detail: ThreatIndicatorDetailPayload | null;
  loading: boolean;
  error: string | null;
  mutating: boolean;
  actionFeedback: string | null;
  actionError: string | null;
  onRetry: () => void;
  onUpdateIndicator: (payload: UpdateIndicatorRequest) => Promise<boolean>;
  onAddComment: (comment: string) => Promise<boolean>;
  onToggleReviewed: (reviewed: boolean) => Promise<void>;
  onAttachToIncident: (incidentId: string, indicatorId: string) => Promise<boolean>;
  onLookupExternalProvider: (
    providerId: ExternalIntelligenceProviderId,
    indicatorId: string,
  ) => Promise<ExternalProviderLookupResult>;
  onNavigate?: (
    id: ModuleId,
    options?: { incidentId?: string; detectionId?: string; indicatorId?: string },
  ) => void;
}

type DetailTab = 'overview' | 'correlations' | 'triage';

export function ThreatIndicatorDetailPanel({
  detail,
  loading,
  error,
  mutating,
  actionFeedback,
  actionError,
  onRetry,
  onUpdateIndicator,
  onAddComment,
  onToggleReviewed,
  onAttachToIncident,
  onLookupExternalProvider,
  onNavigate,
}: ThreatIndicatorDetailPanelProps) {
  const [activeTab, setActiveTab] = useState<DetailTab>('overview');

  // Triage classification edit state
  const [editReputation, setEditReputation] = useState<ThreatReputation>('unknown');
  const [editScore, setEditScore] = useState<string>('');
  const [editSeverity, setEditSeverity] = useState<SeverityLevel>('info');
  const [editConfidence, setEditConfidence] = useState<number>(50);
  const [editTags, setEditTags] = useState<string>('');
  const [editRationale, setEditRationale] = useState<string>('');

  // Comment state
  const [commentDraft, setCommentDraft] = useState('');

  // Attach to incident state
  const [targetIncidentId, setTargetIncidentId] = useState('');

  // External adapter check state
  const [providerChecking, setProviderChecking] = useState<string | null>(null);
  const [providerResult, setProviderResult] =
    useState<ExternalProviderLookupResult | null>(null);
  const [providerCheckError, setProviderCheckError] = useState<string | null>(null);

  useEffect(() => {
    if (detail) {
      setEditReputation(detail.indicator.reputation);
      setEditScore(
        detail.indicator.reputationScore === null
          ? ''
          : String(detail.indicator.reputationScore),
      );
      setEditSeverity(detail.indicator.severity);
      setEditConfidence(detail.indicator.confidence);
      setEditTags(detail.indicator.tags.join(', '));
      setEditRationale('');
      setTargetIncidentId(detail.availableIncidentsToAttach[0]?.id ?? '');
      setProviderResult(null);
      setProviderCheckError(null);
    }
  }, [detail?.indicator.id, detail?.indicator.lastSeen, detail?.availableIncidentsToAttach.length]);

  const handleUpdateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedRationale = editRationale.trim();
    if (!trimmedRationale) return;

    const parsedTags = editTags
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

    const parsedScore =
      editReputation === 'unknown'
        ? null
        : editScore.trim() === ''
          ? undefined
          : Number(editScore);

    const ok = await onUpdateIndicator({
      reputation: editReputation,
      reputationScore: parsedScore,
      severity: editSeverity,
      confidence: editConfidence,
      tags: parsedTags,
      rationale: trimmedRationale,
    });
    if (ok) {
      setEditRationale('');
    }
  };

  const handleCommentSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = commentDraft.trim();
    if (!trimmed) return;
    const ok = await onAddComment(trimmed);
    if (ok) {
      setCommentDraft('');
    }
  };

  const handleAttachSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !targetIncidentId) return;
    await onAttachToIncident(targetIncidentId, detail.indicator.id);
  };

  const handleCheckProvider = async (providerId: ExternalIntelligenceProviderId) => {
    if (!detail) return;
    setProviderChecking(providerId);
    setProviderCheckError(null);
    try {
      const res = await onLookupExternalProvider(providerId, detail.indicator.id);
      setProviderResult(res);
    } catch (err: unknown) {
      setProviderCheckError(
        err instanceof Error ? err.message : 'External provider check failed.',
      );
    } finally {
      setProviderChecking(null);
    }
  };

  return (
    <ContentPanel
      className="lg:col-span-7"
      title={
        detail
          ? `${detail.indicator.id} — IOC Investigation Workspace`
          : 'IOC Investigation Workspace'
      }
      description={
        detail
          ? detail.indicator.value
          : 'Select an indicator from the repository to inspect scoring rationale, multi-source evidence, and correlations.'
      }
      actions={
        detail ? (
          <div className="flex items-center gap-2">
            <OriginLabel origin={detail.indicator.origin} />
            <SeverityIndicator severity={detail.indicator.severity} />
          </div>
        ) : undefined
      }
    >
      {loading && (
        <LoadingState rows={6} label="Loading IOC profile and cross-module correlations..." />
      )}

      {!loading && error && <ErrorState message={error} onRetry={onRetry} />}

      {!loading && !error && !detail && (
        <EmptyState
          title="No indicator selected"
          description="Choose an indicator from the Threat Intelligence table or add a new IOC."
        />
      )}

      {!loading && !error && detail && (
        <div className="space-y-5 text-xs">
          {actionFeedback && (
            <div className="px-4 py-3 rounded-md bg-[#22C55E]/10 border border-[#22C55E]/35 flex items-center gap-2 text-[#E6EDF7]">
              <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0" aria-hidden="true" />
              <span>{actionFeedback}</span>
            </div>
          )}

          {actionError && (
            <div className="px-4 py-3 rounded-md bg-[#EF4444]/10 border border-[#EF4444]/35 flex items-center gap-2 text-[#EF4444]">
              <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{actionError}</span>
            </div>
          )}

          {/* Top Verdict Summary Card */}
          <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[#D946EF] font-semibold">
                    {IOC_TYPE_LABELS[detail.indicator.type] ?? detail.indicator.type}
                  </span>
                  <span aria-hidden="true" className="text-[#94A3B8]">
                    ·
                  </span>
                  <span
                    className={`font-semibold uppercase ${
                      REPUTATION_TEXT_CLASSES[detail.indicator.reputation]
                    }`}
                  >
                    {REPUTATION_LABELS[detail.indicator.reputation]}
                  </span>
                  <span aria-hidden="true" className="text-[#94A3B8]">
                    ·
                  </span>
                  <span className="font-mono text-[#94A3B8]">
                    {detail.indicator.active ? 'Active Watchlist' : 'Inactive'}
                  </span>
                </div>
                <p className="font-mono text-sm text-[#E6EDF7] break-all font-semibold">
                  {detail.indicator.value}
                </p>
              </div>

              <button
                type="button"
                disabled={mutating}
                onClick={() => void onToggleReviewed(!detail.indicator.reviewed)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded border font-medium cursor-pointer shrink-0 disabled:opacity-50 ${
                  detail.indicator.reviewed
                    ? 'bg-[#22C55E]/15 border-[#22C55E]/40 text-[#22C55E]'
                    : 'bg-[#111C2E] border-[#263449] text-[#E6EDF7] hover:border-[#38BDF8]/50'
                }`}
              >
                <ClipboardCheck className="w-3.5 h-3.5" aria-hidden="true" />
                <span>
                  {detail.indicator.reviewed ? 'Reviewed (Reopen)' : 'Mark Reviewed'}
                </span>
              </button>
            </div>

            {/* Transparent Separation of Reputation Score vs Confidence */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-[#263449]">
              <div>
                <span className="text-[#94A3B8] block">Reputation Score</span>
                <span
                  className={`font-mono text-base font-semibold tabular-nums ${
                    REPUTATION_TEXT_CLASSES[detail.indicator.reputation]
                  }`}
                >
                  {detail.indicator.reputationScore === null
                    ? 'Unscored'
                    : `${detail.indicator.reputationScore}/100`}
                </span>
              </div>
              <div>
                <span className="text-[#94A3B8] block">Analyst Confidence</span>
                <span className="font-mono text-base font-semibold text-[#38BDF8] tabular-nums">
                  {detail.indicator.confidence}%
                </span>
              </div>
              <div>
                <span className="text-[#94A3B8] block">Correlated Events</span>
                <span className="font-mono text-base font-semibold text-[#E6EDF7] tabular-nums">
                  {detail.relatedEvents.length}
                </span>
              </div>
              <div>
                <span className="text-[#94A3B8] block">Linked Incidents</span>
                <span className="font-mono text-base font-semibold text-[#A78BFA] tabular-nums">
                  {detail.linkedIncidents.length}
                </span>
              </div>
            </div>

            <div className="pt-2 border-t border-[#263449] flex flex-wrap items-center gap-x-5 gap-y-1 text-[11px] font-mono tabular-nums text-[#94A3B8]">
              <span>
                First Seen: {new Date(detail.indicator.firstSeen).toLocaleString()}
              </span>
              <span>Last Seen: {new Date(detail.indicator.lastSeen).toLocaleString()}</span>
              {detail.indicator.reviewed && detail.indicator.reviewedByAnalystName && (
                <span className="text-[#22C55E]">
                  Reviewed by {detail.indicator.reviewedByAnalystName}
                </span>
              )}
            </div>
          </div>

          {/* Sub-Navigation Tabs */}
          <div
            role="tablist"
            aria-label="IOC Investigation Sections"
            className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'overview'}
              onClick={() => setActiveTab('overview')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 font-medium rounded transition-colors cursor-pointer ${
                activeTab === 'overview'
                  ? 'bg-[#D946EF]/15 text-[#D946EF]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              <Shield className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Overview &amp; Evidence ({detail.indicator.sourceEvidence.length})</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'correlations'}
              onClick={() => setActiveTab('correlations')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 font-medium rounded transition-colors cursor-pointer ${
                activeTab === 'correlations'
                  ? 'bg-[#38BDF8]/15 text-[#38BDF8]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              <Link2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                Correlations ({detail.relatedEvents.length + detail.relatedDetections.length})
              </span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'triage'}
              onClick={() => setActiveTab('triage')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 font-medium rounded transition-colors cursor-pointer ${
                activeTab === 'triage'
                  ? 'bg-[#A78BFA]/15 text-[#A78BFA]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              <History className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Triage, Notes &amp; History ({detail.indicator.comments.length})</span>
            </button>
          </div>

          {/* TAB 1: OVERVIEW & MULTI-SOURCE EVIDENCE */}
          {activeTab === 'overview' && (
            <div className="space-y-4">
              <div className="space-y-2">
                <h3 className="font-semibold text-[#E6EDF7]">Indicator Summary</h3>
                <p className="text-[#94A3B8] leading-relaxed">
                  {detail.indicator.description}
                </p>
              </div>

              <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449] space-y-1.5">
                <span className="font-semibold text-[#E6EDF7] block">
                  Reputation &amp; Scoring Rationale
                </span>
                <p className="text-[#94A3B8] leading-relaxed">
                  {detail.indicator.reputationRationale}
                </p>
              </div>

              {/* Attribution Metadata (nullable when unverified) */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="p-3 rounded bg-[#0B1220] border border-[#263449]">
                  <span className="text-[#94A3B8] block mb-1">Threat Actor</span>
                  <span
                    className={
                      detail.indicator.threatActor
                        ? 'text-[#A78BFA] font-medium'
                        : 'text-[#94A3B8]'
                    }
                  >
                    {detail.indicator.threatActor ?? 'Unattributed (no evidence)'}
                  </span>
                </div>
                <div className="p-3 rounded bg-[#0B1220] border border-[#263449]">
                  <span className="text-[#94A3B8] block mb-1">Campaign</span>
                  <span className="text-[#E6EDF7]">
                    {detail.indicator.campaign ?? 'None attributed'}
                  </span>
                </div>
                <div className="p-3 rounded bg-[#0B1220] border border-[#263449]">
                  <span className="text-[#94A3B8] block mb-1">Malware Family</span>
                  <span className="text-[#E6EDF7]">
                    {detail.indicator.malwareFamily ?? 'None attributed'}
                  </span>
                </div>
              </div>

              {/* Tags & Source Feed */}
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Tag className="w-3.5 h-3.5 text-[#94A3B8]" aria-hidden="true" />
                {detail.indicator.tags.map((tag) => (
                  <span
                    key={tag}
                    className="px-2 py-0.5 rounded bg-[#0B1220] border border-[#263449] font-mono text-[11px] text-[#E6EDF7]"
                  >
                    {tag}
                  </span>
                ))}
              </div>

              {/* Preserved Multi-Source Evidence */}
              <div className="space-y-2 pt-2 border-t border-[#263449]">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-[#E6EDF7]">
                    Source Intelligence Assessments ({detail.indicator.sourceEvidence.length})
                  </h3>
                  <span className="text-[11px] text-[#94A3B8]">
                    Individual sources preserved (conflicting verdicts remain visible)
                  </span>
                </div>
                <div className="space-y-2">
                  {detail.indicator.sourceEvidence.map((src) => (
                    <div
                      key={src.id}
                      className="p-3 rounded bg-[#0B1220] border border-[#263449] space-y-1.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-medium text-[#E6EDF7]">
                            {src.sourceName}
                          </span>
                          <OriginLabel origin={src.origin} />
                          <span
                            className={`font-mono uppercase font-semibold ${
                              REPUTATION_TEXT_CLASSES[src.reputation]
                            }`}
                          >
                            {REPUTATION_LABELS[src.reputation]}
                          </span>
                        </div>
                        <span className="font-mono tabular-nums text-[11px] text-[#94A3B8]">
                          Score: {src.reputationScore === null ? 'N/A' : `${src.reputationScore}/100`}{' '}
                          · Conf: {src.confidence}%
                        </span>
                      </div>
                      <p className="text-[#94A3B8] leading-relaxed">{src.summary}</p>
                      <p className="font-mono text-[11px] text-[#94A3B8]/80">
                        Retrieved: {new Date(src.retrievedAt).toLocaleString()}
                      </p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Optional Per-Indicator External Provider Check */}
              <div className="space-y-2 pt-2 border-t border-[#263449]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-[#E6EDF7] flex items-center gap-1.5">
                    <Globe className="w-3.5 h-3.5 text-[#D946EF]" aria-hidden="true" />
                    <span>Optional External Adapter Enrichment</span>
                  </span>
                  <span className="text-[11px] text-[#94A3B8]">
                    Server-side only · Graceful fallback when API keys unset
                  </span>
                </div>
                <div className="flex flex-wrap gap-2">
                  {detail.providers.map((provider) => {
                    const supported = provider.supportedTypes.includes(
                      detail.indicator.type,
                    );
                    return (
                      <button
                        key={provider.providerId}
                        type="button"
                        disabled={!supported || providerChecking !== null}
                        onClick={() => void handleCheckProvider(provider.providerId)}
                        className={`px-2.5 py-1.5 rounded border text-xs font-medium transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed ${
                          provider.configured
                            ? 'bg-[#D946EF]/15 border-[#D946EF]/45 text-[#D946EF] hover:bg-[#D946EF]/25'
                            : 'bg-[#0B1220] border-[#263449] text-[#E6EDF7] hover:border-[#D946EF]/40'
                        }`}
                      >
                        {providerChecking === provider.providerId
                          ? `Checking ${provider.name}...`
                          : `Check ${provider.name}`}
                      </button>
                    );
                  })}
                </div>

                {providerCheckError && (
                  <p className="text-[#EF4444]">{providerCheckError}</p>
                )}

                {providerResult && (
                  <div className="p-3 rounded bg-[#0B1220] border border-[#D946EF]/40 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-[#E6EDF7]">
                          {providerResult.providerName}
                        </span>
                        <OriginLabel origin={providerResult.origin} />
                      </div>
                      <span className="font-mono text-[11px] text-[#94A3B8]">
                        {providerResult.errorCode ?? 'LIVE_RESULT'}
                      </span>
                    </div>
                    <p className="text-[#94A3B8]">{providerResult.summary}</p>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 2: CORRELATIONS & INCIDENT LINKING */}
          {activeTab === 'correlations' && (
            <div className="space-y-5">
              {/* Telemetry Scope */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="p-3 rounded bg-[#0B1220] border border-[#263449]">
                  <span className="text-[#94A3B8] block mb-1">Affected Hosts</span>
                  <span className="font-mono text-[#E6EDF7] break-all">
                    {detail.affectedHosts.length > 0
                      ? detail.affectedHosts.join(', ')
                      : 'None'}
                  </span>
                </div>
                <div className="p-3 rounded bg-[#0B1220] border border-[#263449]">
                  <span className="text-[#94A3B8] block mb-1">Observed Source IPs</span>
                  <span className="font-mono text-[#E6EDF7] break-all">
                    {detail.sourceIps.length > 0 ? detail.sourceIps.join(', ') : 'None'}
                  </span>
                </div>
                <div className="p-3 rounded bg-[#0B1220] border border-[#263449]">
                  <span className="text-[#94A3B8] block mb-1">Observed Dest IPs</span>
                  <span className="font-mono text-[#E6EDF7] break-all">
                    {detail.destinationIps.length > 0
                      ? detail.destinationIps.join(', ')
                      : 'None'}
                  </span>
                </div>
              </div>

              {/* Linked Incidents & Attach Form */}
              <div className="space-y-2.5">
                <h3 className="font-semibold text-[#E6EDF7]">
                  Linked Security Incidents ({detail.linkedIncidents.length})
                </h3>

                {detail.linkedIncidents.length === 0 ? (
                  <p className="text-[#94A3B8]">
                    This indicator is not yet linked to an active incident dossier.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {detail.linkedIncidents.map((inc) => (
                      <div
                        key={inc.id}
                        className="p-3 rounded bg-[#0B1220] border border-[#263449] flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                      >
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[#38BDF8] font-semibold">
                              {inc.id}
                            </span>
                            <SeverityIndicator severity={inc.severity} />
                            <span className="font-mono uppercase text-[#94A3B8]">
                              {inc.status}
                            </span>
                          </div>
                          <p className="text-[#E6EDF7] font-medium">{inc.title}</p>
                        </div>
                        {onNavigate && (
                          <button
                            type="button"
                            onClick={() =>
                              onNavigate('incident-investigation', { incidentId: inc.id })
                            }
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#111C2E] border border-[#263449] hover:border-[#38BDF8]/50 text-[#38BDF8] shrink-0 cursor-pointer"
                          >
                            <span>Open Incident</span>
                            <ArrowRight className="w-3 h-3" aria-hidden="true" />
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {detail.availableIncidentsToAttach.length > 0 && (
                  <form
                    onSubmit={handleAttachSubmit}
                    className="p-3 rounded bg-[#0B1220] border border-[#263449] flex flex-col sm:flex-row sm:items-center gap-2.5"
                  >
                    <label htmlFor="attach-ioc-incident" className="text-[#94A3B8] shrink-0">
                      Attach IOC as Evidence:
                    </label>
                    <select
                      id="attach-ioc-incident"
                      value={targetIncidentId}
                      onChange={(e) => setTargetIncidentId(e.target.value)}
                      className="flex-1 px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                    >
                      {detail.availableIncidentsToAttach.map((inc) => (
                        <option key={inc.id} value={inc.id}>
                          {inc.id} · {inc.title}
                        </option>
                      ))}
                    </select>
                    <button
                      type="submit"
                      disabled={mutating || !targetIncidentId}
                      className="px-3 py-1.5 rounded bg-[#38BDF8]/15 hover:bg-[#38BDF8]/25 border border-[#38BDF8]/40 text-[#38BDF8] font-medium cursor-pointer shrink-0 disabled:opacity-50"
                    >
                      Attach Evidence
                    </button>
                  </form>
                )}
              </div>

              {/* Related Detection Alerts */}
              <div className="space-y-2 pt-2 border-t border-[#263449]">
                <h3 className="font-semibold text-[#E6EDF7]">
                  Correlated Detection Alerts ({detail.relatedDetections.length})
                </h3>
                {detail.relatedDetections.length === 0 ? (
                  <p className="text-[#94A3B8]">
                    No detection alerts currently match this indicator.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {detail.relatedDetections.map((det) => (
                      <div
                        key={det.id}
                        className="p-3 rounded bg-[#0B1220] border border-[#263449] flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                      >
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[#A78BFA] font-semibold">
                              {det.id}
                            </span>
                            <SeverityIndicator severity={det.severity} />
                            <span className="font-mono text-[#94A3B8] tabular-nums">
                              Conf {det.confidence}%
                            </span>
                          </div>
                          <p className="text-[#E6EDF7] font-medium">{det.title}</p>
                          <p className="text-[#94A3B8]">
                            {det.ruleName} · {det.matchedEventCount} matched events
                          </p>
                        </div>
                        {onNavigate && (
                          <button
                            type="button"
                            onClick={() =>
                              onNavigate('threat-detection', { detectionId: det.id })
                            }
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#111C2E] border border-[#263449] hover:border-[#A78BFA]/50 text-[#A78BFA] shrink-0 cursor-pointer"
                          >
                            <span>Inspect Detection</span>
                            <ArrowRight className="w-3 h-3" aria-hidden="true" />
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Matching Security Events */}
              <div className="space-y-2 pt-2 border-t border-[#263449]">
                <h3 className="font-semibold text-[#E6EDF7]">
                  Matching Security Events ({detail.relatedEvents.length})
                </h3>
                {detail.relatedEvents.length === 0 ? (
                  <p className="text-[#94A3B8]">
                    No simulated telemetry events match this indicator directly.
                  </p>
                ) : (
                  <div className="divide-y divide-[#263449] rounded border border-[#263449] bg-[#0B1220]">
                    {detail.relatedEvents.map((evt) => (
                      <div key={evt.id} className="p-3 space-y-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[#E6EDF7]">{evt.id}</span>
                            <SeverityIndicator severity={evt.severity} />
                            <span className="text-[#E6EDF7] font-medium">
                              {evt.eventType}
                            </span>
                          </div>
                          <span className="font-mono text-[#94A3B8] tabular-nums">
                            {new Date(evt.timestamp).toLocaleString()}
                          </span>
                        </div>
                        <p className="text-[#94A3B8]">{evt.summary}</p>
                        <div className="font-mono text-[11px] text-[#94A3B8] flex flex-wrap gap-3">
                          <span>
                            {evt.sourceIp}:{evt.sourcePort} → {evt.destinationIp}:
                            {evt.destinationPort} ({evt.protocol})
                          </span>
                          <span>Host: {evt.host}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 3: TRIAGE, COMMENTS & HISTORY */}
          {activeTab === 'triage' && (
            <div className="space-y-5">
              {/* Analyst Classification Update Form */}
              <form
                onSubmit={handleUpdateSubmit}
                className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-3"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-[#E6EDF7]">
                    Update Classification, Score &amp; Tags
                  </span>
                  <span className="text-[11px] text-[#94A3B8]">
                    Original source evidence preserved
                  </span>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                  <div>
                    <label htmlFor="edit-ioc-reputation" className="block text-[#94A3B8] mb-1">
                      Reputation
                    </label>
                    <select
                      id="edit-ioc-reputation"
                      value={editReputation}
                      onChange={(e) => {
                        const rep = e.target.value as ThreatReputation;
                        setEditReputation(rep);
                        if (rep === 'unknown') setEditScore('');
                      }}
                      className={`w-full px-2 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-medium ${REPUTATION_TEXT_CLASSES[editReputation]}`}
                    >
                      {(['malicious', 'suspicious', 'clean', 'unknown'] as ThreatReputation[]).map(
                        (rep) => (
                          <option key={rep} value={rep}>
                            {REPUTATION_LABELS[rep]}
                          </option>
                        ),
                      )}
                    </select>
                  </div>

                  <div>
                    <label htmlFor="edit-ioc-score" className="block text-[#94A3B8] mb-1">
                      Rep Score
                    </label>
                    <input
                      id="edit-ioc-score"
                      type="number"
                      min={0}
                      max={100}
                      disabled={editReputation === 'unknown'}
                      value={editReputation === 'unknown' ? '' : editScore}
                      onChange={(e) => setEditScore(e.target.value)}
                      placeholder={editReputation === 'unknown' ? 'Unscored' : '0-100'}
                      className="w-full px-2 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-mono text-[#E6EDF7] disabled:opacity-50"
                    />
                  </div>

                  <div>
                    <label htmlFor="edit-ioc-severity" className="block text-[#94A3B8] mb-1">
                      Severity
                    </label>
                    <select
                      id="edit-ioc-severity"
                      value={editSeverity}
                      onChange={(e) => setEditSeverity(e.target.value as SeverityLevel)}
                      className={`w-full px-2 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-medium ${SEVERITY_TEXT_CLASSES[editSeverity]}`}
                    >
                      {(['critical', 'high', 'medium', 'low', 'info'] as SeverityLevel[]).map(
                        (sev) => (
                          <option key={sev} value={sev}>
                            {sev.charAt(0).toUpperCase() + sev.slice(1)}
                          </option>
                        ),
                      )}
                    </select>
                  </div>

                  <div>
                    <label htmlFor="edit-ioc-confidence" className="block text-[#94A3B8] mb-1">
                      Confidence %
                    </label>
                    <input
                      id="edit-ioc-confidence"
                      type="number"
                      min={5}
                      max={100}
                      value={editConfidence}
                      onChange={(e) => setEditConfidence(Number(e.target.value))}
                      className="w-full px-2 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-mono text-[#E6EDF7]"
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="edit-ioc-tags" className="block text-[#94A3B8] mb-1">
                    Tags (comma-separated)
                  </label>
                  <input
                    id="edit-ioc-tags"
                    type="text"
                    value={editTags}
                    onChange={(e) => setEditTags(e.target.value)}
                    className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-mono text-[#E6EDF7]"
                  />
                </div>

                <div>
                  <label htmlFor="edit-ioc-rationale" className="block text-[#94A3B8] mb-1">
                    Analyst Rationale (required for audit log)
                  </label>
                  <textarea
                    id="edit-ioc-rationale"
                    required
                    minLength={4}
                    rows={2}
                    value={editRationale}
                    onChange={(e) => setEditRationale(e.target.value)}
                    placeholder="Document verified telemetry or corroborating evidence supporting this classification change..."
                    className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                  />
                </div>

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={mutating || editRationale.trim().length < 4}
                    className="px-3.5 py-1.5 rounded bg-[#A78BFA]/15 hover:bg-[#A78BFA]/25 border border-[#A78BFA]/45 text-[#A78BFA] font-medium cursor-pointer disabled:opacity-50"
                  >
                    Save Classification
                  </button>
                </div>
              </form>

              {/* Analyst Comments */}
              <form
                onSubmit={handleCommentSubmit}
                className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-2.5"
              >
                <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
                  <MessageSquarePlus className="w-4 h-4 text-[#06B6D4]" aria-hidden="true" />
                  <span>Add Analyst Comment</span>
                </div>
                <textarea
                  required
                  minLength={3}
                  rows={2}
                  value={commentDraft}
                  onChange={(e) => setCommentDraft(e.target.value)}
                  placeholder="Record triage observation, false-positive check, or enrichment context..."
                  className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                />
                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={mutating || commentDraft.trim().length < 3}
                    className="px-3.5 py-1.5 rounded bg-[#06B6D4]/15 hover:bg-[#06B6D4]/25 border border-[#06B6D4]/45 text-[#06B6D4] font-medium cursor-pointer disabled:opacity-50"
                  >
                    Post Comment
                  </button>
                </div>
              </form>

              {detail.indicator.comments.length > 0 && (
                <div className="space-y-2">
                  <h3 className="font-semibold text-[#E6EDF7]">
                    Analyst Comments ({detail.indicator.comments.length})
                  </h3>
                  {detail.indicator.comments.map((cmt) => (
                    <div
                      key={cmt.id}
                      className="p-3 rounded bg-[#0B1220] border border-[#263449] space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2 text-[#94A3B8]">
                        <span className="text-[#E6EDF7] font-medium">{cmt.authorName}</span>
                        <span className="font-mono tabular-nums">
                          {new Date(cmt.createdAt).toLocaleString()}
                        </span>
                      </div>
                      <p className="text-[#E6EDF7]/90 leading-relaxed">{cmt.comment}</p>
                    </div>
                  ))}
                </div>
              )}

              {/* Indicator History Log */}
              <div className="space-y-2.5 pt-2 border-t border-[#263449]">
                <h3 className="font-semibold text-[#E6EDF7]">
                  Indicator History ({detail.indicator.history.length})
                </h3>
                <div className="space-y-2.5">
                  {detail.indicator.history.map((entry) => (
                    <div key={entry.id} className="flex items-start gap-2.5">
                      <Clock
                        className="w-3.5 h-3.5 text-[#D946EF] mt-0.5 shrink-0"
                        aria-hidden="true"
                      />
                      <div>
                        <div className="flex flex-wrap items-center gap-2 text-[#94A3B8]">
                          <span className="font-mono tabular-nums">
                            {new Date(entry.timestamp).toLocaleString()}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="text-[#E6EDF7] font-medium">{entry.actorName}</span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono text-[#D946EF]">{entry.actionType}</span>
                        </div>
                        <p className="text-[#94A3B8] mt-0.5 leading-relaxed">
                          {entry.summary}
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Audit Logs */}
              <div className="space-y-2 pt-2 border-t border-[#263449]">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-[#E6EDF7]">
                    Audit Trail ({detail.relatedAuditLogs.length})
                  </h3>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => onNavigate('audit-reporting')}
                      className="inline-flex items-center gap-1 text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer"
                    >
                      <span>Open Audit &amp; Reporting</span>
                      <ArrowRight className="w-3 h-3" aria-hidden="true" />
                    </button>
                  )}
                </div>
                {detail.relatedAuditLogs.length === 0 ? (
                  <p className="text-[#94A3B8]">
                    Mutations made to this IOC will appear in the audit trail.
                  </p>
                ) : (
                  <div className="divide-y divide-[#263449] rounded border border-[#263449] bg-[#0B1220]">
                    {detail.relatedAuditLogs.map((log) => (
                      <div key={log.id} className="p-2.5 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[#E6EDF7]">{log.action}</span>
                          <OutcomeIndicator outcome={log.outcome} />
                        </div>
                        <p className="text-[#94A3B8]">{log.details}</p>
                        <p className="font-mono text-[11px] text-[#94A3B8]">
                          {log.actorName} · {new Date(log.timestamp).toLocaleString()}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </ContentPanel>
  );
}
