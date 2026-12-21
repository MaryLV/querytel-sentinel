import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Link2,
  PlusCircle,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import {
  DETECTION_CATEGORY_LABELS,
  DETECTION_STATUS_CLASSES,
  DETECTION_STATUS_LABELS,
  DISPOSITION_TEXT_CLASSES,
} from '../../config/theme';
import type {
  CreateIncidentFromDetectionRequest,
  DetectionAlertStatus,
  DetectionDetailPayload,
  SeverityLevel,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { HistoricalDatasetBanner } from '../ui/HistoricalDatasetBanner';
import { ErrorState, LoadingState } from '../ui/StateViews';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';
import {
  formatEventDestination,
  formatEventSource,
  formatFullUtcTimestamp,
} from './detectionFormatters';

interface DetectionDetailPanelProps {
  detail: DetectionDetailPayload | null;
  loading: boolean;
  error: string | null;
  mutating: boolean;
  actionFeedback: string | null;
  actionError: string | null;
  onClose: () => void;
  onRetry: () => void;
  onUpdateStatus: (status: DetectionAlertStatus) => Promise<void>;
  onCreateIncident: (payload: CreateIncidentFromDetectionRequest) => Promise<void>;
  onLinkIncident: (incidentId: string) => Promise<void>;
  onOpenIncident: (incidentId: string) => void;
  onOpenIndicator?: (indicatorId: string) => void;
}

const TRIAGE_STATUSES: DetectionAlertStatus[] = [
  'open',
  'acknowledged',
  'investigating',
  'resolved',
];

export function DetectionDetailPanel({
  detail,
  loading,
  error,
  mutating,
  actionFeedback,
  actionError,
  onClose,
  onRetry,
  onUpdateStatus,
  onCreateIncident,
  onLinkIncident,
  onOpenIncident,
  onOpenIndicator,
}: DetectionDetailPanelProps) {
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [title, setTitle] = useState('');
  const [severity, setSeverity] = useState<SeverityLevel>('high');
  const [assignedAnalystId, setAssignedAnalystId] = useState('');
  const [description, setDescription] = useState('');
  const [selectedExistingIncidentId, setSelectedExistingIncidentId] = useState('');

  useEffect(() => {
    if (detail) {
      setTitle(detail.detection.title);
      setSeverity(detail.detection.severity);
      setAssignedAnalystId(detail.analysts[0]?.id ?? '');
      setDescription(detail.detection.explanation);
      setShowCreateForm(false);
      const firstOther = detail.availableIncidents.find(
        (inc) => inc.id !== detail.detection.linkedIncidentId,
      );
      setSelectedExistingIncidentId(
        firstOther?.id ?? detail.availableIncidents[0]?.id ?? '',
      );
    }
  }, [detail?.detection.id]);

  const datasetMeta = detail?.detection.datasetMeta;
  const isPublicDataset = Boolean(
    detail &&
      (detail.detection.origin === 'PUBLIC_DATASET' || datasetMeta?.isHistorical),
  );

  return (
    <ContentPanel
      title={
        detail
          ? `Detection Inspection · ${detail.detection.id}`
          : 'Detection Inspection'
      }
      description={
        detail
          ? `${detail.rule.id} — ${detail.rule.name}`
          : 'Loading correlated rule evaluation, matched events, and incident linkage.'
      }
      actions={
        <button
          type="button"
          onClick={onClose}
          aria-label="Close detection inspection"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#94A3B8] hover:text-[#E6EDF7] bg-[#0B1220] border border-[#263449] rounded-md cursor-pointer"
        >
          <X className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Close</span>
        </button>
      }
    >
      {loading && <LoadingState rows={6} label="Inspecting detection evidence..." />}

      {!loading && error && <ErrorState message={error} onRetry={onRetry} />}

      {!loading && !error && detail && (
        <div className="space-y-6">
          {isPublicDataset && (
            <HistoricalDatasetBanner
              compact
              detail="This detection was generated from imported historical public dataset records and does not represent a live security incident or active infrastructure telemetry."
            />
          )}

          {actionFeedback && (
            <div className="px-4 py-3 rounded-md bg-[#22C55E]/10 border border-[#22C55E]/35 flex flex-wrap items-center justify-between gap-3 text-xs text-[#E6EDF7]">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0" aria-hidden="true" />
                <span>{actionFeedback}</span>
              </div>
              {detail.linkedIncident && (
                <button
                  type="button"
                  onClick={() => onOpenIncident(detail.linkedIncident!.id)}
                  className="inline-flex items-center gap-1.5 font-medium text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer"
                >
                  <span>Open {detail.linkedIncident.id}</span>
                  <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              )}
            </div>
          )}

          {actionError && (
            <div className="px-4 py-3 rounded-md bg-[#EF4444]/10 border border-[#EF4444]/35 flex items-center gap-2 text-xs text-[#EF4444]">
              <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{actionError}</span>
            </div>
          )}

          {/* Detection Summary & Triage Controls */}
          <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4 pb-5 border-b border-[#263449]">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <SeverityIndicator severity={detail.detection.severity} />
                <span className="text-[#263449]" aria-hidden="true">·</span>
                <span className="font-mono tabular-nums text-[#E6EDF7] font-semibold">
                  Confidence: {detail.detection.confidence}%
                </span>
                <span className="text-[#263449]" aria-hidden="true">·</span>
                <span className="text-[#E6EDF7]">
                  {DETECTION_CATEGORY_LABELS[detail.detection.detectionCategory]}
                </span>
                <span className="text-[#263449]" aria-hidden="true">·</span>
                <span className="font-mono text-[#A78BFA]">
                  MITRE {detail.detection.mitreTechnique}
                </span>
                <span className="text-[#263449]" aria-hidden="true">·</span>
                <OriginLabel origin={detail.detection.origin} showFullLabel={isPublicDataset} />
              </div>

              <h3 className="text-base font-semibold text-[#E6EDF7]">
                {detail.detection.title}
              </h3>

              <p className="text-xs text-[#94A3B8] font-mono tabular-nums">
                Detected at {formatFullUtcTimestamp(detail.detection.detectedAt)} · Window:{' '}
                {formatFullUtcTimestamp(detail.detection.firstEventAt)} →{' '}
                {formatFullUtcTimestamp(detail.detection.lastEventAt)} · Affected:{' '}
                {detail.detection.affectedHosts.join(', ')}
              </p>
            </div>

            <div className="flex flex-col items-start lg:items-end gap-2 shrink-0">
              <div className="text-[11px] text-[#94A3B8]">
                Triage Status:{' '}
                <span className={`font-semibold ${DETECTION_STATUS_CLASSES[detail.detection.status]}`}>
                  {DETECTION_STATUS_LABELS[detail.detection.status]}
                </span>
              </div>
              <div
                role="group"
                aria-label="Update detection triage status"
                className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
              >
                {TRIAGE_STATUSES.map((statusOption) => (
                  <button
                    key={statusOption}
                    type="button"
                    disabled={mutating || detail.detection.status === statusOption}
                    onClick={() => onUpdateStatus(statusOption)}
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer disabled:cursor-default ${
                      detail.detection.status === statusOption
                        ? 'bg-[#38BDF8]/15 text-[#38BDF8]'
                        : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                    }`}
                  >
                    {DETECTION_STATUS_LABELS[statusOption]}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Explainable Rule Breakdown + Incident Escalation */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 space-y-5">
              {datasetMeta && (
                <div className="p-4 rounded-lg bg-[#0B1220] border border-[#F59E0B]/35 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-[#F59E0B]">
                      Historical Dataset Provenance
                    </h4>
                    <span className="text-[11px] font-medium text-[#F59E0B]">
                      Historical (Not Live)
                    </span>
                  </div>

                  <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
                    <div>
                      <dt className="text-[11px] text-[#94A3B8]">Dataset(s)</dt>
                      <dd className="text-[#E6EDF7] mt-0.5">
                        {datasetMeta.datasetNames.length > 0
                          ? datasetMeta.datasetNames.join(', ')
                          : '—'}
                      </dd>
                      {datasetMeta.datasetIds.length > 0 && (
                        <dd className="font-mono text-[11px] text-[#94A3B8]">
                          {datasetMeta.datasetIds.join(', ')}
                        </dd>
                      )}
                    </div>

                    <div>
                      <dt className="text-[11px] text-[#94A3B8]">Import Batch ID(s)</dt>
                      <dd className="font-mono text-[11px] text-[#E6EDF7] mt-0.5 break-all">
                        {datasetMeta.importIds.length > 0
                          ? datasetMeta.importIds.join(', ')
                          : '—'}
                      </dd>
                    </div>

                    <div>
                      <dt className="text-[11px] text-[#94A3B8]">Timestamp Year Provenance</dt>
                      <dd
                        className={`mt-0.5 font-medium ${
                          datasetMeta.timestampYearInferred
                            ? 'text-[#F59E0B]'
                            : 'text-[#E6EDF7]'
                        }`}
                      >
                        {datasetMeta.timestampYearInferred
                          ? 'Year inferred (placeholder year used — source log lacked a year)'
                          : 'Explicit year present in source logs'}
                      </dd>
                    </div>

                    <div>
                      <dt className="text-[11px] text-[#94A3B8]">Observed Usernames</dt>
                      <dd className="font-mono text-[11px] text-[#E6EDF7] mt-0.5 break-words">
                        {datasetMeta.actorUsernames.length > 0
                          ? datasetMeta.actorUsernames.join(', ')
                          : 'None recorded'}
                      </dd>
                    </div>

                    {datasetMeta.originalTimestampsSample.length > 0 && (
                      <div className="sm:col-span-2">
                        <dt className="text-[11px] text-[#94A3B8]">
                          Original Source Timestamps (Sample)
                        </dt>
                        <dd className="font-mono text-[11px] text-[#E6EDF7]/90 mt-0.5 break-words">
                          {datasetMeta.originalTimestampsSample.join(' · ')}
                        </dd>
                      </div>
                    )}

                    {(typeof datasetMeta.failedAttemptCount === 'number' ||
                      typeof datasetMeta.distinctInvalidUsernameCount === 'number' ||
                      typeof datasetMeta.windowMinutes === 'number' ||
                      (datasetMeta.relatedSuccessfulEventIds &&
                        datasetMeta.relatedSuccessfulEventIds.length > 0)) && (
                      <div className="sm:col-span-2 pt-2 border-t border-[#263449] flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-[#E6EDF7] tabular-nums">
                        {typeof datasetMeta.failedAttemptCount === 'number' && (
                          <span>Failed attempts: {datasetMeta.failedAttemptCount}</span>
                        )}
                        {typeof datasetMeta.distinctInvalidUsernameCount === 'number' && (
                          <span>
                            Distinct invalid usernames:{' '}
                            {datasetMeta.distinctInvalidUsernameCount}
                          </span>
                        )}
                        {typeof datasetMeta.windowMinutes === 'number' && (
                          <span>Window: {datasetMeta.windowMinutes} min</span>
                        )}
                        {datasetMeta.relatedSuccessfulEventIds &&
                          datasetMeta.relatedSuccessfulEventIds.length > 0 && (
                            <span>
                              Correlated accepted logins:{' '}
                              {datasetMeta.relatedSuccessfulEventIds.length}
                            </span>
                          )}
                      </div>
                    )}
                  </dl>

                  {datasetMeta.uncertaintyNote && (
                    <p className="text-[11px] text-[#F59E0B] bg-[#F59E0B]/10 border border-[#F59E0B]/30 rounded px-3 py-2 leading-relaxed">
                      <span className="font-semibold">Timestamp / Attribution Note:</span>{' '}
                      {datasetMeta.uncertaintyNote}
                    </p>
                  )}
                </div>
              )}

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8] mb-1.5">
                  Why This Detection Triggered
                </h4>
                <p className="text-sm text-[#E6EDF7] leading-relaxed">
                  {detail.detection.explanation}
                </p>
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8] mb-2">
                  Triggered Rule Conditions ({detail.rule.id})
                </h4>
                <ul className="space-y-1.5 text-xs font-mono text-[#E6EDF7] bg-[#0B1220] border border-[#263449] rounded-md p-3.5">
                  {detail.detection.conditions.map((cond, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="text-[#38BDF8]">0{idx + 1}.</span>
                      <span>{cond}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8] mb-1.5">
                  Recommended Analyst Response
                </h4>
                <p className="text-xs text-[#E6EDF7]/90 leading-relaxed bg-[#0B1220]/70 border border-[#263449] rounded-md p-3.5">
                  {detail.detection.recommendedAction}
                </p>
              </div>
            </div>

            {/* Incident Escalation & IOC Correlation */}
            <div className="lg:col-span-5 space-y-5">
              <div className="p-4 rounded-lg bg-[#0B1220] border border-[#263449] space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8]">
                    Incident Linkage &amp; Escalation
                  </h4>
                  <ShieldCheck className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
                </div>

                {isPublicDataset && (
                  <p className="text-[11px] text-[#F59E0B] bg-[#F59E0B]/10 border border-[#F59E0B]/30 rounded px-2.5 py-2 leading-relaxed">
                    Historical public dataset escalation creates an advisory review dossier
                    only. It does not represent live containment or active host response.
                  </p>
                )}

                {detail.linkedIncident ? (
                  <div className="space-y-3">
                    <div className="p-3 rounded-md bg-[#111C2E] border border-[#263449] space-y-1.5">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-mono text-[#38BDF8] font-semibold">
                          {detail.linkedIncident.id}
                        </span>
                        <SeverityIndicator severity={detail.linkedIncident.severity} />
                      </div>
                      <p className="text-xs font-medium text-[#E6EDF7]">
                        {detail.linkedIncident.title}
                      </p>
                      <p className="text-[11px] font-mono text-[#94A3B8] tabular-nums">
                        Status: {detail.linkedIncident.status} · Risk:{' '}
                        {detail.linkedIncident.riskScore}/100
                      </p>
                      <button
                        type="button"
                        onClick={() => onOpenIncident(detail.linkedIncident!.id)}
                        className="mt-2 w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-[#0B1220] bg-[#38BDF8] hover:bg-[#38BDF8]/90 rounded-md transition-colors cursor-pointer"
                      >
                        <span>Open in Incident Investigation</span>
                        <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </div>
                    <p className="text-[11px] text-[#94A3B8] leading-relaxed">
                      Duplicate incident creation is blocked because this detection is already
                      correlated with {detail.linkedIncident.id}. You may explicitly reassign it
                      to another existing incident below.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {!showCreateForm ? (
                      <button
                        type="button"
                        disabled={mutating}
                        onClick={() => setShowCreateForm(true)}
                        className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-[#0B1220] bg-[#38BDF8] hover:bg-[#38BDF8]/90 rounded-md transition-colors cursor-pointer disabled:opacity-60"
                      >
                        <PlusCircle className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Create Incident from Detection</span>
                      </button>
                    ) : (
                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          void onCreateIncident({
                            title,
                            severity,
                            assignedAnalystId,
                            description,
                          });
                        }}
                        className="space-y-2.5 p-3 rounded-md bg-[#111C2E] border border-[#263449]"
                      >
                        <div>
                          <label className="block text-[11px] text-[#94A3B8] mb-1">
                            Incident Title
                          </label>
                          <input
                            type="text"
                            required
                            value={title}
                            onChange={(e) => setTitle(e.target.value)}
                            className="w-full px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
                          />
                        </div>
                        <div className="grid grid-cols-2 gap-2">
                          <div>
                            <label className="block text-[11px] text-[#94A3B8] mb-1">
                              Severity
                            </label>
                            <select
                              value={severity}
                              onChange={(e) => setSeverity(e.target.value as SeverityLevel)}
                              className="w-full px-2 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-xs text-[#E6EDF7]"
                            >
                              <option value="critical">Critical</option>
                              <option value="high">High</option>
                              <option value="medium">Medium</option>
                              <option value="low">Low</option>
                            </select>
                          </div>
                          <div>
                            <label className="block text-[11px] text-[#94A3B8] mb-1">
                              Assign Responder
                            </label>
                            <select
                              value={assignedAnalystId}
                              onChange={(e) => setAssignedAnalystId(e.target.value)}
                              className="w-full px-2 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-xs text-[#E6EDF7]"
                            >
                              {detail.analysts.map((analyst) => (
                                <option key={analyst.id} value={analyst.id}>
                                  {analyst.name}
                                </option>
                              ))}
                            </select>
                          </div>
                        </div>
                        <div>
                          <label className="block text-[11px] text-[#94A3B8] mb-1">
                            Escalation Summary
                          </label>
                          <textarea
                            rows={2}
                            value={description}
                            onChange={(e) => setDescription(e.target.value)}
                            className="w-full px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
                          />
                        </div>
                        <div className="flex items-center justify-end gap-2 pt-1">
                          <button
                            type="button"
                            onClick={() => setShowCreateForm(false)}
                            className="px-2.5 py-1.5 text-xs text-[#94A3B8] hover:text-[#E6EDF7] cursor-pointer"
                          >
                            Cancel
                          </button>
                          <button
                            type="submit"
                            disabled={mutating}
                            className="px-3 py-1.5 text-xs font-medium text-[#0B1220] bg-[#22C55E] hover:bg-[#22C55E]/90 rounded cursor-pointer disabled:opacity-60"
                          >
                            {mutating ? 'Creating...' : 'Confirm & Escalate'}
                          </button>
                        </div>
                      </form>
                    )}
                  </div>
                )}

                {detail.availableIncidents.length > 0 && (
                  <div className="pt-2 border-t border-[#263449] space-y-2">
                    <label className="block text-[11px] text-[#94A3B8]">
                      Link to Existing Incident
                    </label>
                    <div className="flex items-center gap-2">
                      <select
                        aria-label="Select existing incident to link"
                        value={selectedExistingIncidentId}
                        onChange={(e) => setSelectedExistingIncidentId(e.target.value)}
                        className="flex-1 min-w-0 px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-xs text-[#E6EDF7]"
                      >
                        {detail.availableIncidents.map((inc) => (
                          <option key={inc.id} value={inc.id}>
                            {inc.id} — {inc.title}
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        disabled={
                          mutating ||
                          !selectedExistingIncidentId ||
                          selectedExistingIncidentId === detail.detection.linkedIncidentId
                        }
                        onClick={() => onLinkIncident(selectedExistingIncidentId)}
                        className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#111C2E] hover:bg-[#19263D] border border-[#263449] rounded cursor-pointer disabled:opacity-50 shrink-0"
                      >
                        <Link2 className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
                        <span>Link</span>
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* Related IOCs */}
              <div className="p-4 rounded-lg bg-[#0B1220] border border-[#263449] space-y-2.5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8]">
                  Related Threat Indicators ({detail.relatedIndicators.length})
                </h4>
                {detail.relatedIndicators.length === 0 ? (
                  <p className="text-xs text-[#94A3B8]">
                    No active threat indicator entries matched this detection cluster directly.
                  </p>
                ) : (
                  <div className="divide-y divide-[#263449]">
                    {detail.relatedIndicators.map((ioc) => (
                      <div key={ioc.id} className="py-2 first:pt-0 last:pb-0 text-xs space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[#D946EF] font-medium">
                            {ioc.id} · {ioc.type.toUpperCase()}
                          </span>
                          <span className="font-mono tabular-nums text-[#94A3B8]">
                            {ioc.confidence}% conf
                          </span>
                        </div>
                        <div className="font-mono text-[#E6EDF7] break-all">{ioc.value}</div>
                        <div className="flex items-center justify-between gap-2 text-[11px] text-[#94A3B8]">
                          <span>
                            {ioc.threatActor ?? 'Unattributed'} ·{' '}
                            {ioc.malwareFamily ?? ioc.reputation}
                          </span>
                          {onOpenIndicator && (
                            <button
                              type="button"
                              onClick={() => onOpenIndicator(ioc.id)}
                              className="inline-flex items-center gap-1 text-[#D946EF] hover:text-[#E6EDF7] cursor-pointer"
                            >
                              <span>Inspect IOC</span>
                              <ArrowRight className="w-3 h-3" aria-hidden="true" />
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Chronological Timeline of Associated Activity */}
          <div className="pt-4 border-t border-[#263449]">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8] mb-3">
              Timeline of Associated Security Activity ({detail.relatedEvents.length} events)
            </h4>
            <div className="space-y-3">
              {detail.relatedEvents.map((evt) => {
                const evtMeta = evt.datasetMeta;
                const evtHistorical =
                  evt.origin === 'PUBLIC_DATASET' || Boolean(evtMeta?.isHistorical);
                return (
                  <div
                    key={evt.id}
                    className="flex items-start gap-3 text-xs bg-[#0B1220]/50 border border-[#263449] rounded-md p-3"
                  >
                    <Clock
                      className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${
                        evtHistorical ? 'text-[#F59E0B]' : 'text-[#38BDF8]'
                      }`}
                      aria-hidden="true"
                    />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums">
                          <span className="text-[#E6EDF7] font-semibold">{evt.id}</span>
                          <span className="text-[#94A3B8]">
                            {formatFullUtcTimestamp(evt.timestamp)}
                          </span>
                          <span className="text-[#A78BFA]">{evt.mitreTechnique}</span>
                          <OriginLabel origin={evt.origin} />
                        </div>
                        {evt.disposition && (
                          <span
                            className={`font-mono uppercase text-[11px] font-semibold ${
                              DISPOSITION_TEXT_CLASSES[evt.disposition]
                            }`}
                          >
                            {evt.disposition}
                          </span>
                        )}
                      </div>

                      <p className="font-medium text-[#E6EDF7]">{evt.eventType}</p>
                      <p className="text-[#94A3B8]">{evt.summary}</p>

                      <div className="font-mono text-[11px] text-[#94A3B8] tabular-nums break-words">
                        {formatEventSource(evt)} → {formatEventDestination(evt)} ({evt.protocol}) ·
                        Host: {evt.host} · Sensor: {evt.sensorId}
                        {evt.actorUsername ? ` · User: ${evt.actorUsername}` : ''}
                        {evt.authOutcome ? ` · Auth: ${evt.authOutcome}` : ''}
                      </div>

                      {evtMeta && (
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[11px] text-[#94A3B8] pt-0.5">
                          <span className="text-[#E6EDF7]">Dataset: {evtMeta.datasetId}</span>
                          <span>Import: {evtMeta.importId}</span>
                          <span>Source: {evtMeta.sourceIdentifier}</span>
                          {typeof evtMeta.sourceLineNumber === 'number' && (
                            <span>Line #{evtMeta.sourceLineNumber}</span>
                          )}
                          {evtMeta.originalTimestampRaw && (
                            <span>Raw time: {evtMeta.originalTimestampRaw}</span>
                          )}
                          {evtMeta.timestampYearInferred && (
                            <span
                              title={evtMeta.timestampNote}
                              className="font-sans font-medium text-[#F59E0B]"
                            >
                              Year inferred (placeholder)
                            </span>
                          )}
                        </div>
                      )}

                      <div className="font-mono text-[11px] text-[#E6EDF7]/80 break-all pt-0.5">
                        {evtMeta?.rawLogExcerpt || evt.rawPayloadSummary}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </ContentPanel>
  );
}
