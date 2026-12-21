import { Plus, RefreshCw, RotateCcw, Search, X } from 'lucide-react';
import { useState } from 'react';
import {
  INCIDENT_CATEGORY_LABELS,
  INCIDENT_PRIORITY_CLASSES,
  INCIDENT_PRIORITY_LABELS,
  INCIDENT_STATUS_LABELS,
  INCIDENT_STATUS_TEXT_CLASSES,
} from '../../config/theme';
import type {
  Analyst,
  CreateIncidentRequest,
  DataOrigin,
  DetectionAlert,
  Incident,
  IncidentCategory,
  IncidentPriority,
  IncidentStatus,
  SeverityLevel,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';

export interface IncidentFiltersState {
  severity: string;
  status: string;
  assignedAnalystId: string;
  category: string;
  timeRange: string;
  search: string;
  sortBy: string;
  sortOrder: 'asc' | 'desc';
}

interface IncidentQueuePanelProps {
  incidents: Incident[];
  analysts: Analyst[];
  availableDetections: DetectionAlert[];
  filters: IncidentFiltersState;
  originScope?: DataOrigin | 'all';
  isPublicDatasetScoped?: boolean;
  hasProvenanceFilter?: boolean;
  selectedIncidentId: string | null;
  refreshing: boolean;
  creating: boolean;
  createError: string | null;
  onUpdateFilter: <K extends keyof IncidentFiltersState>(
    key: K,
    value: IncidentFiltersState[K],
  ) => void;
  onResetFilters: () => void;
  onResetAllFilters?: () => void;
  onRefresh: () => void;
  onSelectIncident: (incidentId: string) => void;
  onCreateIncident: (payload: CreateIncidentRequest) => Promise<boolean>;
}

const ALL_STATUSES: IncidentStatus[] = [
  'new',
  'open',
  'investigating',
  'containment',
  'eradication',
  'recovery',
  'resolved',
  'closed',
];

const ALL_CATEGORIES: IncidentCategory[] = [
  'intrusion_lateral_movement',
  'data_exfiltration',
  'credential_attack',
  'malware_execution',
  'reconnaissance_scanning',
  'policy_anomaly',
  'multi_stage_attack',
];

export function IncidentQueuePanel({
  incidents,
  analysts,
  availableDetections,
  filters,
  originScope = 'all',
  isPublicDatasetScoped = false,
  hasProvenanceFilter = false,
  selectedIncidentId,
  refreshing,
  creating,
  createError,
  onUpdateFilter,
  onResetFilters,
  onResetAllFilters,
  onRefresh,
  onSelectIncident,
  onCreateIncident,
}: IncidentQueuePanelProps) {
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [sourceDetectionId, setSourceDetectionId] = useState('');
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState<SeverityLevel>('high');
  const [priority, setPriority] = useState<IncidentPriority>('p2');
  const [category, setCategory] = useState<IncidentCategory>('intrusion_lateral_movement');
  const [assignedAnalystId, setAssignedAnalystId] = useState<string>('');
  const [affectedAssetsInput, setAffectedAssetsInput] = useState('');
  const [affectedAccountsInput, setAffectedAccountsInput] = useState('');

  const selectedSeedDetection = availableDetections.find(
    (d) => d.id === sourceDetectionId,
  );
  const isEscalatingPublicDataset = Boolean(
    selectedSeedDetection &&
      (selectedSeedDetection.origin === 'PUBLIC_DATASET' ||
        selectedSeedDetection.datasetMeta?.isHistorical),
  );

  const handleSelectSeedDetection = (detectionId: string) => {
    setSourceDetectionId(detectionId);
    const match = availableDetections.find((d) => d.id === detectionId);
    if (match) {
      setTitle(match.title);
      setDescription(match.explanation);
      setSeverity(match.severity);
      setPriority(
        match.severity === 'critical'
          ? 'p1'
          : match.severity === 'high'
            ? 'p2'
            : match.severity === 'medium'
              ? 'p3'
              : 'p4',
      );
      setAffectedAssetsInput(match.affectedHosts.join(', '));
    }
  };

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const assets = affectedAssetsInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const accounts = affectedAccountsInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const ok = await onCreateIncident({
      title: title.trim(),
      description: description.trim(),
      severity,
      priority,
      category,
      assignedAnalystId: assignedAnalystId || undefined,
      sourceDetectionId: sourceDetectionId || undefined,
      affectedAssets: assets.length > 0 ? assets : undefined,
      affectedAccounts: accounts.length > 0 ? accounts : undefined,
    });

    if (ok) {
      setShowCreateForm(false);
      setSourceDetectionId('');
      setTitle('');
      setDescription('');
      setAffectedAssetsInput('');
      setAffectedAccountsInput('');
    }
  };

  const hasActiveFilters =
    filters.severity !== 'all' ||
    filters.status !== 'all' ||
    filters.assignedAnalystId !== 'all' ||
    filters.category !== 'all' ||
    filters.timeRange !== 'all' ||
    filters.search.trim().length > 0;

  const panelTitle = isPublicDatasetScoped
    ? 'Historical Dataset Incident Queue'
    : originScope === 'SIMULATED'
      ? 'Simulated Incident Triage Queue'
      : 'Incident Triage Queue';

  const panelDescription = isPublicDatasetScoped
    ? 'Advisory research dossiers derived from imported historical public dataset records. Not live monitoring.'
    : originScope === 'SIMULATED'
      ? 'Filter, create, and select simulated incidents to inspect their investigation dossiers.'
      : 'Filter, create, and select simulated and historical public dataset incidents to inspect their dossiers.';

  return (
    <ContentPanel
      className="lg:col-span-5"
      title={panelTitle}
      description={panelDescription}
      actions={
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onRefresh}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer disabled:opacity-50"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${isPublicDatasetScoped ? 'text-[#F59E0B]' : 'text-[#38BDF8]'} ${
                refreshing ? 'animate-spin' : ''
              }`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => setShowCreateForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#38BDF8]/15 hover:bg-[#38BDF8]/25 border border-[#38BDF8]/40 rounded-md transition-colors cursor-pointer"
          >
            {showCreateForm ? (
              <>
                <X className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
                <span>Cancel</span>
              </>
            ) : (
              <>
                <Plus className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
                <span>New Incident</span>
              </>
            )}
          </button>
        </div>
      }
      noPadding
    >
      {showCreateForm && (
        <form
          onSubmit={handleCreateSubmit}
          className="p-4 border-b border-[#263449] bg-[#0B1220]/80 space-y-3 text-xs"
        >
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-semibold text-[#E6EDF7]">
              {isEscalatingPublicDataset
                ? 'Create Historical Dataset Review Dossier'
                : 'Create Simulated Incident Record'}
            </h3>
            <OriginLabel
              origin={isEscalatingPublicDataset ? 'PUBLIC_DATASET' : 'SIMULATED'}
            />
          </div>

          {isEscalatingPublicDataset && (
            <p className="p-2.5 rounded bg-[#F59E0B]/10 border border-[#F59E0B]/30 text-[11px] text-[#F59E0B] leading-relaxed">
              Escalating a historical public dataset detection creates an advisory-only
              research dossier. It does not represent a live security incident.
            </p>
          )}

          {createError && (
            <div className="p-2.5 rounded bg-[#EF4444]/10 border border-[#EF4444]/35 text-[#EF4444]">
              {createError}
            </div>
          )}

          {availableDetections.length > 0 && (
            <div>
              <label
                htmlFor="create-incident-detection"
                className="block text-[#94A3B8] mb-1"
              >
                Optional: Escalate Unlinked Detection Alert
              </label>
              <select
                id="create-incident-detection"
                value={sourceDetectionId}
                onChange={(e) => handleSelectSeedDetection(e.target.value)}
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
              >
                <option value="">Manual incident (no detection pre-link)</option>
                {availableDetections.map((det) => (
                  <option key={det.id} value={det.id}>
                    {det.id} · [{det.origin}] [{det.severity.toUpperCase()}] {det.title}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div>
            <label htmlFor="create-incident-title" className="block text-[#94A3B8] mb-1">
              Incident Title
            </label>
            <input
              id="create-incident-title"
              type="text"
              required
              minLength={4}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., Suspicious credential stuffing against VPN gateway"
              className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#38BDF8]"
            />
          </div>

          <div>
            <label
              htmlFor="create-incident-description"
              className="block text-[#94A3B8] mb-1"
            >
              Description &amp; Initial Scope
            </label>
            <textarea
              id="create-incident-description"
              required
              minLength={10}
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe observed activity, affected systems, and initial triage trigger..."
              className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#38BDF8]"
            />
          </div>

          <div className="grid grid-cols-2 gap-2.5">
            <div>
              <label
                htmlFor="create-incident-severity"
                className="block text-[#94A3B8] mb-1"
              >
                Severity
              </label>
              <select
                id="create-incident-severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as SeverityLevel)}
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div>
              <label
                htmlFor="create-incident-priority"
                className="block text-[#94A3B8] mb-1"
              >
                Priority
              </label>
              <select
                id="create-incident-priority"
                value={priority}
                onChange={(e) => setPriority(e.target.value as IncidentPriority)}
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
              >
                <option value="p1">P1 · Critical</option>
                <option value="p2">P2 · High</option>
                <option value="p3">P3 · Medium</option>
                <option value="p4">P4 · Low</option>
              </select>
            </div>
            <div>
              <label
                htmlFor="create-incident-category"
                className="block text-[#94A3B8] mb-1"
              >
                Category
              </label>
              <select
                id="create-incident-category"
                value={category}
                onChange={(e) => setCategory(e.target.value as IncidentCategory)}
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
              >
                {ALL_CATEGORIES.map((cat) => (
                  <option key={cat} value={cat}>
                    {INCIDENT_CATEGORY_LABELS[cat]}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="create-incident-analyst"
                className="block text-[#94A3B8] mb-1"
              >
                Assign Analyst
              </label>
              <select
                id="create-incident-analyst"
                value={assignedAnalystId}
                onChange={(e) => setAssignedAnalystId(e.target.value)}
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
              >
                <option value="">Default Lead Analyst</option>
                {analysts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div>
              <label htmlFor="create-incident-assets" className="block text-[#94A3B8] mb-1">
                Affected Hosts (comma-separated)
              </label>
              <input
                id="create-incident-assets"
                type="text"
                value={affectedAssetsInput}
                onChange={(e) => setAffectedAssetsInput(e.target.value)}
                placeholder="e.g., edge-vpn-01, dc-core-02"
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-mono text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#38BDF8]"
              />
            </div>
            <div>
              <label
                htmlFor="create-incident-accounts"
                className="block text-[#94A3B8] mb-1"
              >
                Affected Accounts (comma-separated)
              </label>
              <input
                id="create-incident-accounts"
                type="text"
                value={affectedAccountsInput}
                onChange={(e) => setAffectedAccountsInput(e.target.value)}
                placeholder="e.g., svc-backup, admin"
                className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-mono text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#38BDF8]"
              />
            </div>
          </div>

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="submit"
              disabled={creating}
              className="px-3.5 py-1.5 rounded bg-[#22C55E]/15 hover:bg-[#22C55E]/25 border border-[#22C55E]/40 text-[#22C55E] font-medium cursor-pointer disabled:opacity-50"
            >
              {creating ? 'Creating Dossier...' : 'Create Incident'}
            </button>
          </div>
        </form>
      )}

      {/* Search & Multi-Faceted Filters */}
      <div className="p-4 border-b border-[#263449] space-y-2.5 text-xs bg-[#0B1220]/40">
        <div className="relative">
          <Search
            className="w-3.5 h-3.5 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={filters.search}
            onChange={(e) => onUpdateFilter('search', e.target.value)}
            placeholder="Search ID, title, asset, account, detection, dataset..."
            aria-label="Search incidents"
            className="w-full pl-8 pr-3 py-1.5 bg-[#111C2E] border border-[#263449] rounded-md text-xs text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#38BDF8]"
          />
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
          <select
            aria-label="Filter by severity"
            value={filters.severity}
            onChange={(e) => onUpdateFilter('severity', e.target.value)}
            className="px-2 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select
            aria-label="Filter by lifecycle status"
            value={filters.status}
            onChange={(e) => onUpdateFilter('status', e.target.value)}
            className="px-2 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="all">All Statuses</option>
            <option value="active">Active Only</option>
            {ALL_STATUSES.map((st) => (
              <option key={st} value={st}>
                {INCIDENT_STATUS_LABELS[st]}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by assigned analyst"
            value={filters.assignedAnalystId}
            onChange={(e) => onUpdateFilter('assignedAnalystId', e.target.value)}
            className="px-2 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="all">All Analysts</option>
            {analysts.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by category"
            value={filters.category}
            onChange={(e) => onUpdateFilter('category', e.target.value)}
            className="px-2 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="all">All Categories</option>
            {ALL_CATEGORIES.map((cat) => (
              <option key={cat} value={cat}>
                {INCIDENT_CATEGORY_LABELS[cat]}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by time range"
            value={filters.timeRange}
            onChange={(e) => onUpdateFilter('timeRange', e.target.value)}
            className="px-2 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="all">All Time</option>
            <option value="6h">Last 6 Hours</option>
            <option value="24h">Last 24 Hours</option>
            <option value="7d">Last 7 Days</option>
          </select>

          <select
            aria-label="Sort incidents"
            value={`${filters.sortBy}:${filters.sortOrder}`}
            onChange={(e) => {
              const [sortBy, sortOrder] = e.target.value.split(':');
              onUpdateFilter('sortBy', sortBy);
              onUpdateFilter('sortOrder', (sortOrder as 'asc' | 'desc') ?? 'desc');
            }}
            className="px-2 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="updatedAt:desc">Sort: Recently Updated</option>
            <option value="severity:desc">Sort: Highest Severity</option>
            <option value="riskScore:desc">Sort: Risk Score</option>
            <option value="createdAt:desc">Sort: Newest Created</option>
          </select>
        </div>

        {(hasActiveFilters || hasProvenanceFilter) && (
          <div className="flex items-center justify-between pt-1">
            <span className="text-[#94A3B8] font-mono tabular-nums">
              {incidents.length} matching incident{incidents.length === 1 ? '' : 's'}
            </span>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={onResetFilters}
                className="inline-flex items-center gap-1 text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" aria-hidden="true" />
                <span>Reset Queue Filters</span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* Incident List */}
      {incidents.length === 0 ? (
        <EmptyState
          title={
            isPublicDatasetScoped
              ? 'No historical public dataset incidents found'
              : 'No incidents match active filters'
          }
          description={
            isPublicDatasetScoped
              ? 'No PUBLIC_DATASET incident dossiers matched the selected dataset, import batch, or queue filters. Historical dataset incidents appear only after an analyst escalates a historical detection.'
              : 'Adjust or reset your provenance or queue filters to inspect available incident dossiers.'
          }
          action={
            hasActiveFilters || hasProvenanceFilter ? (
              <div className="flex flex-wrap items-center justify-center gap-2">
                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={onResetFilters}
                    className="px-3.5 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md cursor-pointer"
                  >
                    Reset Queue Filters
                  </button>
                )}
                {hasProvenanceFilter && onResetAllFilters && (
                  <button
                    type="button"
                    onClick={onResetAllFilters}
                    className="px-3.5 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md cursor-pointer"
                  >
                    Reset All Filters
                  </button>
                )}
              </div>
            ) : undefined
          }
        />
      ) : (
        <div className="divide-y divide-[#263449] max-h-[780px] overflow-y-auto">
          {incidents.map((incident) => {
            const isSelected = incident.id === selectedIncidentId;
            const isHistorical =
              incident.origin === 'PUBLIC_DATASET' ||
              Boolean(incident.datasetMeta?.isHistorical);
            const analyst = analysts.find((a) => a.id === incident.assignedAnalystId);
            const statusClass =
              INCIDENT_STATUS_TEXT_CLASSES[incident.status] ?? 'text-[#38BDF8]';
            const priorityClass =
              INCIDENT_PRIORITY_CLASSES[incident.priority] ?? 'text-[#94A3B8]';
            const riskClass =
              incident.riskScore >= 85
                ? 'text-[#EF4444]'
                : incident.riskScore >= 65
                  ? 'text-[#F97316]'
                  : 'text-[#EAB308]';

            return (
              <button
                key={incident.id}
                type="button"
                onClick={() => onSelectIncident(incident.id)}
                className={`w-full text-left px-5 py-4 transition-colors cursor-pointer ${
                  isHistorical ? 'border-l-2 border-l-[#F59E0B]' : ''
                } ${
                  isSelected
                    ? 'bg-[#38BDF8]/10'
                    : 'hover:bg-[#19263D]/45 bg-transparent'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs mb-1.5">
                  <div className="flex flex-wrap items-center gap-2 font-mono">
                    <span className="text-[#E6EDF7] font-medium">{incident.id}</span>
                    <span className={`font-semibold uppercase ${priorityClass}`}>
                      {incident.priority}
                    </span>
                    <OriginLabel origin={incident.origin} />
                  </div>
                  <SeverityIndicator severity={incident.severity} />
                </div>

                {isHistorical && (
                  <div className="mb-1.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px]">
                    <span className="font-medium text-[#F59E0B]">
                      Historical Public Dataset · Advisory Only (Not Live)
                    </span>
                    {incident.datasetMeta &&
                      incident.datasetMeta.datasetIds.length > 0 && (
                        <span className="font-mono text-[#94A3B8]">
                          · {incident.datasetMeta.datasetIds.join(', ')}
                        </span>
                      )}
                  </div>
                )}

                <p className="text-sm font-medium text-[#E6EDF7] leading-snug">
                  {incident.title}
                </p>

                <div className="mt-2 flex flex-wrap items-center gap-2.5 text-[11px] text-[#94A3B8] font-mono tabular-nums">
                  <span className={`font-sans font-medium ${statusClass}`}>
                    {INCIDENT_STATUS_LABELS[incident.status]}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{INCIDENT_CATEGORY_LABELS[incident.category]}</span>
                  <span aria-hidden="true">·</span>
                  <span className={riskClass}>Risk {incident.riskScore}/100</span>
                </div>

                <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#94A3B8]">
                  <span className="truncate">
                    Owner: {analyst?.name ?? incident.assignedAnalystId}
                  </span>
                  <span className="font-mono tabular-nums">
                    {(incident.linkedDetectionIds?.length ?? 0)} det ·{' '}
                    {incident.relatedEventIds.length} evt ·{' '}
                    {incident.indicatorIds.length} IOC
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      )}
    </ContentPanel>
  );
}
