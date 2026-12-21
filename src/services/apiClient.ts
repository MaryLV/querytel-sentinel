import type {
  Analyst,
  AnalyticsFilterParams,
  AnalyzeSandboxInvestigationRequest,
  ApiResponse,
  AuditExplorerPayload,
  AuditExplorerQueryParams,
  AuditLog,
  CreateIncidentFromDetectionRequest,
  CreateIncidentRequest,
  CreateIndicatorRequest,
  CreateSandboxInvestigationRequest,
  DataOrigin,
  DatasetCatalogPayload,
  DatasetImportApiPayload,
  DatasetImportFormInput,
  DatasetImportHistoryPayload,
  DatasetImportRecord,
  DatasetImportsQueryParams,
  DetectionAlert,
  DetectionAlertStatus,
  DetectionDetailPayload,
  DetectionRule,
  DetectionWorkspacePayload,
  EventsQueryParams,
  ExternalIntelligenceProviderId,
  ExternalProviderLookupResult,
  ExternalProviderStatus,
  GeneratedReportPayload,
  Incident,
  IncidentDetailPayload,
  IncidentWorkspacePayload,
  InvestigationNote,
  InvestigationTaskStatus,
  LinkSandboxIncidentRequest,
  NotificationItem,
  PlatformHealth,
  PlatformOverview,
  ReportExportFormat,
  ReportGenerationRequest,
  ReportHistoryEntry,
  ResponseWorkflowItem,
  ResponseWorkflowPhase,
  SandboxInvestigationDetailPayload,
  SandboxInvestigationListPayload,
  SandboxInvestigationStatus,
  SandboxReportPreviewPayload,
  SandboxScan,
  SandboxVerdict,
  SecurityAnalyticsPayload,
  SecurityEvent,
  SeverityLevel,
  ThreatIndicator,
  ThreatIndicatorDetailPayload,
  ThreatIndicatorType,
  ThreatIntelligenceWorkspacePayload,
  UpdateDetectionRuleThresholdRequest,
  UpdateIncidentRequest,
  UpdateIndicatorRequest,
} from '../shared/types/security';
import type {
  AuthLoginResponse,
  AuthSessionPayload,
} from '../shared/types/auth';

export class ApiClientError extends Error {
  public readonly status: number;
  public readonly errorCode?: string;
  public readonly retryAfterSeconds?: number;

  constructor(
    message: string,
    status: number,
    options?: { errorCode?: string; retryAfterSeconds?: number },
  ) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.errorCode = options?.errorCode;
    this.retryAfterSeconds = options?.retryAfterSeconds;
  }
}

function parseRetryAfterSeconds(headerValue: string | null): number | undefined {
  if (!headerValue) {
    return undefined;
  }
  const trimmed = headerValue.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number.parseInt(trimmed, 10);
    return Number.isFinite(seconds) && seconds >= 0 ? seconds : undefined;
  }
  const parsedDateMs = Date.parse(trimmed);
  if (Number.isFinite(parsedDateMs)) {
    return Math.max(0, Math.ceil((parsedDateMs - Date.now()) / 1000));
  }
  return undefined;
}

async function parseJsonApiResponse<T>(response: Response): Promise<ApiResponse<T>> {
  const payload = await response.json().catch(() => null);

  if (!response.ok || !payload || payload.ok === false) {
    const errorMessage =
      payload && typeof payload.error === 'string'
        ? payload.error
        : `Request failed with status ${response.status}`;
    const errorCode =
      payload && typeof payload.errorCode === 'string' && payload.errorCode.trim().length > 0
        ? payload.errorCode.trim()
        : undefined;
    const retryAfterSeconds = parseRetryAfterSeconds(response.headers.get('Retry-After'));
    throw new ApiClientError(errorMessage, response.status, {
      errorCode,
      retryAfterSeconds,
    });
  }

  return payload as ApiResponse<T>;
}

type UnauthorizedHandler = (error: ApiClientError) => void;
let unauthorizedHandler: UnauthorizedHandler | null = null;

export function registerUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  unauthorizedHandler = handler;
}

function maybeNotifyUnauthorized(url: string, error: ApiClientError): void {
  if (error.status !== 401 || !unauthorizedHandler) {
    return;
  }
  if (url.startsWith('/api/v1/auth/')) {
    return;
  }
  unauthorizedHandler(error);
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<ApiResponse<T>> {
  const response = await fetch(url, {
    credentials: 'same-origin',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  try {
    return await parseJsonApiResponse<T>(response);
  } catch (err) {
    if (err instanceof ApiClientError) {
      maybeNotifyUnauthorized(url, err);
    }
    throw err;
  }
}

async function requestMultipart<T>(
  url: string,
  formData: FormData,
  init?: Omit<RequestInit, 'body'>,
): Promise<ApiResponse<T>> {
  const headers = new Headers(init?.headers);
  // Never set Content-Type manually so the browser generates the multipart boundary.
  headers.delete('Content-Type');

  const response = await fetch(url, {
    credentials: 'same-origin',
    ...init,
    method: init?.method ?? 'POST',
    headers,
    body: formData,
  });

  try {
    return await parseJsonApiResponse<T>(response);
  } catch (err) {
    if (err instanceof ApiClientError) {
      maybeNotifyUnauthorized(url, err);
    }
    throw err;
  }
}

function buildDatasetImportFormData(input: DatasetImportFormInput): FormData {
  const formData = new FormData();
  if (input.fileName && input.fileName.trim().length > 0) {
    formData.append('file', input.file, input.fileName.trim());
  } else {
    formData.append('file', input.file);
  }

  if (input.datasetId && input.datasetId.trim().length > 0) {
    formData.append('datasetId', input.datasetId.trim());
  }
  if (input.adapterId && input.adapterId.trim().length > 0) {
    formData.append('adapterId', input.adapterId.trim());
  }
  if (input.sourceIdentifier && input.sourceIdentifier.trim().length > 0) {
    formData.append('sourceIdentifier', input.sourceIdentifier.trim());
  }
  if (typeof input.hasStableSourceLineNumbers === 'boolean') {
    formData.append('hasStableSourceLineNumbers', String(input.hasStableSourceLineNumbers));
  }
  if (typeof input.sourceLineOffset === 'number' && Number.isFinite(input.sourceLineOffset)) {
    formData.append('sourceLineOffset', String(input.sourceLineOffset));
  }
  if (typeof input.referenceYear === 'number' && Number.isFinite(input.referenceYear)) {
    formData.append('referenceYear', String(input.referenceYear));
  }

  return formData;
}

function buildQueryString(
  params: Record<string, string | number | undefined>,
): string {
  const searchParams = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined) {
      continue;
    }
    if (typeof value === 'number') {
      if (Number.isFinite(value)) {
        searchParams.set(key, String(value));
      }
      continue;
    }
    const trimmed = value.trim();
    if (trimmed.length > 0 && trimmed !== 'all') {
      searchParams.set(key, trimmed);
    }
  }
  const encoded = searchParams.toString();
  return encoded ? `?${encoded}` : '';
}

function triggerBrowserFileDownload(blob: Blob, filename: string): void {
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

async function downloadReportBlob(
  url: string,
  init: RequestInit | undefined,
  fallbackFilename: string,
): Promise<{ filename: string; reportId: string | null }> {
  const response = await fetch(url, {
    credentials: 'same-origin',
    ...init,
  });
  if (!response.ok) {
    const errPayload = await response.json().catch(() => null);
    const errMessage =
      errPayload && typeof errPayload.error === 'string'
        ? errPayload.error
        : `Export failed with status ${response.status}`;
    const errorCode =
      errPayload &&
      typeof errPayload.errorCode === 'string' &&
      errPayload.errorCode.trim().length > 0
        ? errPayload.errorCode.trim()
        : undefined;
    const retryAfterSeconds = parseRetryAfterSeconds(response.headers.get('Retry-After'));
    const error = new ApiClientError(errMessage, response.status, {
      errorCode,
      retryAfterSeconds,
    });
    maybeNotifyUnauthorized(url, error);
    throw error;
  }

  const disposition = response.headers.get('Content-Disposition') ?? '';
  const match = disposition.match(/filename="([^"]+)"/i);
  const filename = match?.[1] ?? fallbackFilename;
  const reportId = response.headers.get('X-Sentinel-Report-Id');
  const blob = await response.blob();
  triggerBrowserFileDownload(blob, filename);
  return { filename, reportId };
}

export interface DetectionWorkspaceQueryParams {
  origin?: string;
  datasetId?: string;
  importId?: string;
  severity?: string;
  category?: string;
  status?: string;
  timeRange?: string;
  sourceIp?: string;
  ruleName?: string;
  search?: string;
  sortBy?: string;
  sortOrder?: string;
}

export interface IncidentWorkspaceQueryParams {
  origin?: string;
  datasetId?: string;
  importId?: string;
  severity?: string;
  status?: string;
  priority?: string;
  category?: string;
  assignedAnalystId?: string;
  timeRange?: string;
  search?: string;
  sortBy?: string;
  sortOrder?: string;
}

export interface ThreatIntelligenceQueryParams {
  type?: string;
  reputation?: string;
  severity?: string;
  sourceFeed?: string;
  reviewed?: string;
  search?: string;
  sortBy?: string;
  sortOrder?: string;
}

export const sentinelApi = {
  getAuthSession: (signal?: AbortSignal) =>
    requestJson<AuthSessionPayload>('/api/v1/auth/me', { signal }),

  login: (email: string, password: string) =>
    requestJson<AuthLoginResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),

  logout: () =>
    requestJson<{ authenticated: boolean }>('/api/v1/auth/logout', {
      method: 'POST',
    }),

  getHealth: (signal?: AbortSignal) =>
    requestJson<PlatformHealth>('/api/v1/health', { signal }),

  getProfile: (signal?: AbortSignal) =>
    requestJson<{ activeAnalyst: Analyst; team: Analyst[] }>('/api/v1/profile', { signal }),

  getNotifications: (signal?: AbortSignal) =>
    requestJson<NotificationItem[]>('/api/v1/notifications', { signal }),

  markNotificationRead: (id: string) =>
    requestJson<NotificationItem>(`/api/v1/notifications/${encodeURIComponent(id)}/read`, {
      method: 'PATCH',
    }),

  markAllNotificationsRead: () =>
    requestJson<NotificationItem[]>('/api/v1/notifications/read-all', {
      method: 'POST',
    }),

  getOverview: (signal?: AbortSignal) =>
    requestJson<PlatformOverview>('/api/v1/overview', { signal }),

  getDatasetCatalog: (signal?: AbortSignal) =>
    requestJson<DatasetCatalogPayload>('/api/v1/datasets', { signal }),

  importDataset: (input: FormData | DatasetImportFormInput, signal?: AbortSignal) => {
    const formData =
      input instanceof FormData ? input : buildDatasetImportFormData(input);
    return requestMultipart<DatasetImportApiPayload>('/api/v1/datasets/import', formData, {
      signal,
    });
  },

  listDatasetImports: (filters?: DatasetImportsQueryParams, signal?: AbortSignal) => {
    const qs = buildQueryString({
      datasetId: filters?.datasetId,
      status: filters?.status,
      search: filters?.search,
      limit: filters?.limit,
      offset: filters?.offset,
    });
    return requestJson<DatasetImportHistoryPayload>(`/api/v1/datasets/imports${qs}`, {
      signal,
    });
  },

  getDatasetImportDetail: (importId: string, signal?: AbortSignal) =>
    requestJson<DatasetImportRecord>(
      `/api/v1/datasets/imports/${encodeURIComponent(importId)}`,
      { signal },
    ),

  getEvents: (filters?: EventsQueryParams, signal?: AbortSignal) => {
    const qs = buildQueryString({
      origin: filters?.origin,
      datasetId: filters?.datasetId,
      importId: filters?.importId,
      severity: filters?.severity,
      status: filters?.status,
      search: filters?.search,
      limit: filters?.limit,
      offset: filters?.offset,
    });
    return requestJson<SecurityEvent[]>(`/api/v1/events${qs}`, { signal });
  },

  getDetectionRules: (signal?: AbortSignal) =>
    requestJson<DetectionRule[]>('/api/v1/detection/rules', { signal }),

  toggleDetectionRule: (ruleId: string, enabled: boolean) =>
    requestJson<DetectionRule>(
      `/api/v1/detection/rules/${encodeURIComponent(ruleId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      },
    ),

  updateDetectionRuleThreshold: (
    ruleId: string,
    payload: UpdateDetectionRuleThresholdRequest,
  ) =>
    requestJson<DetectionRule>(
      `/api/v1/detections/rules/${encodeURIComponent(ruleId)}/threshold`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
    ),

  getDetectionsWorkspace: (
    filters?: DetectionWorkspaceQueryParams,
    signal?: AbortSignal,
  ) => {
    const qs = buildQueryString({
      origin: filters?.origin,
      datasetId: filters?.datasetId,
      importId: filters?.importId,
      severity: filters?.severity,
      category: filters?.category,
      status: filters?.status,
      timeRange: filters?.timeRange,
      sourceIp: filters?.sourceIp,
      ruleName: filters?.ruleName,
      search: filters?.search,
      sortBy: filters?.sortBy,
      sortOrder: filters?.sortOrder,
    });
    return requestJson<DetectionWorkspacePayload>(`/api/v1/detections${qs}`, { signal });
  },

  getDetectionDetail: (id: string, signal?: AbortSignal) =>
    requestJson<DetectionDetailPayload>(`/api/v1/detections/${encodeURIComponent(id)}`, {
      signal,
    }),

  updateDetectionStatus: (id: string, status: DetectionAlertStatus) =>
    requestJson<DetectionAlert>(`/api/v1/detections/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),

  createIncidentFromDetection: (
    id: string,
    payload: CreateIncidentFromDetectionRequest,
  ) =>
    requestJson<{ incident: Incident; detail: DetectionDetailPayload }>(
      `/api/v1/detections/${encodeURIComponent(id)}/incidents`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),

  linkDetectionToIncident: (id: string, incidentId: string) =>
    requestJson<DetectionDetailPayload>(
      `/api/v1/detections/${encodeURIComponent(id)}/link-incident`,
      {
        method: 'POST',
        body: JSON.stringify({ incidentId }),
      },
    ),

  getIncidentsWorkspace: (
    filters?: IncidentWorkspaceQueryParams,
    signal?: AbortSignal,
  ) => {
    const qs = buildQueryString({
      origin: filters?.origin,
      datasetId: filters?.datasetId,
      importId: filters?.importId,
      severity: filters?.severity,
      status: filters?.status,
      priority: filters?.priority,
      category: filters?.category,
      assignedAnalystId: filters?.assignedAnalystId,
      timeRange: filters?.timeRange,
      search: filters?.search,
      sortBy: filters?.sortBy,
      sortOrder: filters?.sortOrder,
    });
    return requestJson<IncidentWorkspacePayload>(`/api/v1/incidents${qs}`, { signal });
  },

  getIncidentDetail: (id: string, signal?: AbortSignal) =>
    requestJson<IncidentDetailPayload>(`/api/v1/incidents/${encodeURIComponent(id)}`, {
      signal,
    }),

  createIncident: (payload: CreateIncidentRequest) =>
    requestJson<IncidentDetailPayload>('/api/v1/incidents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateIncident: (id: string, payload: UpdateIncidentRequest) =>
    requestJson<IncidentDetailPayload>(`/api/v1/incidents/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  addInvestigationNote: (
    id: string,
    payload: { noteType: InvestigationNote['noteType']; content: string },
  ) =>
    requestJson<IncidentDetailPayload>(
      `/api/v1/incidents/${encodeURIComponent(id)}/notes`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),

  createInvestigationTask: (
    id: string,
    payload: {
      title: string;
      description?: string;
      assignedAnalystId?: string;
      priority: Exclude<SeverityLevel, 'info'>;
    },
  ) =>
    requestJson<IncidentDetailPayload>(
      `/api/v1/incidents/${encodeURIComponent(id)}/tasks`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),

  updateInvestigationTask: (
    id: string,
    taskId: string,
    payload: {
      status?: InvestigationTaskStatus;
      assignedAnalystId?: string;
      priority?: Exclude<SeverityLevel, 'info'>;
    },
  ) =>
    requestJson<IncidentDetailPayload>(
      `/api/v1/incidents/${encodeURIComponent(id)}/tasks/${encodeURIComponent(taskId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
    ),

  recordResponseDecision: (
    id: string,
    phase: ResponseWorkflowPhase,
    payload: {
      decisionStatus: ResponseWorkflowItem['decisionStatus'];
      decisionNote?: string;
    },
  ) =>
    requestJson<IncidentDetailPayload>(
      `/api/v1/incidents/${encodeURIComponent(id)}/workflow/${encodeURIComponent(phase)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
    ),

  addIncidentEvidence: (
    id: string,
    payload: {
      detectionId?: string;
      eventId?: string;
      indicatorId?: string;
      artifactLabel?: string;
      affectedAccount?: string;
    },
  ) =>
    requestJson<IncidentDetailPayload>(
      `/api/v1/incidents/${encodeURIComponent(id)}/evidence`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),

  getThreatIndicators: (
    filters?: {
      type?: string;
      reputation?: string;
      severity?: string;
      sourceFeed?: string;
      search?: string;
    },
    signal?: AbortSignal,
  ) => {
    const qs = buildQueryString({
      type: filters?.type,
      reputation: filters?.reputation,
      severity: filters?.severity,
      sourceFeed: filters?.sourceFeed,
      search: filters?.search,
    });
    return requestJson<ThreatIndicator[]>(`/api/v1/intelligence${qs}`, { signal });
  },

  getThreatIntelligenceWorkspace: (
    filters?: ThreatIntelligenceQueryParams,
    signal?: AbortSignal,
  ) => {
    const qs = buildQueryString({
      type: filters?.type,
      reputation: filters?.reputation,
      severity: filters?.severity,
      sourceFeed: filters?.sourceFeed,
      reviewed: filters?.reviewed,
      search: filters?.search,
      sortBy: filters?.sortBy,
      sortOrder: filters?.sortOrder,
    });
    return requestJson<ThreatIntelligenceWorkspacePayload>(
      `/api/v1/intelligence/workspace${qs}`,
      { signal },
    );
  },

  getThreatIndicatorDetail: (id: string, signal?: AbortSignal) =>
    requestJson<ThreatIndicatorDetailPayload>(
      `/api/v1/intelligence/${encodeURIComponent(id)}`,
      { signal },
    ),

  createThreatIndicator: (payload: CreateIndicatorRequest) =>
    requestJson<ThreatIndicatorDetailPayload>('/api/v1/intelligence', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateThreatIndicator: (id: string, payload: UpdateIndicatorRequest) =>
    requestJson<ThreatIndicatorDetailPayload>(
      `/api/v1/intelligence/${encodeURIComponent(id)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
    ),

  addIndicatorComment: (id: string, comment: string) =>
    requestJson<ThreatIndicatorDetailPayload>(
      `/api/v1/intelligence/${encodeURIComponent(id)}/comments`,
      {
        method: 'POST',
        body: JSON.stringify({ comment }),
      },
    ),

  markIndicatorReviewed: (id: string, reviewed = true) =>
    requestJson<ThreatIndicatorDetailPayload>(
      `/api/v1/intelligence/${encodeURIComponent(id)}/review`,
      {
        method: 'POST',
        body: JSON.stringify({ reviewed }),
      },
    ),

  getThreatIntelProviders: (signal?: AbortSignal) =>
    requestJson<ExternalProviderStatus[]>('/api/v1/intelligence/providers', { signal }),

  lookupExternalThreatProvider: (
    providerId: ExternalIntelligenceProviderId,
    payload: { indicatorId?: string; type?: ThreatIndicatorType; value?: string },
  ) =>
    requestJson<ExternalProviderLookupResult>(
      `/api/v1/intelligence/providers/${encodeURIComponent(providerId)}/lookup`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),

  getSecurityAnalytics: (filters?: AnalyticsFilterParams, signal?: AbortSignal) => {
    const qs = buildQueryString({
      timeRange: filters?.timeRange === 'all' ? 'all' : filters?.timeRange,
      severity: filters?.severity,
      eventCategory: filters?.eventCategory,
      incidentStatus: filters?.incidentStatus,
      detectionCategory: filters?.detectionCategory,
      origin: filters?.origin,
    });
    return requestJson<SecurityAnalyticsPayload>(`/api/v1/analytics${qs}`, { signal });
  },

  getAuditLogs: (
    filters?: AuditExplorerQueryParams,
    signal?: AbortSignal,
  ) => {
    const qs = buildQueryString({
      outcome: filters?.outcome,
      origin: filters?.origin,
      resourceType: filters?.resourceType,
      action: filters?.action,
      actor: filters?.actor,
      timeRange: filters?.timeRange,
      from: filters?.from,
      to: filters?.to,
      search: filters?.search,
      sortBy: filters?.sortBy,
      sortOrder: filters?.sortOrder,
    });
    return requestJson<AuditLog[]>(`/api/v1/audit${qs}`, { signal });
  },

  getAuditExplorer: (
    filters?: AuditExplorerQueryParams,
    signal?: AbortSignal,
  ) => {
    const qs = buildQueryString({
      outcome: filters?.outcome,
      origin: filters?.origin,
      resourceType: filters?.resourceType,
      action: filters?.action,
      actor: filters?.actor,
      timeRange: filters?.timeRange,
      from: filters?.from,
      to: filters?.to,
      search: filters?.search,
      sortBy: filters?.sortBy,
      sortOrder: filters?.sortOrder,
    });
    return requestJson<AuditExplorerPayload>(`/api/v1/audit/explorer${qs}`, { signal });
  },

  getReportHistory: (signal?: AbortSignal) =>
    requestJson<ReportHistoryEntry[]>('/api/v1/reports', { signal }),

  previewReport: (request: ReportGenerationRequest) =>
    requestJson<GeneratedReportPayload>('/api/v1/reports/preview', {
      method: 'POST',
      body: JSON.stringify(request),
    }),

  getStoredReportPreview: (reportId: string, signal?: AbortSignal) =>
    requestJson<GeneratedReportPayload>(
      `/api/v1/reports/${encodeURIComponent(reportId)}/preview`,
      { signal },
    ),

  exportReportFile: (request: ReportGenerationRequest, format: ReportExportFormat) =>
    downloadReportBlob(
      '/api/v1/reports/export',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...request, format }),
      },
      `querytel-sentinel-${request.reportType}.${format}`,
    ),

  redownloadReportFile: (reportId: string, format?: ReportExportFormat) => {
    const qs = format ? `?format=${encodeURIComponent(format)}` : '';
    return downloadReportBlob(
      `/api/v1/reports/${encodeURIComponent(reportId)}/download${qs}`,
      { method: 'GET' },
      `querytel-sentinel-${reportId}.${format ?? 'pdf'}`,
    );
  },

  getSandboxScans: (filters?: { verdict?: string; search?: string }, signal?: AbortSignal) => {
    const qs = buildQueryString({
      verdict: filters?.verdict,
      search: filters?.search,
    });
    return requestJson<SandboxScan[]>(`/api/v1/sandbox${qs}`, { signal });
  },

  listSandboxInvestigations: (
    filters?: {
      status?: SandboxInvestigationStatus | 'all';
      verdict?: SandboxVerdict | 'all';
      origin?: DataOrigin | 'all';
      linkedIncidentId?: string;
      search?: string;
    },
    signal?: AbortSignal,
  ) => {
    const qs = buildQueryString({
      status: filters?.status,
      verdict: filters?.verdict,
      origin: filters?.origin,
      linkedIncidentId: filters?.linkedIncidentId,
      search: filters?.search,
    });
    return requestJson<SandboxInvestigationListPayload>(
      `/api/sandbox/investigations${qs}`,
      { signal },
    );
  },

  getSandboxInvestigationDetail: (id: string, signal?: AbortSignal) =>
    requestJson<SandboxInvestigationDetailPayload>(
      `/api/sandbox/investigations/${encodeURIComponent(id)}`,
      { signal },
    ),

  createSandboxInvestigation: (payload: CreateSandboxInvestigationRequest) =>
    requestJson<SandboxInvestigationDetailPayload>('/api/sandbox/investigations', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  analyzeSandboxInvestigation: (
    id: string,
    payload?: AnalyzeSandboxInvestigationRequest,
  ) =>
    requestJson<SandboxInvestigationDetailPayload>(
      `/api/sandbox/investigations/${encodeURIComponent(id)}/analyze`,
      {
        method: 'POST',
        body: JSON.stringify(payload ?? {}),
      },
    ),

  linkSandboxInvestigationToIncident: (
    id: string,
    payload: LinkSandboxIncidentRequest,
  ) =>
    requestJson<SandboxInvestigationDetailPayload>(
      `/api/sandbox/investigations/${encodeURIComponent(id)}/link-incident`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),

  getSandboxInvestigationReport: (id: string, signal?: AbortSignal) =>
    requestJson<SandboxReportPreviewPayload>(
      `/api/sandbox/investigations/${encodeURIComponent(id)}/report`,
      { signal },
    ),

  exportSandboxInvestigationReport: (id: string, format: ReportExportFormat) =>
    downloadReportBlob(
      `/api/sandbox/investigations/${encodeURIComponent(id)}/report/export`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ format }),
      },
      `querytel-sandbox-${id}.${format}`,
    ),
};
