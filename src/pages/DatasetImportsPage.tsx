import { useCallback, useEffect, useRef, useState } from 'react';
import { PermissionGateBanner } from '../components/auth/PermissionGateBanner';
import { useAuth } from '../context/AuthContext';
import { DatasetCatalogSection } from '../components/datasets/DatasetCatalogSection';
import { DatasetImportDetailPanel } from '../components/datasets/DatasetImportDetailPanel';
import { DatasetImportHistoryTable } from '../components/datasets/DatasetImportHistoryTable';
import { DatasetUploadPanel } from '../components/datasets/DatasetUploadPanel';
import { ImportResultSummaryCard } from '../components/datasets/ImportResultSummaryCard';
import { HistoricalDatasetBanner } from '../components/ui/HistoricalDatasetBanner';
import { PageHeader } from '../components/ui/PageHeader';
import { useSentinelQuery } from '../hooks/useSentinelQuery';
import { sentinelApi } from '../services/apiClient';
import type {
  DatasetCatalogItem,
  DatasetImportApiPayload,
  DatasetImportRecord,
  DatasetImportsQueryParams,
} from '../shared/types/security';

const DEFAULT_HISTORY_FILTERS: DatasetImportsQueryParams = {
  status: 'all',
  limit: 25,
  offset: 0,
};

export function DatasetImportsPage() {
  const { hasPermission, authenticated } = useAuth();
  const [selectedDatasetId, setSelectedDatasetId] = useState<string>('');
  const [latestImportResult, setLatestImportResult] =
    useState<DatasetImportApiPayload | null>(null);
  const [historyFilters, setHistoryFilters] = useState<DatasetImportsQueryParams>(
    DEFAULT_HISTORY_FILTERS,
  );

  // Import detail inspection state
  const [selectedImportId, setSelectedImportId] = useState<string | null>(null);
  const [selectedImportDetail, setSelectedImportDetail] =
    useState<DatasetImportRecord | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const detailAbortRef = useRef<AbortController | null>(null);

  const catalogQuery = useSentinelQuery(
    (signal) => sentinelApi.getDatasetCatalog(signal),
    [],
  );

  const historyQuery = useSentinelQuery(
    (signal) => sentinelApi.listDatasetImports(historyFilters, signal),
    [
      historyFilters.datasetId,
      historyFilters.status,
      historyFilters.search,
      historyFilters.limit,
      historyFilters.offset,
    ],
  );

  // Default upload selector to the first enabled catalog entry once loaded
  useEffect(() => {
    const datasets = catalogQuery.data?.datasets ?? [];
    if (!selectedDatasetId && datasets.length > 0) {
      const preferred = datasets.find((d) => d.adapterEnabled) ?? datasets[0];
      setSelectedDatasetId(preferred.datasetId);
    }
  }, [catalogQuery.data, selectedDatasetId]);

  // Cancel any in-flight detail fetch on unmount
  useEffect(() => {
    return () => {
      detailAbortRef.current?.abort();
    };
  }, []);

  const loadImportDetailFromApi = useCallback(async (importId: string) => {
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;

    setSelectedImportId(importId);
    setSelectedImportDetail(null);
    setDetailLoading(true);
    setDetailError(null);

    try {
      const response = await sentinelApi.getDatasetImportDetail(
        importId,
        controller.signal,
      );
      if (!controller.signal.aborted) {
        setSelectedImportDetail(response.data);
        setDetailLoading(false);
      }
    } catch (err: unknown) {
      if (controller.signal.aborted) {
        return;
      }
      setDetailError(
        err instanceof Error
          ? err.message
          : `Unable to load details for dataset import "${importId}".`,
      );
      setDetailLoading(false);
    }
  }, []);

  const handleSelectCatalogDataset = useCallback((item: DatasetCatalogItem) => {
    setSelectedDatasetId(item.datasetId);
  }, []);

  const handleImportSuccess = useCallback(
    (payload: DatasetImportApiPayload) => {
      setLatestImportResult(payload);
      // Reuse the complete returned importRecord immediately without a duplicate GET request
      detailAbortRef.current?.abort();
      setSelectedImportId(payload.importRecord.importId);
      setSelectedImportDetail(payload.importRecord);
      setDetailLoading(false);
      setDetailError(null);

      // Refresh history from the first page (offset: 0) so the newly imported batch is visible
      if ((historyFilters.offset ?? 0) !== 0) {
        setHistoryFilters((prev) => ({ ...prev, offset: 0 }));
      } else {
        historyQuery.refetch();
      }
    },
    [historyFilters.offset, historyQuery],
  );

  const handleInspectLatestResult = useCallback(() => {
    if (!latestImportResult) {
      return;
    }
    detailAbortRef.current?.abort();
    setSelectedImportId(latestImportResult.importRecord.importId);
    setSelectedImportDetail(latestImportResult.importRecord);
    setDetailLoading(false);
    setDetailError(null);
  }, [latestImportResult]);

  const handleInspectHistoryRow = useCallback(
    (record: DatasetImportRecord) => {
      void loadImportDetailFromApi(record.importId);
    },
    [loadImportDetailFromApi],
  );

  const handleUpdateHistoryFilters = useCallback(
    (patch: Partial<DatasetImportsQueryParams>, resetOffset = false) => {
      setHistoryFilters((prev) => ({
        ...prev,
        ...patch,
        offset: resetOffset ? 0 : (patch.offset ?? prev.offset ?? 0),
      }));
    },
    [],
  );

  const handleResetHistoryFilters = useCallback(() => {
    setHistoryFilters(DEFAULT_HISTORY_FILTERS);
  }, []);

  const handleCloseDetail = useCallback(() => {
    detailAbortRef.current?.abort();
    setSelectedImportId(null);
    setSelectedImportDetail(null);
    setDetailLoading(false);
    setDetailError(null);
  }, []);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Dataset Imports"
        subtitle="Browse supported public security dataset definitions, upload user-supplied historical log files, review import results, and inspect batch provenance."
        origin="PUBLIC_DATASET"
        contextLabel="Public Dataset Ingestion & Provenance Workspace"
      />

      <HistoricalDatasetBanner detail="Public security datasets contain archived third-party logs imported for historical analysis and detection testing. Original timestamps and dataset attribution are preserved; no live infrastructure monitoring or real-time ingestion is active." />

      <DatasetCatalogSection
        catalog={catalogQuery.data}
        loading={catalogQuery.loading}
        error={catalogQuery.error}
        selectedDatasetId={selectedDatasetId}
        onSelectDataset={handleSelectCatalogDataset}
        onRetry={catalogQuery.refetch}
      />

      {hasPermission('datasets:import') ? (
        <DatasetUploadPanel
          catalog={catalogQuery.data}
          selectedDatasetId={selectedDatasetId}
          onSelectedDatasetIdChange={setSelectedDatasetId}
          onImportSuccess={handleImportSuccess}
        />
      ) : (
        <PermissionGateBanner
          permission="datasets:import"
          title={
            authenticated
              ? 'Dataset Import Restricted to SOC Leads'
              : 'Sign In as SOC Lead to Import Datasets'
          }
          description={
            authenticated
              ? 'Your assigned analyst role can browse the dataset catalog and import history, but uploading new dataset files requires the SOC Lead role.'
              : 'Public visitors can browse the dataset catalog and past import records read-only. Uploading and ingesting dataset files requires an authenticated SOC Lead session.'
          }
        />
      )}

      {latestImportResult && (
        <ImportResultSummaryCard
          result={latestImportResult}
          onInspectDetail={handleInspectLatestResult}
          onDismiss={() => setLatestImportResult(null)}
        />
      )}

      {selectedImportId && (
        <DatasetImportDetailPanel
          importId={selectedImportId}
          record={selectedImportDetail}
          loading={detailLoading}
          error={detailError}
          onRetry={() => void loadImportDetailFromApi(selectedImportId)}
          onClose={handleCloseDetail}
        />
      )}

      <DatasetImportHistoryTable
        data={historyQuery.data}
        loading={historyQuery.loading}
        error={historyQuery.error}
        datasets={catalogQuery.data?.datasets ?? []}
        filters={historyFilters}
        selectedImportId={selectedImportId}
        onUpdateFilters={handleUpdateHistoryFilters}
        onResetFilters={handleResetHistoryFilters}
        onRefresh={historyQuery.refetch}
        onInspectImport={handleInspectHistoryRow}
      />
    </div>
  );
}
