# Querytel Sentinel — Public Security Dataset & Detection Configuration API (Stage 6D)

This document defines the Stage 6D REST API endpoints that expose Querytel Sentinel's public security dataset ingestion foundation (Stage 6B) and public dataset detection engine integration (Stage 6C).

All responses use the standard Querytel Sentinel JSON envelope:

```json
{
  "ok": true,
  "data": { ... },
  "meta": {
    "originMode": "PUBLIC_DATASET",
    "isSimulated": false,
    "generatedAt": "2026-04-15T12:00:00.000Z"
  }
}
```

Error responses use:

```json
{
  "ok": false,
  "error": "Human-readable error description",
  "errorCode": "OPTIONAL_MACHINE_CODE"
}
```

---

## Security & Trust Boundary Notice

- **Authentication / RBAC Limitation:** Querytel Sentinel currently operates in single-workspace demonstration analyst mode without live user authentication, session cookies, or role-based access control (RBAC). Every API call attributes audit logs to the active workspace analyst profile. Before exposing these endpoints on any untrusted network or multi-tenant deployment, an authentication and authorization layer must be placed in front of `/api/v1/*`.
- **In-Memory Upload Handling:** Uploaded dataset files are parsed strictly in memory (`Buffer`), never written to disk or publicly served directories, and never returned verbatim in API responses or audit log entries.
- **No Bundled Loghub Dataset:** Querytel Sentinel does **not** bundle `OpenSSH_2k.log` or redistribute Loghub files. Analysts must download their own copy directly from [logpai/loghub](https://github.com/logpai/loghub) in accordance with Loghub's research and academic attribution/citation terms.
- **Historical Timestamp Semantics:** OpenSSH syslog lines (RFC 3164) omit the calendar year. Unless an analyst supplies an explicit `referenceYear` (`1970`–`2100`), Sentinel never substitutes the current calendar year; it preserves `originalTimestampRaw`, sets `timestampYearInferred: true`, and normalizes with the explicit epoch placeholder year (`1970`) so relative event-time intervals remain exact without fabricating dates.
- **Non-Executable Historical Scope:** Public dataset detections and escalated incidents (`PUB-DET-*`, `PUB-INC-*`) represent historical log analysis only. Containment and eradication workflow items are strictly advisory; no automated infrastructure action is executed.

---

## Ingestion Safety Limits & Rate Controls

| Guardrail | Limit | Error Response |
| --- | --- | --- |
| Maximum uploaded file size | `2,097,152` bytes (2 MB) | `413 Payload Too Large` (`FILE_TOO_LARGE`) |
| Maximum parsed records per import | `5,000` events | `400 Bad Request` (`RECORD_LIMIT_EXCEEDED`) |
| Maximum raw log line length | `2,048` characters | Oversized lines truncated/recorded with warning |
| Maximum stored raw excerpt length | `512` characters | Truncated with `...[truncated]` |
| Global in-memory event ceiling | `10,000` events | `400 Bad Request` (`STORAGE_LIMIT_EXCEEDED`) |
| Allowed file extensions | `.log`, `.txt` | `400 Bad Request` (`UNSUPPORTED_EXTENSION`) |
| Encoding & content validation | Strict UTF-8 plain text (no NUL/binary headers, no path traversal) | `400 Bad Request` (`BINARY_CONTENT_REJECTED`, `INVALID_UTF8`, `PATH_TRAVERSAL_REJECTED`) |
| Upload stream & inactivity timeouts | `15s` max total upload duration, `5s` max chunk inactivity | `408 Request Timeout` (`UPLOAD_TIMEOUT`, `Connection: close`) |
| Import rate / concurrency guard | 20 requests / 60s per client, max 2 concurrent (env configurable) | `429 Too Many Requests` (`Retry-After` header) |

Environment variables for tuning the import rate/concurrency guard:
- `DATASET_IMPORT_RATE_LIMIT_WINDOW_MS` (default `60000`)
- `DATASET_IMPORT_RATE_LIMIT_MAX_REQUESTS` (default `20`)
- `DATASET_IMPORT_MAX_CONCURRENT` (default `2`)

---

## 1. Dataset Catalog API

### `GET /api/v1/datasets`

Returns the catalog of supported public security datasets, active adapter availability, licensing/attribution notices, and enforced ingestion safety limits.

**Response (`200 OK`)**

```json
{
  "ok": true,
  "data": {
    "datasets": [
      {
        "datasetId": "loghub-openssh-2k",
        "datasetName": "Loghub OpenSSH Server Logs",
        "adapterId": "loghub_openssh",
        "origin": "PUBLIC_DATASET",
        "sourceUrl": "https://github.com/logpai/loghub",
        "licenseSummary": "Research & academic use with attribution/citation (non-redistributed)",
        "redistributionNote": "Loghub datasets are freely available for research and academic work with mandatory repository attribution and paper citation...",
        "attribution": "Loghub OpenSSH Dataset (https://github.com/logpai/loghub). Citation: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, \"Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics,\" IEEE ISSRE 2023.",
        "requiresUserSuppliedFile": true,
        "supportedExtensions": [".log", ".txt"],
        "isHistorical": true,
        "adapterEnabled": true,
        "adapterDisplayName": "Loghub OpenSSH Server Log Adapter"
      }
    ],
    "limits": {
      "maxFileBytes": 2097152,
      "maxRecordsPerImport": 5000,
      "maxLineLength": 2048,
      "maxRawExcerptLength": 512,
      "maxTotalStoredEvents": 10000,
      "allowedExtensions": [".log", ".txt"]
    }
  },
  "meta": {
    "originMode": "PUBLIC_DATASET",
    "isSimulated": false,
    "generatedAt": "2026-04-15T12:00:00.000Z"
  }
}
```

---

## 2. Dataset Import API

### `POST /api/v1/datasets/import`

Imports a user-supplied plain-text security log file via `multipart/form-data` using `DatasetIngestionService`.

**Request Headers**
- `Content-Type: multipart/form-data; boundary=...`

**Multipart Form Fields**

| Field | Type | Required | Validation / Notes |
| --- | --- | --- | --- |
| `file` (any single file part) | File (`.log`, `.txt`) | Yes | UTF-8 plain text, `<= 2 MB`, no binary headers or NUL bytes, plain filename without `/` `\` `..`. |
| `datasetId` | string | Conditional* | Must exist in `GET /api/v1/datasets` (e.g. `loghub-openssh-2k`). Unknown values return `404`. |
| `adapterId` | string | Conditional* | Must match a registered adapter (e.g. `loghub_openssh`). Unknown values return `404`; mismatch with `datasetId` returns `400`. |
| `sourceIdentifier` | string | No | Optional human-readable provenance label (max 180 chars). |
| `hasStableSourceLineNumbers` | `"true"` \| `"false"` | No | Defaults to `false`. Set to `"true"` only when line offsets correspond to a stable documented dataset file. |
| `sourceLineOffset` | integer string | No | Non-negative integer `0..10000000` (default `0`). |
| `referenceYear` | integer string | No | Optional explicit calendar year `1970..2100` for yearless syslog timestamps. Never defaults to current year. |

\* At least one of `datasetId` or `adapterId` must be supplied.

**Success Responses**
- **`201 Created`** — New dataset import created (`idempotentDuplicate: false`).
- **`200 OK`** — Identical file already imported for the same `(adapterId, datasetId, normalizedText SHA-256)` (`idempotentDuplicate: true`, `importRecord.status: "duplicate_skipped"`, `importedEventsCount: 0`).

```json
{
  "ok": true,
  "data": {
    "importRecord": {
      "importId": "DS-IMP-0001",
      "datasetId": "loghub-openssh-2k",
      "datasetName": "Loghub OpenSSH Server Logs",
      "adapterId": "loghub_openssh",
      "origin": "PUBLIC_DATASET",
      "isSimulated": false,
      "isHistorical": true,
      "sourceIdentifier": "loghub-openssh-2k:openssh_sample.log",
      "sourceFileName": "openssh_sample.log",
      "fileSha256": "...",
      "importedAt": "2026-04-15T12:01:00.000Z",
      "totalLinesRead": 12,
      "parsedEventsCount": 12,
      "importedEventsCount": 12,
      "duplicateEventsSkipped": 0,
      "malformedLinesSkipped": 0,
      "ignoredNoiseLines": 0,
      "warnings": [],
      "status": "completed"
    },
    "idempotentDuplicate": false,
    "summary": {
      "importId": "DS-IMP-0001",
      "datasetId": "loghub-openssh-2k",
      "adapterId": "loghub_openssh",
      "status": "completed",
      "totalLinesRead": 12,
      "parsedEventsCount": 12,
      "importedEventsCount": 12,
      "duplicateEventsSkipped": 0,
      "malformedLinesSkipped": 0,
      "ignoredNoiseLines": 0,
      "warningsCount": 0,
      "timeSpanStart": "1970-12-10T06:55:46.000Z",
      "timeSpanEnd": "1970-12-10T06:58:10.000Z"
    }
  },
  "meta": {
    "originMode": "PUBLIC_DATASET",
    "isSimulated": false,
    "generatedAt": "2026-04-15T12:01:00.000Z"
  }
}
```

**Error Status Codes:** `400` (malformed multipart, missing closing delimiter, duplicate/unexpected metadata fields, multiple files, invalid RFC 5987 filename, unsupported extension, path traversal, binary file, invalid UTF-8, record limit exceeded), `404` (unknown `datasetId` or `adapterId`), `408` (upload or chunk inactivity timeout), `413` (`> 2 MB`), `429` (rate/concurrency limit exceeded).

---

## 3. Dataset Import History APIs

### `GET /api/v1/datasets/imports`

Lists past dataset imports sorted newest-first (`importedAt` descending) with bounded pagination and safe metadata only.

**Query Parameters**
- `datasetId` (optional, max 80 chars)
- `status` (optional): `completed` | `completed_with_warnings` | `duplicate_skipped` | `failed`
- `search` (optional, max 160 chars)
- `limit` (optional integer `1..100`, default `25`)
- `offset` (optional integer `0..100000`, default `0`)

Returns `400 Bad Request` for invalid `status`, `limit`, or `offset`.

### `GET /api/v1/datasets/imports/:importId`

Returns the single `DatasetImportRecord` for `importId`, or `404 Not Found` if unknown (`400` if malformed identifier).

---

## 4. Extended Security Event API

### `GET /api/v1/events`

Preserves all existing filters (`severity`, `status`, `search`) and default array response shape while adding public-dataset filtering and optional bounded pagination:

- `origin` — `SIMULATED` | `PUBLIC_DATASET` | `LOCAL_TELEMETRY` | `EXTERNAL_THREAT_INTEL` | `AI_GENERATED`
- `datasetId` — matches `event.datasetMeta.datasetId`
- `importId` — matches `event.datasetMeta.importId`
- `limit` — optional integer `1..500`
- `offset` — optional integer `0..100000`

Historical `PUBLIC_DATASET` events are never silently discarded by a current-time cutoff.

---

## 5. Extended Detection & Rule Configuration APIs

### `GET /api/v1/detections`

Preserves all existing filters (`severity`, `category`, `status`, `timeRange`, `sourceIp`, `ruleName`, `search`, `sortBy`, `sortOrder`) and adds:

- `origin` — filter detections strictly by `DataOrigin` (e.g. `SIMULATED` or `PUBLIC_DATASET`)
- `datasetId` — filter detections whose `datasetMeta.datasetIds` contains `datasetId`
- `importId` — filter detections whose `datasetMeta.importIds` contains `importId`

Reading detections is strictly read-only and idempotent (never duplicates alerts or incidents).

### `GET /api/v1/detections/:id`

Returns full detection detail including `datasetMeta`, `originalTimestampsSample`, `uncertaintyNote`, correlated events, matching rule, and linked incident.

### `GET /api/v1/detections/rules`

Returns all 14 detection rules (11 `SIM-RULE-*` simulated rules and 3 `PUB-RULE-SSH-*` public dataset rules), including `origin`, `isSimulated`, `conditions`, `mitreTechnique`, and `thresholdConfig` where configurable.

*(Legacy alias `GET /api/v1/detection/rules` and toggle endpoint `PATCH /api/v1/detection/rules/:id` remain preserved for backward compatibility.)*

### `PATCH /api/v1/detections/rules/:ruleId/threshold`

Updates configurable threshold parameters for public dataset rules **only**:
- Allowed rule IDs: `PUB-RULE-SSH-001`, `PUB-RULE-SSH-002`, `PUB-RULE-SSH-003`
- Simulated rules (`SIM-RULE-*`) are rejected with `400 Bad Request`.
- Unknown rule IDs return `404 Not Found`.

**Allowed Request Body Fields (JSON)**

| Field | Type | Allowed Bounds |
| --- | --- | --- |
| `minCount` | integer | `2` to `100` |
| `windowMinutes` | integer | `1` to `60` |

- At least one of `minCount` or `windowMinutes` is required.
- Any attempt to send immutable or unsupported fields (`id`, `origin`, `isSimulated`, `severity`, `mitreTechnique`, `enabled`, etc.) is rejected with `400 Bad Request`.
- Every successful update appends an audit log entry (`action: "detection_rule.threshold.updated"`, `origin: "PUBLIC_DATASET"`, `isSimulated: false`) recording actor, rule ID, previous threshold, new threshold, and timestamp.

**Example Request**

```json
PATCH /api/v1/detections/rules/PUB-RULE-SSH-001/threshold
{
  "minCount": 4,
  "windowMinutes": 10
}
```

---

## 6. Incident API Compatibility

### `GET /api/v1/incidents` & `GET /api/v1/incidents/:id`

- Preserves `PUBLIC_DATASET` origin, `isSimulated: false`, `PUB-INC-*` IDs, `linkedDetectionIds`, `datasetMeta` (including `historicalDisclosure` and `timestampYearInferred`), investigation dossiers, and advisory-only response workflows (`isSimulatedDecision: false`).
- `GET /api/v1/incidents` supports additive query filters: `origin`, `datasetId`, `importId`.
- `POST /api/v1/detections/:id/incidents` escalates `PUB-DET-*` alerts into `PUB-INC-*` incidents (`201 Created`) and blocks duplicate escalation (`409 Conflict`).
