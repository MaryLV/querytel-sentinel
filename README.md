# Querytel Sentinel — Security Operations & Threat Intelligence Platform

Stage 1 architectural foundation for **Querytel Sentinel**, an enterprise Security Operations Center (SOC) and Threat Intelligence workspace built with React, TypeScript, Tailwind CSS, Recharts, Lucide React, and Node.js / Express.

> **Important Scope Notice (Stage 1 Foundation):**
> All security events, incidents, indicators, sandbox inspection reports, risk assessments, and audit logs in this Stage 1 build are explicitly labeled **`SIMULATED`**. Querytel Sentinel does **not** monitor live infrastructure, connect to external threat intelligence feeds, or execute untrusted code in this milestone.

---

## Architecture Overview

Querytel Sentinel enforces strict separation between presentation, API transport, business services, detection logic, and replaceable data-access repositories:

```text
.
├── server.ts                                      # Node/Express + Vite dev/prod server entry point
├── server/
│   ├── detection/
│   │   └── detectionEngine.ts                     # Security event rule evaluation engine
│   ├── repositories/
│   │   ├── interfaces.ts                          # Database-agnostic repository contracts
│   │   └── simulated/
│   │       ├── seedData.ts                        # Clearly labeled SIMULATED seed corpus
│   │       └── SimulatedSentinelRepository.ts     # In-memory implementation of ISentinelDataStore
│   ├── routes/
│   │   └── sentinelRoutes.ts                      # Express /api/v1 REST endpoints
│   └── services/
│       └── sentinelService.ts                     # Business logic orchestrating store & detection
├── src/
│   ├── shared/
│   │   └── types/
│   │       └── security.ts                        # Shared TypeScript models (frontend & backend)
│   ├── config/
│   │   └── navigation.ts                          # Seven-module sidebar & hash route config
│   ├── services/
│   │   └── apiClient.ts                           # Typed HTTP client for /api/v1/*
│   ├── hooks/
│   │   └── useSentinelQuery.ts                    # Reusable async state hook (loading/error/retry)
│   ├── components/
│   │   ├── layout/                                # AppShell, collapsible Sidebar, TopBar
│   │   └── ui/                                    # PageHeader, ContentPanel, StateViews, StatusIndicators
│   ├── pages/                                     # All seven Sentinel module pages
│   │   ├── DashboardPage.tsx
│   │   ├── ThreatDetectionPage.tsx
│   │   ├── IncidentInvestigationPage.tsx
│   │   ├── ThreatIntelligencePage.tsx
│   │   ├── SecurityAnalyticsPage.tsx
│   │   ├── AuditReportingPage.tsx
│   │   └── ZeroDaySandboxPage.tsx
│   ├── App.tsx
│   ├── index.css
│   └── main.tsx
├── index.html
├── metadata.json
├── package.json
└── tsconfig.json
```

---

## Data Origin Partitioning

Every core record carries `origin: DataOrigin` and `isSimulated: boolean` so future stages can ingest real data without schema redesign:

- `SIMULATED` — Active in Stage 1 via `SimulatedSentinelRepository`.
- `LOCAL_TELEMETRY` — Reserved partition for future host/network sensor adapters.
- `EXTERNAL_THREAT_INTEL` — Reserved partition for future external IOC feeds.

---

## Implemented Modules

1. **Security Operations Dashboard** (`#dashboard`) — Workspace layout, baseline KPI navigation cards, module readiness directory, and data-origin partitioning.
2. **Threat Detection** (`#threat-detection`) — Filterable simulated security event stream paired with server-evaluated detection rules.
3. **Incident Investigation** (`#incident-investigation`) — Simulated incident triage queue and correlated investigation dossier panel.
4. **Threat Intelligence** (`#threat-intelligence`) — IOC repository supporting IP, domain, SHA-256, and CVE filtering.
5. **Security Analytics** (`#security-analytics`) — Recharts time-series and category charts alongside simulated `RiskAssessment` records.
6. **Audit & Reporting** (`#audit-reporting`) — Filterable operator audit log and Stage 2 compliance reporting roadmap.
7. **Zero-Day Sandbox** (`#zero-day-sandbox`) — Integrated static/simulated artifact analysis module inside Sentinel (non-executing inspection boundary).

---

## Backend API Endpoints (`/api/v1`)

- `GET /api/v1/health` — Platform operational status (`SIMULATED_ONLY` mode)
- `GET /api/v1/profile` — Active demonstration analyst profile and team list
- `GET /api/v1/notifications` — Simulated alert notifications
- `PATCH /api/v1/notifications/:id/read` — Mark notification acknowledged
- `POST /api/v1/notifications/read-all` — Acknowledge all notifications
- `GET /api/v1/overview` — Platform overview metrics and module readiness
- `GET /api/v1/events` — Filterable `SecurityEvent` list (supports `origin`, `datasetId`, `importId`, `limit`, `offset`, `severity`, `status`, `search`)
- `GET /api/v1/detection/rules` — Evaluated `DetectionRule` catalog (legacy alias; also available at `GET /api/v1/detections/rules`)
- `GET /api/v1/detections` — Evaluated `DetectionAlert` workspace (supports `origin`, `datasetId`, `importId`, and existing filters)
- `GET /api/v1/detections/rules` — Full `DetectionRule` catalog including `PUB-RULE-SSH-001..003` threshold configurations
- `PATCH /api/v1/detections/rules/:ruleId/threshold` — Audited threshold configuration for `PUB-RULE-SSH-001..003` (`minCount` 2–100, `windowMinutes` 1–60)
- `GET /api/v1/datasets` — Supported public dataset catalog, Loghub attribution/licensing disclosure, and ingestion safety limits
- `POST /api/v1/datasets/import` — Memory-only `multipart/form-data` upload for user-supplied public security logs (2 MB / 5,000-record limits)
- `GET /api/v1/datasets/imports` — Paginated import history (`datasetId`, `status`, `search`, `limit`, `offset`)
- `GET /api/v1/datasets/imports/:importId` — Single dataset import record lookup
- `GET /api/v1/incidents` — Incidents, linked investigations, and analysts (supports `origin`, `datasetId`, `importId`)
- `GET /api/v1/intelligence` — Filterable `ThreatIndicator` list
- `GET /api/v1/analytics` — Recharts trend series and `RiskAssessment` list
- `GET /api/v1/audit` — Filterable `AuditLog` list
- `GET /api/v1/sandbox` — Filterable `SandboxScan` list

For full Stage 6D request/response contracts, safety limits, historical timestamp semantics, and current authentication limitations, see [`docs/PUBLIC_DATASET_API.md`](docs/PUBLIC_DATASET_API.md).

---

## Running Locally (VS Code)

### Prerequisites

- **Node.js v22.6+** (required for `npm start` native TypeScript execution of `server.ts`; **Node.js v20+** works for `npm run dev` via `tsx`)
- **npm**

### Environment Configuration

No external API keys or database credentials are required to run Stage 1 (`SIMULATED_ONLY` mode). If you wish to customize runtime environment variables locally:

1. Copy the template file:
   ```bash
   cp .env.example .env
   ```
2. Optional server variables read by `server.ts` (via `dotenv/config`):
   - `PORT` — HTTP server port (defaults to `3000`).
   - `NODE_ENV` — Set to `production` when running the compiled bundle (`npm start` after `npm run build`).
   - `APP_URL` / `GEMINI_API_KEY` — Present in `.env.example` for future server-side integrations; unused in Stage 1 and never exposed to the browser.

### Installation & Local Startup

1. Install dependencies:
   ```bash
   npm install
   ```
2. Start the full-stack development server (Express API + Vite frontend on port `3000`):
   ```bash
   npm run dev
   ```
3. Open `http://localhost:3000` in your browser.
4. Type-check, build, and run in production mode:
   ```bash
   npm run lint
   npm run build
   NODE_ENV=production npm start
   ```

