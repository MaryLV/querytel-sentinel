# Querytel Sentinel — Security Operations & Threat Intelligence Platform

**Querytel Sentinel** is a full-stack Security Operations Center (SOC) and Threat Intelligence workspace built with React, TypeScript, Tailwind CSS, Node.js / Express, and PostgreSQL (Neon-compatible via `pg` and Drizzle ORM). It combines clearly partitioned simulated demonstration data, user-supplied public security dataset ingestion, optional live external threat-intelligence lookups, role-based analyst authentication, and a non-executing Zero-Day Sandbox with optional server-side AI evidence synthesis.

> **Data Provenance Notice:** Querytel Sentinel strictly separates record origins (`SIMULATED`, `PUBLIC_DATASET`, `EXTERNAL_THREAT_INTEL`, `LOCAL_TELEMETRY`, and `AI_GENERATED`). Simulated demonstration records carry `isSimulated: true`, while real public-dataset imports, live provider lookups, and AI synthesis carry `isSimulated: false` and explicit provenance metadata.

---

## Live Deployment

- **Live Application:** [https://querytel-sentinel.onrender.com](https://querytel-sentinel.onrender.com)
- **Public Access:** Opens directly in unauthenticated **Read-Only Visitor Mode** so reviewers can explore dashboards, analytics, threat indicators, incident dossiers, simulated sandbox artifact reports (`SIM-SBX-*`), and a clearly labeled `READ-ONLY DEMO SAMPLE` executive report preview without signing in.
- **Protected Operations:** Mutations, audit log queries, live URL submission, external provider lookups, dataset uploads, and PDF/CSV exports require an authenticated analyst session with matching RBAC permissions.

---

## Portfolio Screenshots

Captured directly from the live Render deployment (`1600×1050` PNG) in unauthenticated **Read-Only Visitor Mode**:

### Security Operations Dashboard
![Querytel Sentinel Security Operations Dashboard](docs/screenshots/dashboard.png)
*Read-only SOC Operations Console showing simulated KPI cards, system health status, threat trend area chart, and severity distribution.*

### Threat Intelligence
![Querytel Sentinel Threat Intelligence Workspace](docs/screenshots/threat-intelligence.png)
*IOC workspace displaying indicator metrics, reputation and indicator-type distributions, intelligence-source breakdown, and provenance labels.*

### Incident Investigation
![Querytel Sentinel Incident Investigation Workspace](docs/screenshots/incident-investigation.png)
*Incident triage overview with provenance scope filters, severity breakdown, and lifecycle status distribution across active cases.*

### Zero-Day Sandbox
![Querytel Sentinel Zero-Day Sandbox](docs/screenshots/zero-day-sandbox.png)
*Safe URL & Artifact Analysis Workspace defaulting to a readable simulated artifact report (`SIM-SBX-109`), showing `AI Analysis Not Configured` on the live Render deployment and sign-in gating for live URL submissions.*

### Audit & Reporting
![Querytel Sentinel Audit and Reporting](docs/screenshots/audit-reporting.png)
*Report generator studio with locked `(Sign In Required)` export controls and the clearly labeled `READ-ONLY DEMO SAMPLE` / `SIMULATED ONLY` executive summary preview.*

---

## Capability Status

### Implemented Capabilities
- **Full-Stack SOC Workspace (8 Pages):** Security Operations Dashboard, Threat Detection, Dataset Imports, Incident Investigation, Threat Intelligence, Security Analytics, Audit & Reporting, and Zero-Day Sandbox.
- **PostgreSQL Persistence & Least-Privilege Migrations (`0001`–`0006`):** Versioned SQL migrations tracked by SHA-256 checksum in `schema_migrations`, Drizzle ORM schema mirroring, strict runtime/migration role separation (`DATABASE_URL` vs. `MIGRATION_DATABASE_URL`), append-only `audit_logs` enforcement, and automatic development-only fallback to in-memory storage when `DATABASE_URL` is unset (`SENTINEL_STORAGE_MODE=auto`).
- **Authentication, RBAC & CSRF Protection (Stages 7.5A / 7.5B):** Server-side opaque session cookies (`HttpOnly`, `SameSite=Lax`, host-only, `Secure` enforced in production), versioned `scrypt` password hashes, SHA-256 hashed session tokens, explicit four-role RBAC matrix (`tier1_analyst`, `tier2_responder`, `threat_hunter`, `soc_lead`) with default-deny semantics, and same-origin CSRF validation on state-changing routes.
- **Visitor / Read-Only Access:** Public allowlisted `GET` endpoints support safe browsing of dashboard and seeded/demo views without authentication, while sandbox queue responses strip sensitive investigation detail for unauthenticated callers.
- **Public Dataset Ingestion (Loghub OpenSSH Adapter):** Memory-only `multipart/form-data` uploads (`.log`/`.txt`, 2 MB / 5,000-record caps), strict UTF-8 validation, content deduplication, explicit historical year-inference semantics, and three configurable `PUB-RULE-SSH-*` detection rules.
- **On-Demand Threat-Intelligence Adapters:** Server-side adapters for **VirusTotal**, **AbuseIPDB**, **URLhaus**, and **AlienVault OTX** with env-gated API keys, 5-minute in-memory response caching, single-flight coalescing, per-provider cooldowns, and graceful `NOT_CONFIGURED` degradation.
- **Standalone & Linked Provider Persistence:** Successful uncached lookups persist to PostgreSQL (`threat_indicators`, `indicator_source_evidence`, `indicator_history`, and `audit_logs`) whether linked to an existing `indicatorId` or executed standalone via the Threat Intelligence panel. Existing normalized indicators preserve their ID, associations, original `origin`, and `isSimulated` flag; cached hits skip duplicate evidence writes; errors/unconfigured responses do not create IOC records.
- **Zero-Day Sandbox & Optional AI Evidence Synthesis:** Non-executing static/simulated URL and artifact analysis with safe HTTP controls, SSRF/URL credential redaction, report generation, and optional server-side Gemini AI evidence synthesis (`@google/genai`) when `GEMINI_API_KEY` is configured. In Read-Only Visitor Mode, historical simulated artifact reports (`SIM-SBX-*`) remain readable; on the live Render deployment, the Sandbox currently displays **AI Analysis Not Configured** and does not perform live AI analysis or live outbound inspection.

### Independently Verified in Deployed Environment
- **Stage 7.5A / 7.5B Authentication, RBAC & Neon Persistence:** Verified deployed migrations (`0001`–`0006`), least-privilege grants, authenticated route gating, and post-test database state.
- **AbuseIPDB Live Lookup & Standalone Persistence:** One live lookup for `1.1.1.1` returned `LIVE_RESPONSE` (`0%` abuse confidence, `358` community reports) and persisted to PostgreSQL with `origin = 'EXTERNAL_THREAT_INTEL'`, `is_simulated = false`, and conservative reputation `'unknown'`. *(By design, AbuseIPDB maps `score < 25 && reports > 0` to `'unknown'` rather than falsely declaring a reported IP `'clean'`.)*

### Implemented but Not Yet Independently Live-Verified
- **Live external API connectivity** for **VirusTotal**, **URLhaus**, and **AlienVault OTX** (verified via mocked unit/contract tests only; requires valid provider API keys in your deployment environment).
- **Live server-side Gemini AI synthesis** inside Zero-Day Sandbox (requires `GEMINI_API_KEY` in the runtime environment).
- **Optional live outbound Sandbox website inspection** (disabled by default via `SANDBOX_LIVE_INSPECTION_ENABLED=false`).
- **Live PostgreSQL integration test suite** (`server/db/postgresIntegration.test.ts`, which requires an isolated `TEST_DATABASE_URL`).

### Deferred / Planned Capabilities (Not Implemented)
- **Continuous external threat-intelligence feed polling** (only on-demand lookups and Sandbox correlation exist today).
- **Splunk / machine-to-machine (M2M) telemetry ingestion** (requires dedicated service-principal identity and middleware; never reuses human analyst sessions).
- **Automated containment or live infrastructure blocking** (incident response workflows remain strictly advisory).
- **Platform-wide AI-assisted triage** (the primary detection engine remains deterministic and rule-based; Gemini AI is scoped only to optional Sandbox evidence synthesis).

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| **Frontend** | React 19, TypeScript, Vite 8, Tailwind CSS 4, Recharts, Lucide React, Motion |
| **Backend** | Node.js (v22.6+ for `npm start`, v20+ for `npm run dev` via `tsx`), Express 4 |
| **Database** | PostgreSQL (Neon-compatible), `pg`, Drizzle ORM (`drizzle-orm`), versioned SQL migrations |
| **Security** | Node `crypto` (`scrypt` + SHA-256), `HttpOnly` `SameSite=Lax` sessions, RBAC, CSRF origin checks, sliding-window rate limiters, URL/credential redaction |
| **Optional Integrations** | VirusTotal v3, AbuseIPDB v2, URLhaus v1, AlienVault OTX v1, Gemini API (`@google/genai`) |

---

## Architecture Overview

```text
React SPA (src/)
   │  fetch (/api/v1/*, /api/sandbox/*) with credentials: 'same-origin'
   ▼
Express Server (server.ts)
   ├── Security headers & explicit TRUST_PROXY validation
   ├── /api/v1/auth/*      → Login / logout / session check (scrypt + opaque cookie)
   ├── /api/v1/*           → Public read-only allowlist OR RBAC + CSRF-protected routes
   └── /api/sandbox/*      → Sanitized public queue OR RBAC + CSRF-protected sandbox routes
          │
          ▼
SentinelService (server/services/sentinelService.ts)
   ├── SecurityDetectionEngine (deterministic SIM-RULE-* & PUB-RULE-SSH-* rules)
   ├── DatasetIngestionService (in-memory Loghub OpenSSH adapter)
   ├── ExternalThreatIntelRegistry (VirusTotal, AbuseIPDB, URLhaus, AlienVault OTX)
   ├── Sandbox Orchestrator (non-executing analysis + optional Gemini AI synthesis)
   └── Analytics & Report Exporter
          │
          ▼
ISentinelDataStore
   ├── PostgresSentinelDataStore (Neon/PostgreSQL via DATABASE_URL, querytel_app role)
   └── SimulatedSentinelRepository (in-memory fallback for dev/tests when DATABASE_URL is unset)
```

---

## Data Origin Partitioning

Every core record carries `origin: DataOrigin` and `isSimulated: boolean`:

- `SIMULATED` (`isSimulated: true`) — Deterministic baseline SOC demonstration corpus.
- `PUBLIC_DATASET` (`isSimulated: false`) — User-supplied public log imports (e.g., Loghub OpenSSH logs; never bundled in the repository).
- `EXTERNAL_THREAT_INTEL` (`isSimulated: false`) — Live responses from VirusTotal, AbuseIPDB, URLhaus, or AlienVault OTX.
- `AI_GENERATED` (`isSimulated: false`) — Optional server-side Gemini AI evidence synthesis in Zero-Day Sandbox.
- `LOCAL_TELEMETRY` (`isSimulated: false`) — Schema partition used for internal auth/telemetry audit entries and reserved for future M2M/sensor ingestion.

---

## Database Migrations (`0001`–`0006`)

Migrations live in `server/db/migrations/` and are tracked in `schema_migrations` by SHA-256 checksum:

| Version | File | Purpose |
| --- | --- | --- |
| `0001` | `0001_stage_7_3_core_persistence.sql` | Core tables (`dataset_catalog`, `dataset_imports`, `security_events`, append-only `audit_logs`) |
| `0002` | `0002_stage_7_3_1_least_privilege_grants.sql` | Least-privilege grants for `querytel_app` on Stage 7.3 objects |
| `0003` | `0003_stage_7_4_operational_persistence.sql` | Operational SOC, threat-intelligence, indicator evidence/history, and sandbox tables |
| `0004` | `0004_stage_7_4_least_privilege_grants.sql` | Least-privilege grants for `querytel_app` on Stage 7.4 objects |
| `0005` | `0005_stage_7_5_auth_foundation.sql` | `auth_credentials` and `auth_sessions` tables |
| `0006` | `0006_stage_7_5_auth_least_privilege_grants.sql` | Least-privilege grants (`SELECT` on credentials; `SELECT`/`INSERT`/`UPDATE` on sessions; no `DELETE`/`TRUNCATE`) |

See [`server/db/migrations/README.md`](server/db/migrations/README.md) for role separation, execution commands, and recovery policy.

---

## Project Directory Structure

```text
.
├── server.ts                                 # Express + Vite dev/prod server entry point
├── LICENSE                                   # Proprietary All Rights Reserved notice
├── SECURITY.md                               # Security architecture, controls & limitations
├── docs/
│   ├── API_REFERENCE.md                      # Endpoint access matrix and permissions
│   ├── ARCHITECTURE.md                       # System architecture and trust boundaries
│   ├── AUTH_PROVISIONING.md                  # Stage 7.5A/B auth provisioning & access notes
│   ├── DEPLOYMENT.md                         # Production configuration & Render/Neon guide
│   ├── PUBLIC_DATASET_API.md                 # Stage 6D public dataset & detection API contract
│   └── screenshots/                          # Live-deployment portfolio screenshots (PNG)
├── server/
│   ├── analytics/                            # Analytics aggregation service
│   ├── auth/                                 # Password hashing, session handling, RBAC matrix, CSRF middleware
│   ├── db/
│   │   ├── migrations/                       # Versioned SQL migrations 0001–0006 + migrations README
│   │   ├── cliCreateAuthAccount.ts           # Secure CLI account provisioning (`npm run auth:provision`)
│   │   ├── cliMigrate.ts                     # Migration runner (`npm run db:migrate`)
│   │   ├── cliSeed.ts                        # Idempotent baseline seeding (`npm run db:seed`)
│   │   ├── client.ts                         # PostgreSQL pool wrapper
│   │   ├── config.ts                         # Env resolution, TLS defaults, URL/error redaction
│   │   ├── migrator.ts                       # Checksum-verified transactional migrator
│   │   ├── schema.ts                         # Drizzle ORM schema mirror (0001–0006)
│   │   └── seed.ts                           # Idempotent DML-only baseline seeding
│   ├── detection/                            # Rule-based detection engine (`SIM-RULE-*`, `PUB-RULE-SSH-*`)
│   ├── http/                                 # Security headers, trust-proxy resolver, sliding-window limiters
│   ├── ingestion/                            # Memory-only multipart upload parser, guards, OpenSSH adapter
│   ├── intel/                                # Indicator validator & external provider adapters
│   ├── reporting/                            # Report builder & exporter
│   ├── repositories/
│   │   ├── interfaces.ts                     # Storage contracts
│   │   ├── createDataStore.ts                # Mode-aware store factory (postgres / memory)
│   │   ├── postgres/                         # PostgreSQL repositories
│   │   └── simulated/                        # In-memory repository & SIMULATED seed corpus
│   ├── routes/
│   │   ├── authRoutes.ts                     # /api/v1/auth/* (login, logout, me)
│   │   ├── sentinelRoutes.ts                 # /api/v1/* REST endpoints
│   │   └── sandboxRoutes.ts                  # /api/sandbox/* REST endpoints
│   ├── sandbox/                              # Non-executing inspection modules, safe HTTP client, Gemini analyst
│   └── services/
│       └── sentinelService.ts                # Core business orchestration service
├── src/
│   ├── assets/images/                        # UI assets
│   ├── components/                           # Domain UI modules (analytics, audit, auth, dashboard, datasets, detections, incidents, intelligence, layout, sandbox, ui)
│   ├── config/                               # Navigation & theme constants
│   ├── context/                              # AuthContext (session & permission gating)
│   ├── hooks/                                # Data-fetching hooks
│   ├── pages/                                # All 8 Sentinel page views
│   ├── services/apiClient.ts                 # Typed HTTP client
│   ├── shared/types/security.ts              # Shared TypeScript models (frontend & backend)
│   ├── utils/                                # Dashboard metric helpers
│   ├── App.tsx
│   ├── index.css
│   └── main.tsx
├── .env.example                              # Safe server-side environment variable template (no secrets)
├── index.html
├── metadata.json
├── package.json
├── tsconfig.json
└── vite.config.ts
```

---

## API Overview

- **Authentication (`/api/v1/auth`):** `POST /login`, `POST /logout`, `GET /me`.
- **Public Read-Only Allowlist (`GET`):** `/api/v1/health`, `/api/v1/profile`, `/api/v1/notifications`, `/api/v1/overview`, `/api/v1/datasets`, `/api/v1/datasets/imports`, `/api/v1/datasets/imports/:importId`, `/api/v1/events`, `/api/v1/detection/rules`, `/api/v1/detections`, `/api/v1/detections/rules`, `/api/v1/detections/:id`, `/api/v1/incidents`, `/api/v1/incidents/:id`, `/api/v1/intelligence`, `/api/v1/intelligence/workspace`, `/api/v1/intelligence/providers`, `/api/v1/intelligence/:id`, `/api/v1/analytics`, `/api/v1/reports`, `/api/v1/sandbox`, and sanitized summary queue `GET /api/sandbox/investigations`.
- **Protected Routes:** All state-changing routes and sensitive reads (`audit`, sandbox investigation detail/reports, dataset imports, provider lookups, rule threshold updates, incident workflows, report exports) enforce authenticated sessions, explicit RBAC permissions, and same-origin CSRF checks on writes.

See [`docs/PUBLIC_DATASET_API.md`](docs/PUBLIC_DATASET_API.md) for full Stage 6D dataset and detection contracts and [`docs/AUTH_PROVISIONING.md`](docs/AUTH_PROVISIONING.md) for authentication and provisioning details.

---

## Local Setup & Deployment Overview

### Prerequisites
- **Node.js v22.6+** for production (`npm start` native TypeScript execution of `server.ts`); **Node.js v20+** works for `npm run dev` via `tsx`.
- **npm** (or Bun using the bundled lockfile).
- **PostgreSQL / Neon** (required in `NODE_ENV=production`; optional in development).

### Environment Configuration
Copy `.env.example` to `.env` for local configuration and keep real `.env` files out of version control. Never expose server-side secrets to the browser. Key variable groups defined in `.env.example`:
- **Storage & Roles:** `SENTINEL_STORAGE_MODE`, `DATABASE_URL` (`querytel_app`), `MIGRATION_DATABASE_URL` (`querytel_migrator`), TLS/pool settings, `SENTINEL_AUTO_MIGRATE`, `SENTINEL_AUTO_SEED`, and optional `TEST_DATABASE_URL`.
- **Authentication:** `AUTH_COOKIE_SECURE` (`true` enforced when `NODE_ENV=production`), `AUTH_SESSION_TTL_SECONDS`, and login rate-limit controls.
- **HTTP Hardening & Rate Limits:** `TRUST_PROXY` (explicit hop count or subnet list; bare `true` is rejected), `SANDBOX_ANALYSIS_LEASE_MS`, provider lookup limiters, and report export limiters.
- **Optional External Providers & AI:** `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `URLHAUS_AUTH_KEY`, `ALIENVAULT_OTX_API_KEY`, `GEMINI_API_KEY`, and `SANDBOX_LIVE_INSPECTION_ENABLED` / `SANDBOX_ALLOWED_DOMAINS`.
- **Origin Matching:** `APP_URL`.

### Commands
```bash
# Install dependencies
npm install

# Development (Express API + Vite frontend on port 3000)
npm run dev

# Type-check & production build
npm run lint
npm run build

# Database migrations & idempotent demo seed (PostgreSQL mode)
npm run db:migrate
npm run db:seed

# Provision initial analyst credentials (via MIGRATION_DATABASE_URL)
npm run auth:provision -- --analyst-id <existing-analyst-id> --email <analyst-email>

# Production startup
NODE_ENV=production npm start
```

### Deployment Notes
- In production (`NODE_ENV=production`), `DATABASE_URL` is required (no silent in-memory fallback) and `AUTH_COOKIE_SECURE=false` fails startup.
- Configure `TRUST_PROXY` explicitly (for example, `1` behind a single reverse proxy/load balancer) rather than bare `true`.
- Note that existing sliding-window rate limiters and provider response caches are process-local in memory; multi-replica deployments do not share rate-limit counters or caches across instances.

---

## Testing Overview & Verification Limitations

The repository contains unit, contract, and isolated mock-harness test suites under `server/` covering storage contracts, PostgreSQL repositories (`0001`–`0006`), hardening controls, dataset ingestion/detection, authentication, RBAC/CSRF, and Sandbox logic (plus `server/db/postgresIntegration.test.ts` for optional real-DB verification via `TEST_DATABASE_URL`).

**Honest Verification Limitations:**
- Mock-harness tests verify SQL statements, transactions, grants, and service logic without requiring a live PostgreSQL server.
- External threat-intelligence tests use injected mock HTTP responses and do **not** establish live connectivity for VirusTotal, URLhaus, or AlienVault OTX.
- No automated live-credential test suite runs against production Neon or third-party vendor APIs.

---

## Documentation Index

- [`SECURITY.md`](SECURITY.md) — Security policy, implemented controls, trust boundaries, and known limitations
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System architecture, data flow, and provenance model
- [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md) — Complete REST endpoint reference and RBAC access matrix
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — Build, Neon role separation, Render deployment, and verification guide
- [`docs/AUTH_PROVISIONING.md`](docs/AUTH_PROVISIONING.md) — Migrations `0005`–`0006`, CLI credential provisioning, RBAC/CSRF overview, and cookie rules
- [`docs/PUBLIC_DATASET_API.md`](docs/PUBLIC_DATASET_API.md) — Stage 6D public dataset ingestion and detection API reference
- [`server/db/migrations/README.md`](server/db/migrations/README.md) — Migrations `0001`–`0006`, role separation, and rollback policy
- [`.env.example`](.env.example) — Safe server-side environment variable template
- [`LICENSE`](LICENSE) — Proprietary All Rights Reserved license terms

---

## License & Copyright

Copyright © 2026 Querytel Sentinel. All Rights Reserved. This repository is published for portfolio and evaluation purposes only. No permission is granted to copy, modify, distribute, sublicense, or commercially use this software without prior written permission from the copyright holder. See [`LICENSE`](LICENSE) for full terms.
