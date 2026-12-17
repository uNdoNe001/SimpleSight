# SimpleSight Backlog (Phase 1 — MVP)

Tracked in Jira: **[SMPLSGHT](https://summitcyber.atlassian.net/browse/SMPLSGHT)**.
This file mirrors the Jira structure for in-repo reference. Jira is the source of truth.

## Scope decisions (Phase 1)

- **Subject model:** investigations may target the tenant's own org **or** a third party
  (vendor/client), gated by an explicit **authorization attestation** recorded before any
  collection runs. _(Assumption pending confirmation — see SMPLSGHT-1.)_
- **Passive only:** no active probing/scanning in the MVP. Active collection is deferred
  and separately gated.
- Phases 2–4 (expanded OSINT, AI correlation, continuous monitoring, SimpleSuite
  integration) are **not** yet on the board — MVP only.

## Epics

| Key | Epic |
|---|---|
| SMPLSGHT-1 | Platform Foundation & Multi-Tenancy |
| SMPLSGHT-2 | Investigation Workspace & Organization Management |
| SMPLSGHT-3 | Digital Infrastructure Discovery (MVP Collectors) |
| SMPLSGHT-4 | Collection Framework & Job Orchestration |
| SMPLSGHT-5 | Intelligence Model, Normalization & Findings |
| SMPLSGHT-6 | Dashboards & Findings UX |
| SMPLSGHT-7 | Executive Reporting (PDF) |

## Stories

### SMPLSGHT-1 · Platform Foundation & Multi-Tenancy
- SMPLSGHT-8 — User authentication (signup, login, sessions)
- SMPLSGHT-9 — Tenant model and strict row-level isolation
- SMPLSGHT-10 — Role-based access control (Admin, Analyst, Read-only)
- SMPLSGHT-11 — Centralized secrets management for provider API keys
- SMPLSGHT-12 — Audit logging for auth and collection activity

### SMPLSGHT-2 · Investigation Workspace & Organization Management
- SMPLSGHT-13 — Organization CRUD (name, aliases, domains) · OSINT004
- SMPLSGHT-14 — Create investigation with scope and assessment type · OSINT002
- SMPLSGHT-15 — Authorization attestation gate before collection
- SMPLSGHT-16 — Discovery-plan generation from scope
- SMPLSGHT-17 — Investigation status lifecycle (draft/running/complete/partial/failed)

### SMPLSGHT-3 · Digital Infrastructure Discovery (MVP Collectors)
- SMPLSGHT-22 — WHOIS / domain registration collector · OSINT011
- SMPLSGHT-23 — DNS record enumeration collector · OSINT011
- SMPLSGHT-24 — Subdomain discovery collector · OSINT013
- SMPLSGHT-25 — Certificate transparency collector · OSINT013
- SMPLSGHT-26 — Public technology fingerprinting collector · OSINT018
- SMPLSGHT-27 — Historical / public domain records collector · OSINT012

### SMPLSGHT-4 · Collection Framework & Job Orchestration
- SMPLSGHT-18 — Background job queue and worker scaffolding
- SMPLSGHT-19 — Uniform collector adapter interface
- SMPLSGHT-20 — Per-provider rate limiting and usage accounting
- SMPLSGHT-21 — Provenance envelope for all collector results
- SMPLSGHT-28 — Partial-result and failure reporting

### SMPLSGHT-5 · Intelligence Model, Normalization & Findings
- SMPLSGHT-29 — Asset data model with org attribution
- SMPLSGHT-30 — Normalize collector output into canonical assets
- SMPLSGHT-31 — Deduplicate and consolidate discoveries
- SMPLSGHT-32 — Finding model (severity, confidence, status, evidence)
- SMPLSGHT-33 — Confirmed-vs-unverified classification

### SMPLSGHT-6 · Dashboards & Findings UX
- SMPLSGHT-34 — App shell and authentication UI
- SMPLSGHT-35 — Main dashboard with summary metrics · OSINT001
- SMPLSGHT-36 — Findings list with filters
- SMPLSGHT-37 — Finding detail with evidence
- SMPLSGHT-38 — Investigation status surfacing in UI

### SMPLSGHT-7 · Executive Reporting (PDF)
- SMPLSGHT-39 — Executive Intelligence Report template
- SMPLSGHT-40 — Server-side PDF generation
- SMPLSGHT-41 — Report download from UI

## Test-case coverage (Phase 1)

| Test case | Story |
|---|---|
| OSINT001 (Preview/summary) | SMPLSGHT-35 |
| OSINT002 (Methodology) | SMPLSGHT-14 |
| OSINT004 (Organization) | SMPLSGHT-13 |
| OSINT011 (Domain Information) | SMPLSGHT-22, -23 |
| OSINT012 (Public Domain Records) | SMPLSGHT-27 |
| OSINT013 (Domain Structure) | SMPLSGHT-24, -25 |
| OSINT018 (Technologies in Use) | SMPLSGHT-26 |

Remaining test cases (OSINT003, 005–010, 014–017, 019–023) map to Phase 2–4 and are not
yet scheduled.

## Implementation status

Landed so far: (1) the collection-framework spine + four passive collectors, (2)
persistence, auth, tenancy, and the full investigation flow, (3) an async RQ job queue,
(4) the React/TS SPA, (5) a findings layer — a deterministic rule engine that derives
triageable, evidence-backed findings from collected assets (nothing invented), classifies
each as confirmed vs. unverified, and preserves analyst triage across re-runs, and (6) the
Executive Intelligence Report — a server-side PDF (ReportLab) rendering the authorization
attestation, a number-driven executive summary, color-coded findings with their evidence,
a digital-footprint summary, and a methodology/limitations section, downloadable from the UI.

| Story | Status | Notes |
|---|---|---|
| SMPLSGHT-8 User authentication | ✅ done | signup/login/me, JWT, bcrypt (`app/api/auth.py`) |
| SMPLSGHT-9 Tenant isolation | ✅ done | every row tenant-scoped; cross-tenant test |
| SMPLSGHT-10 RBAC | ✅ done | Admin/Analyst/Read-only (`app/deps.py`, `app/api/users.py`) |
| SMPLSGHT-12 Audit logging | ✅ done | writes across auth + collection; admin read API `GET /api/audit` (filter/paginate) + Audit UI |
| SMPLSGHT-13 Organization CRUD | ✅ done | `app/api/organizations.py` |
| SMPLSGHT-14 Create investigation | ✅ done | draft → authorize → run flow |
| SMPLSGHT-15 Authorization gate | ✅ done | run blocked without attestation |
| SMPLSGHT-17 Investigation lifecycle | ✅ done | draft/running/complete/partial/failed |
| SMPLSGHT-29 Asset model + persistence | ✅ done | `app/models.py` + persisted on run |
| SMPLSGHT-19 Collector adapter interface | ✅ done | `collectors/base.py` |
| SMPLSGHT-21 Provenance envelope | ✅ done | `Provenance` on every result |
| SMPLSGHT-28 Partial/failure reporting | ✅ done | `collectors/runner.py` outcome roll-up |
| SMPLSGHT-20 Rate limiting + usage accounting | ✅ done | token-bucket per provider (`app/services/ratelimit.py`), collectors throttle, usage in run audit |
| SMPLSGHT-23 DNS records collector | ✅ done | `collectors/dns_records.py` |
| SMPLSGHT-25 Certificate transparency collector | ✅ done | crt.sh |
| SMPLSGHT-22 WHOIS / registration collector | ✅ done | RDAP (`collectors/whois_rdap.py`) |
| SMPLSGHT-27 Historical records collector | ✅ done | Wayback CDX (`collectors/historical_records.py`) |
| SMPLSGHT-24 Subdomain discovery | ✅ done | CT + passive-DNS aggregators (OTX, HackerTarget) in `collectors/passive_dns.py`; multi-source hits merge via noisy-OR |
| SMPLSGHT-26 Technology fingerprinting | ✅ done | passive DNS-signal fingerprinting (NS/MX/SPF/TXT → `technology` assets); `collectors/tech_fingerprint.py` |
| SMPLSGHT-30 Normalize to canonical assets | ✅ done | `app/services/assets.py` |
| SMPLSGHT-31 Deduplicate/consolidate | ✅ done | noisy-OR confidence merge |
| SMPLSGHT-32 Finding model | ✅ done | `Finding` + rule engine (`app/services/findings.py`), evidence envelope, triage status |
| SMPLSGHT-33 Confirmed-vs-unverified | ✅ done | `classification` per finding; confirmed = authoritative/corroborated |
| SMPLSGHT-34 App shell + auth UI | ✅ done | React/TS SPA, login/signup (`frontend/`) |
| SMPLSGHT-35 Main dashboard | ✅ done | summary tiles + recent investigations |
| SMPLSGHT-38 Investigation status in UI | ✅ done | status badges + live polling while running |
| SMPLSGHT-36 Findings list | ✅ done | findings list w/ severity + dismissed filters, triage control (`FindingsSection.tsx`) |
| SMPLSGHT-37 Finding detail / evidence | ✅ done | per-finding evidence envelope (asset refs + sources) in UI |
| SMPLSGHT-39 Exec report template | ✅ done | ReportLab Platypus template (`app/services/report.py`) |
| SMPLSGHT-40 Server-side PDF generation | ✅ done | `build_report_pdf()` → PDF bytes; pure/offline-testable |
| SMPLSGHT-41 Report download from UI | ✅ done | `GET /investigations/{id}/report.pdf`; authed blob download button |
| SMPLSGHT-16 Discovery-plan generation | ✅ done | `GET /investigations/{id}/plan` previews targets + collectors + skip reasons (`app/services/discovery.py`); shown in UI |
| SMPLSGHT-11 Secrets management | ✅ done | Fernet-encrypted tenant secret store + env fallback; admin API (`app/services/secrets.py`, `app/api/secrets.py`); resolved into collector config at run time |
| SMPLSGHT-18 Job queue | ✅ done | RQ worker; `/run` returns 202, `QUEUE_EAGER` for dev |

**Known MVP shortcuts** (tracked, not hidden): schema is now managed with **Alembic**
(`migrations/`, initial revision checked in); `alembic upgrade head` is the production path,
while `AUTO_CREATE_TABLES=true` keeps `create_all` on startup for local dev. Provider keys
are managed by the secrets manager (SMPLSGHT-11): a Fernet-encrypted per-tenant store with
an env fallback, administered via `/api/secrets` (write-only; values are never returned).
The dev encryption key in `.env.example` must be overridden in any real environment.

## Phase 2 — Deeper Passive OSINT & Posture Findings (in progress)

Epic **SMPLSGHT-42**. Same guardrails as the MVP: passive-only, authorization-gated,
evidence-backed, nothing invented; every finding stays a deterministic rule over collected
evidence with a confirmed-vs-unverified classification.

| Story | Status | Notes |
|---|---|---|
| SMPLSGHT-43 Email-security posture collector | ✅ done | `collectors/email_security.py` — DMARC / MTA-STS / BIMI / DKIM via well-known DNS names; posture findings (missing DMARC, `p=none`, missing MTA-STS, no DKIM selector) gated on MX; 7th passive keyless collector |
| SMPLSGHT-44 DNS hygiene (DNSSEC, CAA) | ✅ done | DNS collector resolves CAA + DNSKEY; `missing_caa` / `missing_dnssec` findings |
| SMPLSGHT-45 Subdomain-takeover detection | ✅ done | dependent 2nd pipeline stage; `collectors/subdomain_takeover.py` CNAME → dangling-service fingerprint; HIGH (dangling) / MEDIUM (live delegation) findings; `takeover_detection_enabled` flag |
| SMPLSGHT-46 Cloud / storage exposure hints | ✅ done | pure rule over collected assets — `cloud_storage_exposure` (S3/Blob/GCS/R2/Spaces/B2) + `third_party_footprint` summary |
| SMPLSGHT-47 Certificate hygiene over CT data | ✅ done | currently-valid certs only — over-long validity (>398d), wildcard use, distrusted issuer |
| SMPLSGHT-48 Exposure-score rollup | ✅ done | `app/services/scoring.py` 0–100 score + grade A–F; API `exposure_score`, PDF block, UI card |

**Phase 2 complete (2026-11-20):** epic SMPLSGHT-42 + all 6 stories Done. Collector registry
now has 7 primary passive keyless collectors plus a dependent subdomain-takeover enrichment
stage. Findings engine grew from 4 rules to 13 (email posture, DNS hygiene, takeover, cloud
exposure, certificate hygiene) and every investigation now carries an exposure score. 122
backend tests pass (ruff clean); frontend builds clean.

## Phase 3 — Continuous Monitoring & Change Detection

Epic **SMPLSGHT-49**. Turns one-shot investigations into a monitored footprint. Same
guardrails: passive-only, authorization-gated, deterministic — change events and alerts are
diffs/rules over stored runs, never invented.

| Story | Status | Notes |
|---|---|---|
| SMPLSGHT-50 Change-detection engine + model | ✅ done | `ChangeEvent` model + pure `diff_runs()` (asset added/removed, finding appeared/resolved/severity-changed); snapshot prior run before clear, diff fresh run; first run is baseline. Migration `a1f2c3d4e5f6` |
| SMPLSGHT-51 Changes API + timeline | ✅ done | `GET /investigations/{id}/changes` (`?latest=true`); frontend `ChangesSection` grouped "What changed" timeline |
| SMPLSGHT-52 Monitoring schedule / due-run | ✅ done | monitored flag + hourly/daily/weekly cadence; `due_investigations()`; `PATCH /investigations/{id}/monitoring`, `GET /monitoring/due`, `POST /monitoring/run-due`; `settings.monitoring_enabled` gate; migration `b2c3d4e5f6a7`; UI toggle |
| SMPLSGHT-53 Alerting on material changes | ✅ done | alerts = material change events (new high/critical finding or escalation) via `is_material()`; `GET /investigations/{id}/alerts`, `POST /alerts/{id}/acknowledge`, `GET /alerts/summary`; UI alert banner |

**Phase 3 complete (2026-11-24):** epic SMPLSGHT-49 + all 4 stories Done (0 open on board).
Re-runs now record a diff of what appeared/resolved/changed, investigations can be marked for
periodic re-collection, and material changes raise acknowledge-able alerts. 145 backend tests
pass (ruff clean); frontend builds clean.

## Phase 4 — Notifications, AI Narrative & Hardening

Epic **SMPLSGHT-54**. Closes the monitoring loop (outbound + scheduled), adds a grounded AI
narrative, and hardens the platform. Same guardrails — the AI narrative summarizes only the
deterministically-derived findings, never inventing.

| Story | Status | Notes |
|---|---|---|
| SMPLSGHT-55 CI pipeline | ✅ done | `.github/workflows/ci.yml` — backend ruff + offline pytest, frontend tsc + vite build on push/PR; deps cached; README badge |
| SMPLSGHT-56 Notification channels + delivery | ✅ done | per-tenant webhook channels (`notification_channels`, write-only HMAC secret); material alerts delivered as signed JSON on re-run via pluggable transport; admin CRUD + `/test`; migration `c3d4e5f6a7b8` |
| SMPLSGHT-57 Scheduled monitoring tick | ✅ done | shared `enqueue_due()`; `workers/monitor_tick.py` cron entrypoint ticking across tenants, idempotent |
| SMPLSGHT-58 Grounded AI narrative | ✅ done | `app/services/narrative.py` — deterministic `TemplateNarrator` (default, in PDF) + optional `ClaudeNarrator` (opt-in via configured key, forbids invention, falls back); `GET /investigations/{id}/narrative` |
| SMPLSGHT-59 Secrets admin UI | ✅ done | admin "Provider keys" page over `/api/secrets` (set/rotate/remove, never shows values); also surfaces the Claude narrative key |
| SMPLSGHT-60 Redis-backed rate limiter | ✅ done | `RedisRateLimiter` atomic Lua token-bucket shared across workers; `build_rate_limiter()` picks backend from settings; in-memory stays default/test path |

**Phase 4 complete (2026-11-25):** epic SMPLSGHT-54 + all 6 stories Done (0 open on board).
CI is green on every push; alerts now deliver to webhooks; a cron tick re-runs due monitored
investigations; reports carry a grounded narrative (optionally model-written); admins manage
provider keys and the Claude key from the UI; the rate limiter can share state across workers.
166 backend tests pass (ruff clean); frontend builds clean. Backlog now spans 60 issues across
4 phases, all Done.

## Phase 5 — Portfolio Dashboard & Operational Health

Epic **SMPLSGHT-61**. A tenant-wide rollup over everything built in Phases 1–4 — all
deterministic aggregation over stored runs/assets/findings/change-events, nothing invented, every
query tenant-scoped.

| Story | Status | Notes |
|---|---|---|
| SMPLSGHT-62 Portfolio summary | ✅ done | `app/services/portfolio.py::summarize` + `GET /api/portfolio/summary` — org counts, investigations by status, exposure-grade distribution (via compute_exposure), most-exposed investigation, tenant-wide open alerts, monitoring coverage |
| SMPLSGHT-63 Activity feed | ✅ done | `recent_activity()` + `GET /api/portfolio/activity` — recent change events across all investigations, newest run first, org + materiality annotated; `?limit`/`?material` filters |
| SMPLSGHT-64 Monitoring health | ✅ done | `monitoring_health()` + `GET /api/portfolio/monitoring-health` — fresh/due/overdue/pending per monitored investigation from the monitoring helpers, attention-first |
| SMPLSGHT-65 Exposure history + trend | ✅ done | `ExposureSnapshot` written per completed run in `run_and_persist` (migration `d4e5f6a7b8c9`); `GET /investigations/{id}/exposure-history`; frontend `ExposureTrend` sparkline |
| SMPLSGHT-66 Dashboard frontend | ✅ done | DashboardPage rollup — tiles, exposure-grade bars + most-exposed, monitoring-health table, recent-activity feed |

**Phase 5 complete (2026-11-25):** epic SMPLSGHT-61 + all 5 stories Done (0 open on board).
The platform now opens on a tenant dashboard that rolls up exposure, alerts, monitoring health,
and recent change activity across every investigation, and each investigation carries an exposure
trend over its runs. 174 backend tests pass (ruff clean over app/collectors/tests/workers);
frontend builds clean (tsc strict + vite). Backlog now spans 66 issues across 5 phases, all Done.

## Phase 6 — Deployable Platform

Epic **SMPLSGHT-67**. Packaging + ops only — no change to collection, findings, or any
guardrail. Turns the dev-only run path into a container stack with schema migration on boot, a
real periodic scheduler, and fail-fast config hardening.

| Story | Status | Notes |
|---|---|---|
| SMPLSGHT-68 Backend image + migrate-on-boot | ✅ done | `backend/Dockerfile` + `docker-entrypoint.sh` — one image, three roles (api/worker/scheduler); api runs `alembic upgrade head` before serving; non-root |
| SMPLSGHT-69 Production config hardening | ✅ done | `config.validate_production()` — refuses to boot under APP_ENV=production with dev-default secrets, create_all, or eager queue; called from lifespan + scheduler |
| SMPLSGHT-70 Real scheduler worker | ✅ done | `workers/scheduler.py` — periodic `enqueue_due` tick across tenants (default 300s), error-surviving; replaces manual run-due; injectable deps for offline tests |
| SMPLSGHT-71 Compose orchestration | ✅ done | docker-compose.yml — postgres/redis healthchecked, api/worker/scheduler + frontend, depends_on service_healthy so schema is migrated before workers run; prod-safe env; topology test |
| SMPLSGHT-72 Frontend image + reverse proxy | ✅ done | `frontend/Dockerfile` (node build → nginx) + `nginx.conf` proxying /api to the api service, SPA fallback; served on :8080 |
| SMPLSGHT-73 Deployment docs | ✅ done | `docs/deploy.md` — secrets, `docker compose up`, migrate-on-boot, scaling workers, scheduler cadence; README Deployment section |

**Phase 6 complete (2026-11-29):** epic SMPLSGHT-67 + all 6 stories Done (0 open on board).
The stack now deploys with `docker compose up --build`: Postgres + Redis + API + RQ worker +
monitoring scheduler + nginx-served frontend, schema migrated on boot via Alembic, collection on
the worker, due monitored investigations enqueued by the scheduler, and a startup check that
refuses unsafe production config. 188 backend tests pass (ruff clean over app/collectors/tests/
workers); frontend builds clean. Backlog now spans 73 issues across 6 phases, all Done.

## Phase 7 — Keyed Passive Collectors

Epic **SMPLSGHT-74**. New passive collectors that query third-party OSINT databases, each gated
by a tenant-configured provider key. Same contract as the keyless collectors: declare
required_keys, SKIP (never fail) without the key, surface the key via required_secret_names().
Still passive (provider datasets, no probing), evidence-backed, nothing invented.

| Story | Status | Notes |
|---|---|---|
| SMPLSGHT-75 Shodan DNS-domain collector | ✅ done | `collectors/shodan.py` — subdomains + A/AAAA IPs from Shodan's DNS DB; key `shodan_api_key`; `collectors/scope.py` shared host filter |
| SMPLSGHT-76 SecurityTrails subdomains | ✅ done | `collectors/securitytrails.py` — passive-DNS subdomain enumeration (APIKEY header); key `securitytrails_api_key` |
| SMPLSGHT-77 urlscan.io collector | ✅ done | `collectors/urlscan.py` — related hosts/servers/IPs from public scans (API-Key header), in-scope results only; key `urlscan_api_key` |
| SMPLSGHT-78 Register + wire plan/secrets/docs | ✅ done | added to default_collectors(); keys surface in Provider-keys UI + discovery plan (skipped-with-reason); .env.example + plan test + registry test |

**Phase 7 complete (2026-12-17):** epic SMPLSGHT-74 + all 4 stories Done (0 open on board).
Collector roster is now 10 (7 keyless always-on + 3 keyed, skipped until a key is set). Once a
tenant adds a key on the Provider-keys page, that provider runs on the next investigation and
enriches discovery (more subdomains/IPs/tech → higher noisy-OR confidence, feeds takeover
detection). 203 backend tests pass (ruff clean over app/collectors/tests/workers); frontend
builds clean. Backlog now spans 78 issues across 7 phases, all Done.
