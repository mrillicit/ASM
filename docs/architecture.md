# ASM Platform — Architecture

> **Last updated**: 2026-04-10
> **Compliance audit**: conducted against asm-architecture-plan.md, asm-incremental-delivery-plan.md, asm-pitfalls.md
> **Test suite**: 126 tests, 0 failures

---

## Overview

The ASM (Attack Surface Management) platform is a Python 3.12 async pipeline that discovers, enumerates, and tracks an organisation's external attack surface. It stores all findings in PostgreSQL using a **stable fingerprint** deduplication model so results accumulate across scans rather than reset each run.

All tools (subfinder, nmap, nuclei) run **inside Docker containers**. The API is non-blocking — `POST /scans` returns immediately with a scan ID; execution happens asynchronously via a Redis-backed ARQ worker pool (4 replicas).

---

## Full Orchestrator Diagram

```
┌─────────────────────────────────────────────────────────────────────────┐
│                          CLIENT / OPERATOR                               │
│                                                                         │
│  Browser → http://localhost:3000  (React Dashboard)                     │
│  curl   → http://localhost:8000   (REST API)                            │
│                                                                         │
│  POST /scans  {"targets": ["example.com"], "mode": "full",              │
│               "stages": ["discovery","vuln_scan"],                      │
│               "tools": ["subfinder"]}                                   │
└────────────────────────────────┬────────────────────────────────────────┘
                                 │  HTTPS + X-API-Key header
                                 ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                       FastAPI  (src/api.py)                              │
│                                                                         │
│  CORS: allows http://localhost:3000                                     │
│  Auth: require_api_key()  →  401 if header missing or wrong             │
│  Validation: Pydantic field_validators  →  422 on bad input             │
│                                                                         │
│  POST  /scans                  create ScanRun + enqueue to Redis        │
│  GET   /scans/{id}             ScanRun status + total_findings          │
│  GET   /scans/{id}/findings    paginated Finding list (limit/offset)    │
│  GET   /assets                 paginated Asset list (filterable)        │
│  GET   /assets/{id}/findings   all findings for one asset (M7)         │
│  POST  /assets                 pre-seed asset inventory                 │
│  GET   /findings               global findings with ?severity/?tool     │
│  GET   /tools                  tool registry list                       │
│  PATCH /tools/{name}           enable / disable a tool                  │
│  GET   /health                 liveness probe (no auth)                 │
└──────────────────┬──────────────────────────────────────────────────────┘
                   │  enqueue_job("run_scan_task", ...) → Redis
                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     Redis Task Queue  (ARQ)                              │
│                                                                         │
│  Broker: redis://redis:6379/0                                           │
│  Job: run_scan_task(scan_run_id, targets, mode, stages, tools_filter)   │
│  Timeout: 86400s (24h) per job  ← required for full nuclei scans       │
└──────────────────┬──────────────────────────────────────────────────────┘
                   │  4 concurrent ARQ workers pull jobs
                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│               worker-tier1 pool  (src/queue/tasks.py)                   │
│               deploy.replicas: 4  in docker-compose.yml                 │
│                                                                         │
│  WorkerSettings.functions = [run_scan_task]                             │
│  WorkerSettings.max_jobs  = 4                                           │
│                                                                         │
│  run_scan_task():                                                       │
│   1. Look up existing ScanRun by pre-created ID (avoids duplicate row)  │
│   2. Call run_scan(existing_scan_run_id=...) in engine                  │
│   3. On exception → mark scan_run as "failed"                           │
└──────────────────┬──────────────────────────────────────────────────────┘
                   │
                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    Scan Engine  (src/engine.py)                          │
│                                                                         │
│  run_scan(targets, mode, stages, tools_filter, session,                 │
│           existing_scan_run_id=None)                                    │
│                                                                         │
│  1. Validate requested stages against STAGE_ORDER                       │
│  2. load_tools()          — read tools/*.yaml, apply tools_filter       │
│  3. sync_tool_registry()  — upsert tool_registry rows in DB            │
│  4. Use existing ScanRun (pre-created by API) OR create new             │
│  5. update_scan_run_status → "running"                                  │
│  6. upsert_asset() × N    — one Asset row per seed target               │
│  7. add_scan_target() × N — link assets to scan (origin="seed")        │
│  8. Warn if vuln_scan requested without discovery or prior assets       │
│  9. For each stage in STAGE_ORDER (filtered):                           │
│       collect_assets_for_stage()  — pick targets for this stage         │
│       For each tool in stage:                                           │
│         create_tool_execution()                                         │
│         run_tool()               — subprocess + timeout                 │
│         normalize_output()       — parse + upsert findings              │
│         complete_tool_execution()                                       │
│       register_discovered_assets() — promote assets for next stage      │
│  10. update_scan_run_status → "completed" / "failed"                   │
│                                                                         │
│  Returns: {scan_run_id, status, stage_results, total_findings,          │
│            warnings}                                                    │
└───────┬──────────────────────────────────────────────────────┬──────────┘
        │                                                      │
        ▼                                                      ▼
┌───────────────────────┐                    ┌────────────────────────────┐
│  Stage Gate           │                    │  YAML Plugin Loader        │
│  src/stage_gate.py    │                    │  src/tool_loader.py        │
│                       │                    │                            │
│  STAGE_ORDER:         │                    │  • Reads tools/*.yaml      │
│   discovery           │                    │  • Validates required keys │
│   enumeration         │                    │  • Skips enabled: false    │
│   vuln_scan           │                    │  • Returns list sorted by  │
│                       │                    │    tier then name          │
│  collect_assets_for_stage():               │                            │
│   discovery  → seed assets                 │  Active descriptors:       │
│   enumeration→ domain assets               │   tools/subfinder.yaml     │
│   vuln_scan  → https:// prefixed URLs      │   tools/nmap.yaml          │
│                                            │   tools/nuclei.yaml        │
│  register_discovered_assets():             └────────────────────────────┘
│   • queries findings linked to stage
│   • adds new assets as origin="discovered"
│   • feeds next stage's asset pool
└───────┬───────────────────────────────────────────────────────────────
        │
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                   Tool Executor  (src/tool_executor.py)                  │
│                                                                         │
│  run_tool(descriptor, targets, mode):                                   │
│   • writes targets list to NamedTemporaryFile                           │
│   • substitutes {{targets_file}} in mode_profile args                  │
│   • runs asyncio subprocess with asyncio.wait_for(timeout_seconds)      │
│   • on_timeout: kills process, logs warning, marks as skipped/failed    │
│   • on_nonzero_exit: skip or fail per descriptor config                 │
│   • returns raw stdout lines                                            │
│                                                                         │
│  Tool subprocess examples:                                              │
│   subfinder -dL /tmp/xxx -all -json -silent                             │
│   nmap -iL /tmp/xxx -p- -sV -oX -                                       │
│   nuclei -l /tmp/xxx -severity low,medium,high,critical -jsonl -nc      │
└───────┬─────────────────────────────────────────────────────────────────┘
        │ raw JSONL stdout
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                   Normalizer  (src/normalizer.py)                        │
│                                                                         │
│  normalize_output(raw_lines, descriptor, scan_run_id, session):         │
│                                                                         │
│  For each JSONL line:                                                   │
│   • json.loads(line)                                                    │
│   • extract asset_value via descriptor.output_parser.asset_field        │
│   • infer actual_asset_type: url if starts with http(s)://, else domain │
│   • extract actual_severity: info.severity → severity → descriptor default│
│   • upsert_asset(session, type, value)                                  │
│   • build_fingerprint(tool_name, asset_value, finding_type)             │
│   • _render_title(template, record)  — flattens nested dicts            │
│   • build_ocsf_event(descriptor, record, title)  — OCSF 1.1 event      │
│   • upsert_finding(...)  — ON CONFLICT bump source_count + update ocsf  │
│                                                                         │
│  ⚠ KNOWN ISSUES (see Future Work section):                             │
│   • ocsf.time is ISO 8601 string — must be epoch milliseconds          │
│   • ocsf.finding.uid not set to fingerprint                             │
│   • ocsf.severity_id is constant per tool — must be per-finding        │
│   • ocsf.unmapped field not generated                                   │
└───────┬─────────────────────────────────────────────────────────────────┘
        │
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                  Repositories  (src/repositories.py)                     │
│                                                                         │
│  build_fingerprint(tool, asset, finding_type)                           │
│   → sha256(f"{tool}:{asset}:{finding_type}")  ← NO scan_run_id         │
│                                                                         │
│  upsert_asset(session, type, value)                                     │
│   → INSERT ... ON CONFLICT (value) DO UPDATE updated_at                 │
│                                                                         │
│  upsert_finding(session, asset_id, scan_run_id, ...)                   │
│   → INSERT ... ON CONFLICT (asset_id, fingerprint)                      │
│      DO UPDATE SET source_count+1, last_seen, ocsf                     │
│   → confidence = low(1) | medium(2-3) | high(≥4)  (recalculated live)  │
│                                                                         │
│  create_scan_run / update_scan_run_status / create_tool_execution /     │
│  complete_tool_execution / add_scan_target / sync_tool_registry         │
└───────┬─────────────────────────────────────────────────────────────────┘
        │
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     PostgreSQL  (port 5432)                              │
│                                                                         │
│  assets          UNIQUE(value)           — domain / ip / url inventory  │
│  scan_runs       status lifecycle        — pending→running→completed    │
│  scan_targets    FK scan_run + asset     — origin: seed | discovered    │
│  tool_executions FK scan_run             — raw_output JSONB per tool    │
│  findings        UNIQUE(asset_id, fingerprint)                          │
│                  source_count / confidence / ocsf JSONB / detail JSONB  │
│  tool_registry   UNIQUE(name)            — live tool manifest           │
└─────────────────────────────────────────────────────────────────────────┘
        ▲
        │ REST API reads
        │
┌─────────────────────────────────────────────────────────────────────────┐
│                  Dashboard  (dashboard/ — React + Vite)                  │
│                  Served by Node 20 on port 3000                          │
│                                                                         │
│  Dashboard page  — asset count, finding count, API health               │
│  Scans page      — trigger new scan (targets, mode, stage checkboxes)   │
│  Scan Detail     — status table + findings with severity badges          │
│  Findings page   — paginated list, filter by ?severity and ?tool        │
│  Tools page      — tool registry, Enable/Disable toggle (PATCH /tools)  │
│                                                                         │
│  API key from VITE_API_KEY env var — never hardcoded in source          │
│  CORS: API allows requests from http://localhost:3000                   │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Stage-Gate Pipeline

```
  User Input: targets = ["example.com"]
  Stages: ["discovery", "enumeration", "vuln_scan"]
                       │
                       ▼
        ┌──────────────────────────┐
        │  STAGE 1: discovery      │
        │  Tool: subfinder (tier 1)│
        │  Input:  seed domains    │
        │  Cmd:    subfinder -dL   │
        │          targets -all    │
        │          -json -silent   │
        │  Output: subdomains JSONL│
        └──────────┬───────────────┘
                   │ register_discovered_assets()
                   │ new subdomains → scan_targets (origin=discovered)
                   ▼
        ┌──────────────────────────┐
        │  STAGE 2: enumeration    │
        │  Tool: nmap (tier 1)     │
        │  Input:  all domain      │
        │          assets in scan  │
        │  Cmd:    nmap -iL        │
        │          targets -p-     │
        │          -sV -oX -       │
        │  Output: open ports      │
        └──────────┬───────────────┘
                   │ register_discovered_assets()
                   │ new IPs → scan_targets (origin=discovered)
                   ▼
        ┌──────────────────────────┐
        │  STAGE 3: vuln_scan      │
        │  Tool: nuclei (tier 1)   │
        │  Input:  domains as      │
        │          https:// URLs   │
        │  Cmd:    nuclei -l       │
        │          targets         │
        │          -severity ...   │
        │          -jsonl -nc      │
        │  Output: vulns JSONL     │
        └──────────────────────────┘
                   │
                   ▼
        ┌──────────────────────────┐
        │  Findings in PostgreSQL  │
        │  Dedup: fingerprint      │
        │  Re-scan: source_count++ │
        │  OCSF 1.1 inline event   │
        └──────────────────────────┘
```

---

## Component Map

| File | Role |
|------|------|
| `src/api.py` | FastAPI routes, Pydantic validation, auth, CORS, Redis enqueue, tool registry endpoints |
| `src/engine.py` | Scan orchestrator — stage loop, stage/tool filters, warnings, existing_scan_run_id support |
| `src/stage_gate.py` | `STAGE_ORDER`, `collect_assets_for_stage()`, `register_discovered_assets()`, `group_tools_by_stage()` |
| `src/tool_loader.py` | Reads `tools/*.yaml`, validates required fields, skips disabled, returns sorted list |
| `src/tool_executor.py` | Writes targets to tempfile, substitutes `{{targets_file}}`, asyncio subprocess with `wait_for()` timeout |
| `src/normalizer.py` | Parses JSONL, infers asset type/severity, renders title, builds OCSF events, upserts findings |
| `src/repositories.py` | All DB operations — fingerprint SHA-256, upserts with ON CONFLICT, confidence scoring |
| `src/models.py` | SQLAlchemy 2.x async models — 6 tables |
| `src/database.py` | Async engine + `AsyncSessionLocal` factory |
| `src/queue/tasks.py` | ARQ `run_scan_task()` + `WorkerSettings` (max_jobs=4, job_timeout=86400) |
| `tools/subfinder.yaml` | Discovery tool — passive subdomain enumeration (tier 1) |
| `tools/nmap.yaml` | Enumeration tool — port scanning and service detection (tier 1) |
| `tools/nuclei.yaml` | Vuln scan tool — template-based vulnerability detection, OCSF class 2004 (tier 1) |
| `worker/Dockerfile` | Shared image: Python 3.12 + subfinder v2.6.3 + nmap + nuclei v3.6.0 |
| `dashboard/` | React + Vite SPA — Dashboard, Scans, Findings, Tools pages |
| `migrations/` | Alembic async migrations |
| `tests/` | pytest-asyncio suite — 126 tests, 0 failures |

---

## Data Model

```
assets
  id UUID PK
  type VARCHAR(50)          -- "domain" | "ip" | "url"
  value TEXT UNIQUE
  tags JSONB
  created_at / updated_at TIMESTAMPTZ

scan_runs
  id UUID PK
  status VARCHAR(20)        -- pending | running | completed | failed | cancelled
  mode VARCHAR(10)          -- "full" | "quick"
  config JSONB              -- {stages: [...], tools: [...]}
  started_at / finished_at / created_at TIMESTAMPTZ

scan_targets                -- which assets were seeded into which scan
  scan_run_id UUID FK
  asset_id UUID FK
  origin VARCHAR(20)        -- "seed" | "discovered"
  PK (scan_run_id, asset_id)

tool_executions
  id UUID PK
  scan_run_id UUID FK
  tool_name / stage / tier
  chunk_index / chunk_total (columns present; chunking not yet implemented — see Future Work)
  status VARCHAR(20)        -- pending | running | completed | errored | skipped
  raw_output JSONB          -- full stdout captured for debugging
  error_msg TEXT
  started_at / finished_at TIMESTAMPTZ

findings
  id UUID PK
  asset_id UUID FK
  scan_run_id UUID FK       -- first scan that discovered this finding
  tool_name / finding_type / severity
  title TEXT
  detail JSONB              -- tool-specific extra fields (template-id, ip_addresses, etc.)
  ocsf JSONB                -- OCSF 1.1 event (has known format bugs — see Future Work)
  fingerprint TEXT          -- sha256(tool:asset:finding_type)  UNIQUE + STABLE
  source_count INTEGER      -- increments on each re-discovery
  confidence VARCHAR(10)    -- low(1) | medium(2-3) | high(≥4)
  sources JSONB
  first_seen / last_seen TIMESTAMPTZ
  UNIQUE(asset_id, fingerprint)

tool_registry
  id UUID PK
  name VARCHAR(100) UNIQUE
  stage / version / enabled
  config JSONB              -- full descriptor snapshot from tools/*.yaml
```

---

## YAML Plugin Schema

Every file in `tools/*.yaml` drives the entire tool integration — **no code change needed** to add a new tool:

```yaml
name: subfinder           # unique tool identifier
version: "2.6.3"
enabled: true
tier: 1                   # 1=core (always-running), 2=specialist (on-demand, not yet implemented)
stage: discovery          # discovery | enumeration | vuln_scan

execution:
  input_type: domain
  batch_input: true
  chunk_size: 200         # ⚠ target chunking not yet implemented — see Future Work
  timeout_seconds: 3600
  output_format: jsonl
  mode_profiles:
    full:
      args: ["-dL", "{{targets_file}}", "-all", "-json", "-silent"]
    quick:
      args: ["-dL", "{{targets_file}}", "-json", "-silent"]

output_parser:
  type: jsonl
  asset_field: host         # JSON key holding the asset value
  asset_type: domain
  finding_type: subdomain
  severity: info
  title_template: "Subdomain discovered: {{host}}"
  detail_fields: [ip_addresses, sources]

error_handling:
  on_timeout: skip
  on_nonzero_exit: skip
  max_retries: 0

ocsf:
  class_uid: 4003
  class_name: "DNS Activity"
  category_uid: 4
  activity_id: 1
  severity_id: 1            # ⚠ currently constant — must be per-finding — see Future Work
  status_id: 1
  field_mappings:
    src_endpoint.hostname: host
    metadata.product.name: subfinder
    finding.title: "{{title}}"
```

---

## Fingerprint Deduplication

```
fingerprint = sha256(f"{tool_name}:{asset_value}:{finding_type}")
```

- **Stable across scans** — `scan_run_id` is NOT part of the hash
- `scan_run_id` on a finding = the **first** scan that discovered it
- On re-discovery: `source_count++`, `last_seen` updated, `ocsf` refreshed
- Confidence auto-promotes: `1→low`, `2–3→medium`, `≥4→high`

---

## Docker Services

All tools and services run inside Docker. Nothing needs to be installed on the host.

| Service | Image / Build | Role | Port |
|---------|--------------|------|------|
| `db` | `postgres:16` | PostgreSQL database | 5432 |
| `redis` | `redis:7-alpine` | ARQ task queue broker | 6379 |
| `migrate` | `worker/Dockerfile` | One-shot `alembic upgrade head` | — |
| `api` | `worker/Dockerfile` | FastAPI + uvicorn | 8000 |
| `worker-tier1` | `worker/Dockerfile` | 4× ARQ worker replicas | — |
| `dashboard` | `node:20-alpine` | React + Vite dev server | 3000 |

The shared `worker/Dockerfile` installs:
- Python 3.12 + all pip dependencies
- `subfinder` v2.6.3
- `nmap` (from apt)
- `nuclei` v3.6.0

---

## Security

- All routes (except `/health`) require `X-API-Key` header → `401` if missing or wrong
- API key read from `API_KEY` env var (default `changeme` — always override in production)
- CORS restricted to `http://localhost:3000` and `http://127.0.0.1:3000`
- No secrets in source files or YAML descriptors
- Target files written via `tempfile.NamedTemporaryFile` — no path injection
- Docker socket mounted in worker container with documented warning (required for future Tier 2)

---

## Milestone Status

| # | Milestone | Status | Notes |
|---|-----------|--------|-------|
| M1 | DB models + async repo + Subfinder | ✅ Done | |
| M2 | YAML plugin loader + Nmap | ✅ Done | |
| M2.5 | Redis worker queue (ARQ, 4 replicas) | ✅ Done | |
| M3 | FastAPI REST API + auth + Redis enqueue | ✅ Done | Health check incomplete (see Future Work) |
| M4 | OCSF 1.1 inline mapping | ⚠ Partial | OCSF format has known bugs (see Future Work) |
| M5 | 3-stage pipeline + Nuclei | ⚠ Partial | Core pipeline done; Tier 2 (wpscan) not implemented |
| M6 | Multi-target, stage/tool filters, pre-seeding | ✅ Done | |
| M7 | Dedup validation + asset/finding filter endpoints | ✅ Done | |
| M8 | Minimal React dashboard | ✅ Done | |
| M9 | Hardening (logging, health, orphan recovery) | 🔲 Planned | |
| M10 | Zero-code new tool integration (httpx) | 🔲 Planned | |

---

## Known Issues & Compliance Gaps

The following issues were identified in the architecture compliance audit (2026-04-10).

### Critical — OCSF Format Bugs (blocks M4 gate)

| # | Issue | Location | Impact |
|---|-------|----------|--------|
| O-1 | `ocsf.time` is ISO 8601 string — must be epoch milliseconds (`int * 1000`) | `src/normalizer.py:42` | SIEM ingestion failure |
| O-2 | `ocsf.finding.uid` never set to fingerprint | `src/normalizer.py:29-73` | No cross-scan traceability |
| O-3 | `ocsf.severity_id` is a constant per tool, not per-finding | `src/normalizer.py:40` | All findings show same severity in OCSF |
| O-4 | `ocsf.unmapped` field not generated — tool detail fields outside `field_mappings` are discarded | `src/normalizer.py:50-72` | Data loss |
| O-5 | No OCSF export file written at scan completion | missing `ocsf_exporter.py` | M4 gate requirement not met |

### High — Missing Features

| # | Issue | Location | Impact |
|---|-------|----------|--------|
| H-1 | Target chunking not implemented — `chunk_size` in YAML is ignored | `src/engine.py:47-71` | OOM risk on large asset inventories (500+ targets) |
| H-2 | `GET /health` always returns 200 — does not check DB or tool registry | `src/api.py:123` | Silent failures undetectable |
| H-3 | No `POST /tools/reload` endpoint — YAML changes require API restart | `src/api.py` | Operational friction |
| H-4 | Tier 2 worker lifecycle not implemented — no wpscan/sqlmap | missing | M5 gate incomplete |

### Medium — Quality

| # | Issue | Location | Impact |
|---|-------|----------|--------|
| M-1 | No structured logging with duration, exit code, stderr per tool | `src/tool_executor.py` | Debugging difficult |
| M-2 | No orphan scan recovery on API restart (scans stuck in `running`) | `src/api.py` lifespan | Stale status after crash |
| M-3 | Tool output schema not validated against sample data | `src/tool_loader.py` | Silent schema drift |

---

## Future Work (Planned Fixes)

### Phase 1 — Fix OCSF Format (unblocks M4 gate)

**Priority: Critical. Must be done before forwarding events to any SIEM.**

1. **O-1: Fix `ocsf.time` to epoch milliseconds**
   - File: `src/normalizer.py:42`
   - Change: `"time": datetime.now(timezone.utc).isoformat()` → `"time": int(datetime.now(timezone.utc).timestamp() * 1000)`
   - Test: assert `ocsf["time"] > 1_000_000_000_000`

2. **O-2: Set `ocsf.finding.uid` to fingerprint**
   - File: `src/normalizer.py` in `build_ocsf_event()`
   - Change: after building event, always set `event["finding"]["uid"] = fingerprint`
   - Note: fingerprint must be passed into `build_ocsf_event()` as a parameter
   - Test: assert `ocsf["finding"]["uid"] == sha256(tool:asset:finding_type)`

3. **O-3: Map actual finding severity to `severity_id`**
   - File: `src/normalizer.py:40`
   - Change: replace constant `ocsf_cfg.get("severity_id", 1)` with a lookup:
     ```python
     SEVERITY_MAP = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
     event["severity_id"] = SEVERITY_MAP.get(actual_severity or "info", 1)
     ```
   - Test: nuclei critical finding → `severity_id == 5`

4. **O-4: Generate `ocsf.unmapped` field**
   - File: `src/normalizer.py` in `build_ocsf_event()`
   - Change: collect all `detail` keys not referenced in `field_mappings` and place in `event["unmapped"]`
   - Test: detail key not in field_mappings appears in `ocsf["unmapped"]`

5. **O-5: Write OCSF export file at scan completion**
   - Create: `src/ocsf_exporter.py` — writes `{scan_id}_ocsf.json` to `/exports` volume
   - Call from: `src/engine.py` at scan completion
   - Test: file exists after scan with zero findings (contains `[]`)
   - Add: `GET /scans/{id}/ocsf` endpoint serving the events
   - Add: `GET /scans/{id}/ocsf/export` endpoint serving the file

---

### Phase 2 — Target Chunking (unblocks safe large-scale scanning)

**Priority: High. Required before scanning targets with 200+ discovered assets.**

6. **H-1: Implement chunk_size splitting**
   - File: `src/engine.py` in `_run_stage()`
   - Change: split `targets` list into chunks of `descriptor["execution"].get("chunk_size", 200)`, call `run_tool()` and create a separate `tool_executions` row for each chunk
   - Update: `chunk_index` and `chunk_total` columns already exist in the schema — populate them
   - Test: 500 targets with chunk_size=200 → 3 tool_executions rows (200, 200, 100)

---

### Phase 3 — Operational Hardening (M9 gate)

7. **H-2: Enhance `/health` endpoint**
   - File: `src/api.py:123`
   - Change: attempt `SELECT 1` on DB; count enabled tools in `tool_registry`; return `503` if DB unreachable or registry empty
   - Test: stop DB → health returns 503; restart DB → returns 200

8. **H-3: Add `POST /tools/reload` endpoint**
   - File: `src/api.py`
   - Change: call `load_tools()` + `sync_tool_registry()` with fresh session
   - Effect: picks up YAML changes without API restart
   - Test: add a YAML file, call reload, verify tool appears in `GET /tools`

9. **M-2: Orphan scan recovery on startup**
   - File: `src/api.py` lifespan
   - Change: on startup, `UPDATE scan_runs SET status='failed' WHERE status='running'` (scans orphaned by previous crash)
   - Test: set a scan_run to `running` manually, restart API, verify it becomes `failed`

10. **M-1: Structured per-tool logging**
    - File: `src/tool_executor.py`
    - Change: emit a single structured log line after each tool run: `tool=X duration=Xs exit_code=N stderr_tail=...`
    - Test: trigger scan, check `docker logs worker-tier1` has structured lines

---

### Phase 4 — Tier 2 Workers (completes M5 gate)

11. **H-4: Tier 2 on-demand container lifecycle**
    - Scope: implement `wpscan.yaml` (tier 2) with `docker run` / cleanup logic
    - Worker manager: spin up container on job receipt, `docker stop` + `rm` in `try/finally`
    - Test: after scan, `docker ps -a | grep wpscan` returns zero results

---

### Phase 5 — New Tool Integration (M10 gate)

12. **Integrate `httpx` as Tier 1 enumeration tool**
    - Create: `tools/httpx.yaml` from actual `httpx -json` output
    - Add: `httpx` binary to `worker/Dockerfile`
    - Gate check: zero changes to `src/` — YAML only
    - OCSF class: 4001 (Network Activity)
