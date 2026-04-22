# ASM Platform — Architecture

> **Last updated**: 2026-04-22
> **Test suite**: 208 tests, 0 failures

---

## Overview

The ASM (Attack Surface Management) platform is a Python 3.12 async pipeline that discovers, enumerates, and tracks an organisation's external attack surface. It stores all findings in PostgreSQL using a **stable fingerprint** deduplication model so results accumulate across scans rather than reset each run.

All 9 tools run **inside Docker containers** — either as Tier 1 binaries in the shared worker image, or as Tier 2 on-demand containers pulled via the Docker socket. The API is non-blocking — `POST /scans` returns immediately with a scan ID; execution happens asynchronously via a Redis-backed ARQ worker pool (4 replicas).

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
                                 │  HTTP + X-API-Key header
                                 ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                       FastAPI  (src/api.py)                              │
│                                                                         │
│  CORS: allows http://localhost:3000 + http://127.0.0.1:3000             │
│  Auth: require_api_key()  →  401 if header missing or wrong             │
│  Validation: Pydantic field_validators  →  422 on bad input             │
│                                                                         │
│  POST  /scans            [202] create ScanRun + enqueue to Redis        │
│  GET   /scans/{id}             ScanRun status + total_findings          │
│  GET   /scans/{id}/findings    paginated findings (?tool,?severity,?domain)│
│  GET   /scans/{id}/targets     seed + discovered assets for scan        │
│  GET   /scans/{id}/tool_summary per-tool stats (status, duration, count)│
│  GET   /scans/{id}/progress    per-stage tool completion counts         │
│  GET   /assets                 paginated Asset list (?type=domain|ip|url)│
│  GET   /assets/{id}/findings   all findings for one asset               │
│  POST  /assets                 pre-seed asset inventory                 │
│  GET   /findings               global (?severity,?tool,?domain,?asset, │
│                                ?status) + count (page) + total (all)   │
│  PATCH /findings/{id}/status   update finding lifecycle status          │
│  GET   /tools                  tool registry list                       │
│  PATCH /tools/{name}           enable / disable a tool                  │
│  GET   /orgs                   list organizations                       │
│  POST  /orgs                   create organization                      │
│  GET   /orgs/{id}              get organization by id                   │
│  GET   /health                 liveness probe: DB + Redis checks        │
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
│         run_tool()               — T1 subprocess OR T2 docker run       │
│         normalize_output()       — parse + upsert findings              │
│         complete_tool_execution()                                       │
│       register_discovered_assets() — promote assets for next stage      │
│  10. update_scan_run_status → "completed" / "failed"                   │
└───────┬──────────────────────────────────────────────────────┬──────────┘
        │                                                      │
        ▼                                                      ▼
┌───────────────────────┐                    ┌────────────────────────────┐
│  Stage Gate           │                    │  YAML Plugin Loader        │
│  src/stage_gate.py    │                    │  src/tool_loader.py        │
│                       │                    │                            │
│  STAGE_ORDER:         │                    │  • Reads tools/*.yaml      │
│   discovery           │                    │  • Validates required keys │
│   permutation         │                    │  • Skips enabled: false    │
│   enumeration         │                    │  • Returns list sorted by  │
│   vuln_scan           │                    │    tier then name          │
│                       │                    │    tier then name          │
│  collect_assets_for_stage():               │                            │
│   discovery  → seed domains/IPs/URLs       │  Active descriptors (9):   │
│   enumeration→ all scan assets +           │   tools/subfinder.yaml     │
│               domains promoted to          │   tools/dnsx.yaml          │
│               http:// URLs for URL-input   │   tools/httpx.yaml         │
│               tools (katana, feroxbuster)  │   tools/naabu.yaml         │
│   vuln_scan  → all scan assets, domains    │   tools/katana.yaml        │
│               and IPs as https:// URLs     │   tools/nmap.yaml          │
│                                            │   tools/gowitness.yaml     │
│  register_discovered_assets():             │   tools/feroxbuster.yaml   │
│   discovery  → promotes domain assets +   │   tools/nuclei.yaml        │
│               IPs extracted from dnsx      └────────────────────────────┘
│               detail.a[] (A records)
│   enumeration→ promotes ip + url assets
│               so vuln_scan tools get
│               crawled endpoints from
│               katana/feroxbuster
│   vuln_scan  → no-op (last stage)
└───────┬───────────────────────────────────────────────────────────────────
        │
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                   Tool Executor  (src/tool_executor.py)                  │
│                                                                         │
│  run_tool(descriptor, targets, mode, scan_run_id, execution_id,         │
│           session) → dispatches to _run_tier1 or _run_tier2             │
│                                                                         │
│  _run_tier1 — T1 batch mode (batch_input: true):                        │
│   • writes targets list to NamedTemporaryFile                           │
│   • substitutes {{targets_file}} in mode_profile args                  │
│   • runs asyncio subprocess with asyncio.wait_for(timeout_seconds)      │
│   • on_timeout: kills process, marks execution as skipped               │
│   • on_nonzero_exit: skip or fail per descriptor config                 │
│   • returns raw stdout JSONL lines                                      │
│                                                                         │
│  _run_tier1_single — T1 per-target mode (batch_input: false):           │
│   • loops over each target, substitutes {{target}} in args              │
│   • if {{output_file}} in args: writes to NamedTemporaryFile, reads     │
│     it back after process exits (non-TTY workaround for feroxbuster)   │
│   • collects lines from all targets, returns concatenated list          │
│                                                                         │
│  _run_tier2 — T2 on-demand Docker container:                            │
│   • creates /exports/t2_<tool>_<id>/ subdirectory in exports volume    │
│   • writes targets.txt into subdir                                      │
│   • runs: docker run --rm --volume code_exports:/exports <image> ...   │
│   • args use /exports/<subdir>/targets.txt and output.jsonl paths      │
│   • reads output.jsonl after container exits                            │
│   • try/finally cleans up subdir regardless of outcome                 │
│                                                                         │
│  Requires Docker socket mounted in worker container for T2:             │
│   /var/run/docker.sock:/var/run/docker.sock                            │
└───────┬─────────────────────────────────────────────────────────────────┘
        │ raw JSONL / XML lines
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                   Normalizer  (src/normalizer.py)                        │
│                                                                         │
│  normalize_output(raw_lines, descriptor, scan_run_id, session):         │
│                                                                         │
│  output_format dispatch:                                                │
│   jsonl  (default) — json.loads() each line                            │
│   xml    (nmap)    — _parse_nmap_xml() → list of port record dicts     │
│                                                                         │
│  For each record:                                                       │
│   • record_filter — skip record if field != expected value              │
│     (e.g. feroxbuster: only process type=response lines)               │
│   • _get_field(record, "a.b.c") — dot-notation nested field access     │
│   • extract asset_value via output_parser.asset_field                  │
│   • infer asset_type: url if starts http(s)://, else domain            │
│   • extract severity: info.severity → severity → descriptor default    │
│   • upsert_asset(session, type, value)                                  │
│   • fingerprint_fields — if set, sha256 of those field values instead  │
│     of default sha256(tool:asset:finding_type)                         │
│     (used by port scanners to deduplicate per port, e.g. naabu)        │
│   • _render_title(template, record) — flattens nested dicts            │
│   • build_ocsf_event(descriptor, record, title) — OCSF 1.1 event      │
│   • upsert_finding(...)  — ON CONFLICT bump source_count + update ocsf │
│                                                                         │
│  ⚠ KNOWN ISSUES (see Known Issues section):                            │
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
│  build_fingerprint(tool, asset, finding_type, fp_fields=None)           │
│   → default: sha256(f"{tool}:{asset}:{finding_type}")                  │
│   → with fp_fields: sha256 of concatenated field values                │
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
│  Scan Detail     — 3 tabs:                                              │
│    Tools    — per-stage breakdown: status badge, duration, findings     │
│               count, "View →" button pre-filters Findings tab           │
│    Findings — tool + severity + domain filters; asset_value shown;     │
│               auto-refresh every 5s while scan running                  │
│    Targets  — seed vs discovered split with type badges                 │
│  Findings page   — all findings; severity + tool + domain filters;      │
│                    paginated with correct Next/Prev using total field   │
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
        ┌──────────────────────────────────────┐
        │  STAGE 1: discovery                  │
        │  Tools: subfinder (T1), dnsx (T1)    │
        │  Input:  seed domains                │
        │  subfinder: passive subdomain enum   │
        │  dnsx: DNS resolution + A records    │
        │  Output: domain assets + IPs from    │
        │          DNS A records (detail.a[])  │
        └──────────┬───────────────────────────┘
                   │ register_discovered_assets()
                   │ domain assets + dnsx IPs → scan_targets (discovered)
                   ▼
        ┌──────────────────────────────────────┐
        │  STAGE 2: enumeration                │
        │  Tools: pd-httpx, naabu, katana,     │
        │         nmap, gowitness, feroxbuster  │
        │  Input:  all scan assets +           │
        │          domains promoted to http:// │
        │  pd-httpx: HTTP probing              │
        │  naabu:    fast port scan (JSONL)    │
        │  katana:   web crawl → endpoints     │
        │  nmap:     service fingerprinting    │
        │  gowitness: screenshots (T2 Docker)  │
        │  feroxbuster: content brute-force    │
        │  Output: ip, url, port assets        │
        └──────────┬───────────────────────────┘
                   │ register_discovered_assets()
                   │ ip + url assets → scan_targets (discovered)
                   │ (katana/feroxbuster URLs feed nuclei)
                   ▼
        ┌──────────────────────────────────────┐
        │  STAGE 3: vuln_scan                  │
        │  Tools: nuclei (T1)                  │
        │  Input:  all scan assets as https:// │
        │  nuclei: template-based vuln detect  │
        │  Output: vulnerability findings      │
        └──────────────────────────────────────┘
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
| `src/api.py` | FastAPI routes, Pydantic validation, auth, CORS, Redis enqueue; `total` count for paginated findings |
| `src/engine.py` | Scan orchestrator — stage loop, stage/tool filters, T1/T2 dispatch, warnings |
| `src/stage_gate.py` | `STAGE_ORDER`, `collect_assets_for_stage()` (domain→http:// promotion), `register_discovered_assets()` (IP from dnsx A records, URLs from enumeration), `group_tools_by_stage()` |
| `src/tool_loader.py` | Reads `tools/*.yaml`, validates required fields, skips `enabled: false`, returns sorted list |
| `src/tool_executor.py` | T1 batch (`{{targets_file}}`), T1 per-target (`{{target}}`, `{{output_file}}`), T2 Docker (`docker run --rm --volume code_exports:/exports`) |
| `src/normalizer.py` | JSONL + XML parsing, `record_filter`, `fingerprint_fields`, `_get_field` dot-notation, OCSF events, upserts |
| `src/repositories.py` | Fingerprint SHA-256 (default + fp_fields), upserts with ON CONFLICT, confidence scoring |
| `src/models.py` | SQLAlchemy 2.x async models — 6 tables |
| `src/database.py` | Async engine + `AsyncSessionLocal` factory |
| `src/queue/tasks.py` | ARQ `run_scan_task()` + `WorkerSettings` (max_jobs=4, job_timeout=86400s) |
| `tools/subfinder.yaml` | discovery T1 — passive subdomain enumeration |
| `tools/dnsx.yaml` | discovery T1 — DNS resolution, A record extraction (detail.a[] → IPs) |
| `tools/httpx.yaml` | enumeration T1 — HTTP probing, tech detection |
| `tools/naabu.yaml` | enumeration T1 — fast port scanning (JSONL native, fingerprint_fields per port) |
| `tools/katana.yaml` | enumeration T1 — web crawling, endpoint discovery |
| `tools/nmap.yaml` | enumeration T1 — service version fingerprinting (XML output_format) |
| `tools/gowitness.yaml` | enumeration T2 — visual recon (screenshots, Docker container) |
| `tools/feroxbuster.yaml` | enumeration T1 — content brute-force (batch_input: false, {{output_file}}, record_filter) |
| `tools/nuclei.yaml` | vuln_scan T1 — template-based vulnerability detection, OCSF class 2004 |
| `worker/Dockerfile` | Shared image: Python 3.12 + subfinder, dnsx, httpx, naabu, katana, feroxbuster, nmap, nuclei + dirb wordlists |
| `dashboard/` | React + Vite SPA — 5 pages, domain filter, T2-aware Scan Detail |
| `migrations/` | Alembic async migrations |
| `tests/` | pytest-asyncio suite — 136 tests, 0 failures |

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
  chunk_index / chunk_total (columns present; chunking not yet implemented — see Known Issues)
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
  detail JSONB              -- tool-specific extra fields (template-id, port, a[], etc.)
  ocsf JSONB                -- OCSF 1.1 event (has known format bugs — see Known Issues)
  fingerprint TEXT          -- sha256(tool:asset:finding_type) OR sha256(fp_fields)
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

Every file in `tools/*.yaml` drives the entire tool integration — **no code change needed** to add a new T1 tool (T2 requires only `execution.image`):

### Tier 1 — batch input (default)

```yaml
name: subfinder
version: "2.6.3"
enabled: true
tier: 1
stage: discovery          # discovery | enumeration | vuln_scan

execution:
  input_type: domain
  batch_input: true         # true = single subprocess with targets file
  batch_flag: "-dL"         # flag that precedes the targets file path
  chunk_size: 200           # ⚠ chunking not yet implemented — see Known Issues
  timeout_seconds: 3600
  output_format: jsonl      # jsonl (default) | xml (nmap only)
  mode_profiles:
    full:
      args: ["-dL", "{{targets_file}}", "-all", "-json", "-silent"]
    quick:
      args: ["-dL", "{{targets_file}}", "-json", "-silent"]

output_parser:
  asset_field: host         # JSON key holding the asset value (dot-notation: a.b.c)
  asset_type: domain
  finding_type: subdomain
  severity: info
  title_template: "Subdomain discovered: {{host}}"
  detail_fields: [ip_addresses, sources]
  # Optional:
  record_filter:            # skip records where field != value
    field: type             # (used by feroxbuster: type=response only)
    value: response
  fingerprint_fields:       # custom dedup key (used by port scanners)
    - host                  # sha256(host+port) instead of default
    - port

error_handling:
  on_timeout: skip
  on_nonzero_exit: skip
  max_retries: 0

ocsf:
  class_uid: 4003
  class_name: "DNS Activity"
  category_uid: 4
  activity_id: 1
  severity_id: 1
  status_id: 1
  field_mappings:
    src_endpoint.hostname: host
    metadata.product.name: subfinder
    finding.title: "{{title}}"
```

### Tier 1 — per-target input (batch_input: false)

Used by feroxbuster — runs once per target, supports `{{target}}` and `{{output_file}}`:

```yaml
execution:
  batch_input: false        # one subprocess call per target
  chunk_size: 1
  mode_profiles:
    full:
      args: ["--url", "{{target}}", "--json", "--output", "{{output_file}}", "--silent"]
    quick:
      args: ["--url", "{{target}}", "--json", "--output", "{{output_file}}", "--depth", "1"]
```

`{{output_file}}` is a temp file that the executor creates and reads back — required for tools that don't write to stdout in non-TTY mode.

### Tier 2 — on-demand Docker container

Used by gowitness — pulled and run via host Docker socket:

```yaml
tier: 2
execution:
  image: "ghcr.io/sensepost/gowitness:latest"   # pinned version in practice
  batch_input: true
  mode_profiles:
    full:
      args: ["scan", "file", "-f", "{{targets_file}}", "--write-jsonl",
             "{{output_file}}", "--no-http"]
    quick:
      args: ["scan", "file", "-f", "{{targets_file}}", "--write-jsonl",
             "{{output_file}}", "--no-http", "--timeout", "10"]
```

T2 containers share the `exports` named volume (`code_exports`) with the worker. The executor mounts it as `/exports` in the container and writes targets + reads output through a per-execution subdirectory (`/exports/t2_<tool>_<id>/`).

---

## Fingerprint Deduplication

```
# Default (most tools):
fingerprint = sha256(f"{tool_name}:{asset_value}:{finding_type}")

# Custom (port scanners — fingerprint_fields in YAML):
fingerprint = sha256(":".join(record[f] for f in fingerprint_fields))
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
| `api` | `worker/Dockerfile` | FastAPI + uvicorn; live-mounts `src/` and `tools/` | 8000 |
| `worker-tier1` | `worker/Dockerfile` | 4× ARQ worker replicas; live-mounts `src/`, `tools/`, Docker socket | — |
| `dashboard` | `node:20-alpine` | React + Vite dev server; writes `.env` from env vars at startup | 3000 |

### Named volumes

| Volume | Purpose |
|--------|---------|
| `pg_data` | PostgreSQL data persistence |
| `exports` (= `code_exports`) | Shared workspace between worker and T2 containers; T2 tools read targets and write output here |

### Docker socket

`/var/run/docker.sock` is mounted into the `worker-tier1` container to enable Tier 2 on-demand container execution. This gives the worker host-level Docker access — do not expose the worker or API to untrusted networks.

### Live source mounts

`./src` and `./tools` are bind-mounted into `api` and `worker-tier1` containers. Code and YAML changes take effect without image rebuild — restart the container only.

### The shared `worker/Dockerfile` installs:
- Python 3.12 + all pip dependencies
- `subfinder` v2.6.3
- `dnsx` v1.2.1 (multi-arch: aarch64 + x86_64)
- `httpx` / pd-httpx (multi-arch)
- `naabu` v2.3.7 (multi-arch)
- `katana` v1.5.0 (multi-arch)
- `feroxbuster` v2.13.1 (multi-arch) + `dirb` package (wordlists at `/usr/share/dirb/wordlists/`)
- `nmap` (from apt)
- `nuclei` v3.6.0

---

## Security

- All routes (except `/health`) require `X-API-Key` header → `401` if missing or wrong
- API key read from `API_KEY` env var (default `changeme` — always override in production)
- CORS restricted to `http://localhost:3000` and `http://127.0.0.1:3000`
- No secrets in source files or YAML descriptors
- Target files written via `tempfile.NamedTemporaryFile` — no path injection
- T2 temp directories created under `/exports/t2_*/` — cleaned up in `try/finally`
- Docker socket mounted in worker container — required for T2; documented risk

---

## Milestone Status

| # | Milestone | Status | Notes |
|---|-----------|--------|-------|
| M1 | DB models + async repo + Subfinder | ✅ Done | |
| M2 | YAML plugin loader + Nmap | ✅ Done | |
| M2.5 | Redis worker queue (ARQ, 4 replicas) | ✅ Done | |
| M3 | FastAPI REST API + auth + Redis enqueue | ✅ Done | |
| M4 | OCSF 1.1 inline mapping | ⚠ Partial | Known bugs O-1 to O-5 (see below) |
| M5 | 3-stage pipeline + Tier 2 workers | ✅ Done | gowitness is first T2 tool; wpscan planned |
| M6 | Multi-target, stage/tool filters, pre-seeding | ✅ Done | |
| M7 | Dedup validation + asset/finding filter endpoints | ✅ Done | |
| M8 | Minimal React dashboard | ✅ Done | 5 pages, 3-tab Scan Detail, domain filter |
| M9 | Hardening (logging, health, orphan recovery) | 🔲 Planned | |
| Sprint 1 | dnsx + naabu | ✅ Done | DNS validation, fast port scan |
| Sprint 2 | katana + nmap enable | ✅ Done | Web crawl, service fingerprinting |
| Sprint 3 | gowitness + feroxbuster | ✅ Done | Visual recon (T2), content brute-force |
| Sprint 4 | testssl + nikto + wpscan | 🔲 Planned | TLS audit, web misconfig, WordPress |

---

## Known Issues & Compliance Gaps

### Critical — OCSF Format Bugs (blocks M4 gate)

| # | Issue | Location | Impact |
|---|-------|----------|--------|
| O-1 | `ocsf.time` is ISO 8601 string — must be epoch milliseconds | `src/normalizer.py` | SIEM ingestion failure |
| O-2 | `ocsf.finding.uid` never set to fingerprint | `src/normalizer.py` | No cross-scan traceability |
| O-3 | `ocsf.severity_id` is constant per tool, not per-finding | `src/normalizer.py` | Severity always shown as tool default |
| O-4 | `ocsf.unmapped` field not generated | `src/normalizer.py` | Tool-specific raw data discarded |
| O-5 | No OCSF export endpoint | missing `ocsf_exporter.py` | Can't stream events to SIEM |

### High — Missing Features

| # | Issue | Location | Impact |
|---|-------|----------|--------|
| H-1 | Target chunking not implemented — `chunk_size` in YAML ignored | `src/engine.py` | OOM risk on 500+ targets |
| H-2 | `GET /health` always returns 200 — no DB or tool registry check | `src/api.py` | Silent failures undetectable |
| H-3 | No `POST /tools/reload` — YAML changes need API restart | `src/api.py` | Operational friction |
| H-4 | No `GET /findings` total count on scan-specific endpoint | `src/api.py` | Scan Findings tab has no pagination |

### Medium — Quality

| # | Issue | Location | Impact |
|---|-------|----------|--------|
| M-1 | No structured logging with duration, exit code, stderr per tool | `src/tool_executor.py` | Debugging difficult |
| M-2 | No orphan scan recovery on API restart | `src/api.py` lifespan | Scans stuck `running` after crash |
| M-3 | Tool output schema not validated against sample data | `src/tool_loader.py` | Silent schema drift |

---

## Future Work

### Phase 1 — Fix OCSF Format

1. **O-1**: `"time": int(datetime.now(timezone.utc).timestamp() * 1000)` in `normalizer.py`
2. **O-2**: Set `event["finding"]["uid"] = fingerprint` in `build_ocsf_event()`
3. **O-3**: Map actual severity to `severity_id` via `{"critical":5,"high":4,"medium":3,"low":2,"info":1}`
4. **O-4**: Collect unmapped detail keys into `event["unmapped"]`
5. **O-5**: `src/ocsf_exporter.py` + `GET /scans/{id}/ocsf` endpoint

### Phase 2 — Scan Findings Pagination (H-4)

Add `total` count to `GET /scans/{id}/findings` (same COUNT query pattern as `GET /findings`).

### Phase 3 — Operational Hardening (M9)

6. **H-1**: Implement `chunk_size` splitting in `src/engine.py` `_run_stage()`
7. **H-2**: Enhance `/health` — attempt `SELECT 1`, check tool registry count, return 503 on failure
8. **H-3**: Add `POST /tools/reload` — calls `load_tools()` + `sync_tool_registry()`
9. **M-2**: On startup, fail orphaned `running` scan_runs
10. **M-1**: Structured per-tool log line after each tool run

### Phase 4 — Sprint 4 Tools

11. **testssl.sh** v3.2 — T2, vuln_scan, TLS/SSL audit
12. **nikto** v2.1.6 — T2, vuln_scan, web server misconfig
13. **wpscan** v3.8.25 — T2, vuln_scan, WordPress (conditional on tech=WordPress in findings)
