# ASM Platform — User Guide

## What This Does

The ASM platform continuously discovers and tracks your organisation's external attack surface. Give it one or more seed domains; it runs passive and active recon tools in a 3-stage pipeline, deduplicates findings across every scan, and exposes all results via REST API and a web dashboard.

---

## Prerequisites

- Docker and Docker Compose
- Python 3.12 + pytest (for running tests only — **not** needed to run the platform)

All tools (subfinder, dnsx, pd-httpx, naabu, katana, nmap, gowitness, feroxbuster, nuclei) run **inside Docker** — nothing needs to be installed on your host machine.

---

## Setup

### 1. Build and start everything

```bash
cd /Users/modi/Documents/planning-asm/code

# Build images, run migrations, start all services
docker compose up --build -d

# Watch logs to confirm startup
docker compose logs -f api
```

Expected in logs:
```
INFO:     Application startup complete.
INFO:     Uvicorn running on http://0.0.0.0:8000
```

### 2. Run database migrations (first time only)

Migrations run automatically via the `migrate` service. To run them manually:

```bash
docker compose run --rm migrate
```

Expected output:
```
INFO  [alembic.runtime.migration] Running upgrade  -> 001, initial schema
```

### 3. Verify the API is up

```bash
curl -s http://localhost:8000/health | jq
```

```json
{"status": "ok", "service": "asm-platform"}
```

Interactive docs (Swagger UI): `http://localhost:8000/docs`

### 4. Open the dashboard

Once started, the React dashboard is available at:

```
http://localhost:3000
```

The dashboard shows asset count, finding count, API health, and quick navigation to all sections. No login required — the API key is baked into the dashboard environment at startup.

### 5. Set a custom API key (optional)

```bash
API_KEY=my-secret docker compose up --build -d
```

Or create a `.env` file in the project root:
```
API_KEY=my-secret
```

Then `docker compose up -d` picks it up automatically. The dashboard will also use the same key automatically.

---

## Services

| Service | Port | Description |
|---------|------|-------------|
| `db` | 5432 | PostgreSQL 16 |
| `redis` | 6379 | Redis 7 task queue |
| `migrate` | — | One-shot Alembic migration runner |
| `api` | 8000 | FastAPI REST API |
| `worker-tier1` | — | ARQ worker pool (4 replicas), executes scan tasks with 9 integrated tools |
| `dashboard` | 3000 | React + Vite web UI |

### How scans execute

`POST /scans` returns immediately with a `scan_run_id` (`pending` status). The job is enqueued into Redis. One of the 4 `worker-tier1` replicas picks it up and runs the full pipeline (discovery → enumeration → vuln_scan). Poll `GET /scans/{id}` to track progress, or watch from the Scans page in the dashboard.

---

## Running Scans

### Check the server is alive

```bash
curl -s http://localhost:8000/health | jq
```

```json
{"status": "ok", "service": "asm-platform"}
```

---

### Trigger a full scan (all stages)

```bash
curl -s -X POST http://localhost:8000/scans \
  -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"targets": ["example.com"], "mode": "full"}' | jq
```

```json
{
  "scan_run_id": "3c99da1d-013d-4913-a1a9-9b6d5cc207b4",
  "status": "pending",
  "message": "Scan queued for 1 target(s)",
  "warnings": []
}
```

Save the `scan_run_id` to poll status and retrieve findings.

---

### Trigger a discovery-only scan

```bash
curl -s -X POST http://localhost:8000/scans \
  -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"targets": ["example.com"], "stages": ["discovery"]}' | jq
```

```json
{
  "scan_run_id": "abc123...",
  "status": "pending",
  "message": "Scan queued for 1 target(s) (stages: ['discovery'])",
  "warnings": []
}
```

---

### Trigger a vuln-scan-only (with pre-seeded assets)

```bash
curl -s -X POST http://localhost:8000/scans \
  -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"targets": ["example.com"], "stages": ["vuln_scan"]}' | jq
```

If no prior discovery has run, the response includes a warning:
```json
{
  "warnings": ["vuln_scan stage requested without discovery — ensure assets are pre-seeded via POST /assets or prior scan exists."]
}
```

---

### Trigger a scan with a specific tool only

```bash
curl -s -X POST http://localhost:8000/scans \
  -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"targets": ["example.com"], "tools": ["subfinder"]}' | jq
```

---

### Scan multiple targets

```bash
curl -s -X POST http://localhost:8000/scans \
  -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"targets": ["example.com", "sub.example.com", "api.example.com"]}' | jq
```

```json
{
  "message": "Scan queued for 3 target(s)"
}
```

---

### Quick mode (faster, reduced coverage)

```bash
curl -s -X POST http://localhost:8000/scans \
  -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"targets": ["example.com"], "mode": "quick"}' | jq
```

---

## Checking Scan Status

```bash
SCAN_ID="3c99da1d-013d-4913-a1a9-9b6d5cc207b4"

curl -s http://localhost:8000/scans/$SCAN_ID \
  -H "X-API-Key: your-secret-key" | jq
```

```json
{
  "scan_run_id": "3c99da1d-...",
  "status": "completed",
  "mode": "full",
  "config": {"stages": [], "tools": []},
  "created_at": "2026-04-09T10:00:00+00:00",
  "started_at": "2026-04-09T10:00:01+00:00",
  "finished_at": "2026-04-09T10:03:42+00:00",
  "total_findings": 27
}
```

Status lifecycle: `pending` → `running` → `completed` / `failed`

> **Note**: `total_findings` counts findings originally attributed to this scan run. Since dedup reuses the `scan_run_id` from first discovery, re-scanning the same targets may show 0 new findings here even if findings were updated. Use `GET /findings` to see all findings globally.

---

## Retrieving Findings

### All findings for a scan

```bash
curl -s "http://localhost:8000/scans/$SCAN_ID/findings" \
  -H "X-API-Key: your-secret-key" | jq
```

### Paginated (page 2, 20 per page)

```bash
curl -s "http://localhost:8000/scans/$SCAN_ID/findings?limit=20&offset=20" \
  -H "X-API-Key: your-secret-key" | jq
```

### All findings globally (across all scans)

```bash
curl -s "http://localhost:8000/findings" \
  -H "X-API-Key: your-secret-key" | jq
```

### Filter by severity

```bash
curl -s "http://localhost:8000/findings?severity=critical" \
  -H "X-API-Key: your-secret-key" | jq

curl -s "http://localhost:8000/findings?severity=high" \
  -H "X-API-Key: your-secret-key" | jq
```

Valid values: `info`, `low`, `medium`, `high`, `critical`

### Filter by tool

```bash
curl -s "http://localhost:8000/findings?tool=nuclei" \
  -H "X-API-Key: your-secret-key" | jq
```

### Filter by domain (substring match)

```bash
# All findings where the asset value contains "api.example.com"
curl -s "http://localhost:8000/findings?domain=api.example.com" \
  -H "X-API-Key: your-secret-key" | jq

# Works on scan-specific findings too
curl -s "http://localhost:8000/scans/$SCAN_ID/findings?domain=example.com" \
  -H "X-API-Key: your-secret-key" | jq
```

### Filter by asset UUID

```bash
ASSET_ID="d4e5f6a7-..."
curl -s "http://localhost:8000/findings?asset=$ASSET_ID" \
  -H "X-API-Key: your-secret-key" | jq
```

### All findings for a specific asset

```bash
curl -s "http://localhost:8000/assets/$ASSET_ID/findings" \
  -H "X-API-Key: your-secret-key" | jq
```

Example finding:
```json
{
  "id": "f1a2b3...",
  "asset_id": "d4e5f6...",
  "tool_name": "nuclei",
  "finding_type": "vulnerability",
  "severity": "critical",
  "title": "[critical] laravel-env-file-disclosure on https://example.com",
  "confidence": "high",
  "source_count": 4,
  "fingerprint": "a3f8c2...",
  "first_seen": "2026-04-01T08:00:00+00:00",
  "last_seen": "2026-04-09T10:03:42+00:00",
  "detail": {
    "template-id": "laravel-env-file-disclosure",
    "matcher-name": "env-file",
    "type": "http"
  }
}
```

---

## Asset Inventory

### List all assets

```bash
curl -s "http://localhost:8000/assets" \
  -H "X-API-Key: your-secret-key" | jq
```

### Filter by type

```bash
# domains only
curl -s "http://localhost:8000/assets?type=domain&limit=100" \
  -H "X-API-Key: your-secret-key" | jq

# IPs only
curl -s "http://localhost:8000/assets?type=ip" \
  -H "X-API-Key: your-secret-key" | jq

# URLs only
curl -s "http://localhost:8000/assets?type=url" \
  -H "X-API-Key: your-secret-key" | jq
```

### Pre-seed assets before scanning

Use this to populate the asset inventory before running a vuln_scan-only pass:

```bash
curl -s -X POST http://localhost:8000/assets \
  -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{
    "assets": [
      {"type": "domain", "value": "example.com"},
      {"type": "domain", "value": "api.example.com"},
      {"type": "ip",     "value": "203.0.113.10"},
      {"type": "url",    "value": "https://example.com"}
    ]
  }' | jq
```

```json
{
  "seeded": 4,
  "assets": [
    {"id": "...", "type": "domain", "value": "example.com"},
    ...
  ]
}
```

---

## Tool Registry

### List all registered tools

```bash
curl -s "http://localhost:8000/tools" \
  -H "X-API-Key: your-secret-key" | jq
```

```json
{
  "count": 9,
  "tools": [
    {"name": "dnsx",        "stage": "discovery",    "version": "1.2.1",  "enabled": true},
    {"name": "subfinder",   "stage": "discovery",    "version": "2.6.3",  "enabled": true},
    {"name": "feroxbuster", "stage": "enumeration",  "version": "2.13.1", "enabled": true},
    {"name": "gowitness",   "stage": "enumeration",  "version": "3.0.5",  "enabled": true},
    {"name": "katana",      "stage": "enumeration",  "version": "1.5.0",  "enabled": true},
    {"name": "naabu",       "stage": "enumeration",  "version": "2.3.7",  "enabled": true},
    {"name": "nmap",        "stage": "enumeration",  "version": "7.94",   "enabled": true},
    {"name": "pd-httpx",    "stage": "enumeration",  "version": "1.x",    "enabled": true},
    {"name": "nuclei",      "stage": "vuln_scan",    "version": "3.6.0",  "enabled": true}
  ]
}
```

### Enable or disable a tool

```bash
# Disable nuclei
curl -s -X PATCH http://localhost:8000/tools/nuclei \
  -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"enabled": false}' | jq

# Re-enable
curl -s -X PATCH http://localhost:8000/tools/nuclei \
  -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"enabled": true}' | jq
```

```json
{"name": "nuclei", "enabled": false}
```

Disabled tools are skipped on the next scan. Changes take effect immediately (no restart needed).

> **Note**: The YAML descriptor on disk is not modified — only the database record. To make the change permanent across container restarts, edit the `enabled:` field in the corresponding `tools/*.yaml` file.

---

## Dashboard

The web dashboard at `http://localhost:3000` provides a UI for all core operations.

| Page | What it shows |
|------|--------------|
| **Dashboard** | Asset count, finding count, API status (UP/DOWN), quick action buttons |
| **Scans** | Trigger new scans (targets, mode, stage checkboxes); shows scan ID + warnings on submit |
| **Scan Detail** | 3 tabs: **Tools** (per-stage breakdown with status, duration, findings count, "View →" button), **Findings** (tool + severity + domain filters), **Targets** (seed vs discovered); auto-refreshes every 5s |
| **Findings** | All findings across all scans; filter by severity, tool, and domain (substring match); paginated |
| **Tools** | Tool registry table with Enable/Disable toggle buttons |

The dashboard reads `VITE_API_URL` and `VITE_API_KEY` from environment variables injected at container startup.

---

## Running Tests

Tests run on the host (they mock the DB — no running containers needed):

```bash
cd /Users/modi/Documents/planning-asm/code
pip install -r requirements.txt

# Run the full test suite
python3 -m pytest tests/ -v

# Run a specific test file
python3 -m pytest tests/test_normalizer.py -v
python3 -m pytest tests/test_stage_gate.py -v
python3 -m pytest tests/test_api.py -v
python3 -m pytest tests/test_m6.py -v
python3 -m pytest tests/test_m7.py -v
python3 -m pytest tests/test_m8.py -v

# Run with short failure output
python3 -m pytest tests/ -v --tb=short
```

Expected: **136 tests, 0 failures**

Test files:
| File | What it covers |
|------|----------------|
| `test_repositories.py` | Fingerprinting, confidence scoring, asset upsert |
| `test_normalizer.py` | JSONL parsing, title rendering, nested field resolution |
| `test_ocsf.py` | OCSF 1.1 event builder, field mappings, literals |
| `test_engine.py` | Scan orchestration, tool error handling, status lifecycle |
| `test_engine_m5.py` | Stage-gated execution, asset registration between stages |
| `test_stage_gate.py` | STAGE_ORDER, asset collection per stage, discovered asset registration |
| `test_tool_loader.py` | YAML loading, disabled skip, real descriptor validation |
| `test_api.py` | All REST endpoints, auth (401), validation (422), pagination |
| `test_m6.py` | Multi-target, stage/tool filters, pre-seeding, warnings |
| `test_m7.py` | Dedup proof, GET /findings filters, GET /assets/{id}/findings |
| `test_m8.py` | Tool registry GET/PATCH endpoints |

---

## API Reference

### Authentication

All endpoints except `/health` require:

```
X-API-Key: <your-api-key>
```

Missing or wrong key → `401 Unauthorized`

### Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/health` | No | Liveness check |
| `POST` | `/scans` | Yes | Trigger a new scan (async via Redis queue) |
| `GET` | `/scans/{id}` | Yes | Scan status + finding count |
| `GET` | `/scans/{id}/findings` | Yes | Paginated findings (`?tool=&severity=&domain=`) |
| `GET` | `/scans/{id}/targets` | Yes | Seed + discovered assets for a scan run |
| `GET` | `/scans/{id}/tool_summary` | Yes | Per-tool stats: status, duration, findings count |
| `GET` | `/findings` | Yes | All findings (`?severity=&tool=&domain=&asset=`) |
| `GET` | `/assets` | Yes | Paginated asset list |
| `POST` | `/assets` | Yes | Pre-seed asset inventory |
| `GET` | `/assets/{id}/findings` | Yes | All findings for one asset |
| `GET` | `/tools` | Yes | Tool registry list |
| `PATCH` | `/tools/{name}` | Yes | Enable or disable a tool |

### POST /scans — request fields

| Field | Type | Required | Values |
|-------|------|----------|--------|
| `targets` | `string[]` | Yes | One or more seed domains/IPs/URLs |
| `mode` | `string` | No | `full` (default) or `quick` |
| `stages` | `string[]` | No | Subset of `["discovery","enumeration","vuln_scan"]` |
| `tools` | `string[]` | No | Tool names to restrict, e.g. `["subfinder"]` |

Validation errors return `422 Unprocessable Entity`.

### GET /findings — query params

| Param | Default | Description |
|-------|---------|-------------|
| `limit` | 50 | Page size (max 500) |
| `offset` | 0 | Pagination offset |
| `severity` | — | Filter: `info` \| `low` \| `medium` \| `high` \| `critical` |
| `tool` | — | Filter by tool name, e.g. `nuclei` |
| `domain` | — | Substring filter on asset value, e.g. `example.com` |
| `asset` | — | Filter by asset UUID |

### GET /scans/{id}/findings — query params

| Param | Default | Max / Notes |
|-------|---------|-------------|
| `limit` | 50 | 500 |
| `offset` | 0 | — |
| `tool` | — | Filter by tool name |
| `severity` | — | Filter by severity |
| `domain` | — | Substring filter on asset value |

### GET /assets — query params

| Param | Default | Description |
|-------|---------|-------------|
| `limit` | 50 | Page size (max 500) |
| `offset` | 0 | Pagination offset |
| `type` | — | `domain` \| `ip` \| `url` |

### PATCH /tools/{name} — request body

```json
{"enabled": true}
```

---

## Scan Modes

| Mode | Behaviour |
|------|-----------|
| `full` | All passive sources (`-all` for subfinder), full port range, full severity |
| `quick` | Reduced sources, medium/high/critical severity only, 5-second nuclei timeout |

---

## Understanding Findings

### Confidence Scoring

| `source_count` | `confidence` | Meaning |
|---------------|--------------|---------|
| 1 | `low` | Seen once — treat as a lead |
| 2–3 | `medium` | Seen across multiple runs |
| ≥4 | `high` | Persistent — reliable attack surface |

### Fingerprinting

```
sha256(tool_name + ":" + asset_value + ":" + finding_type)
```

The same finding discovered in 10 scans is **one database row** with `source_count = 10` and `last_seen` updated. `first_seen` and `scan_run_id` always point to the original discovery. Nothing is deleted.

### OCSF Events

Every finding stores a full **OCSF 1.1** event in the `ocsf` column. Example (nuclei vulnerability):

```json
{
  "class_uid": 2004,
  "class_name": "Detection Finding",
  "category_uid": 2,
  "activity_id": 1,
  "severity_id": 2,
  "time": "2026-04-09T10:03:42+00:00",
  "metadata": {
    "version": "1.1.0",
    "product": {"name": "nuclei"}
  },
  "finding": {
    "title": "[critical] laravel-env-file-disclosure on https://example.com",
    "uid": "laravel-env-file-disclosure"
  },
  "src_endpoint": {"hostname": "https://example.com"},
  "vulnerability": {"desc": "Laravel .env file exposed"}
}
```

> **Known OCSF Limitations (planned fixes):**
> - `time` field is ISO 8601 string — OCSF 1.1 spec requires epoch milliseconds
> - `finding.uid` is not set to the fingerprint hash (traceability gap)
> - `severity_id` uses a fixed value per tool, not the actual per-finding severity
> - `unmapped` field is not generated (tool-specific raw data is discarded)
> - No OCSF export endpoint (`GET /scans/{id}/ocsf`) yet

These are tracked as issues O-1 through O-5 in `docs/architecture.md`.

---

## Adding a New Tool

No code changes required — create a YAML file in `tools/`:

```bash
# Copy an existing descriptor as a template
cp /Users/modi/Documents/planning-asm/code/tools/subfinder.yaml \
   /Users/modi/Documents/planning-asm/code/tools/mytool.yaml

# Edit: name, stage, execution args, output_parser.asset_field, ocsf section
```

Required fields: `name`, `stage`, `tier`, `enabled`, `execution`, `output_parser`

To disable without deleting:
```yaml
enabled: false
```

On the next `POST /scans`, the engine picks up changes automatically (tool descriptors are loaded fresh per scan).

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | — | **Required.** `postgresql+asyncpg://user:pass@host:5432/db` |
| `API_KEY` | `changeme` | REST API authentication key — always override in production |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis connection string for the task queue |

---

## Useful Docker Commands

```bash
# View running services
docker compose ps

# Tail API logs
docker compose logs -f api

# Tail worker logs (all replicas)
docker compose logs -f worker-tier1

# Tail dashboard logs
docker compose logs -f dashboard

# Restart the API (e.g. after editing src/ or tools/)
docker compose restart api

# Rebuild after changing the Dockerfile
docker compose up --build -d api

# Scale workers up or down
docker compose up -d --scale worker-tier1=8

# Stop everything
docker compose down

# Stop and wipe the database volume (full reset)
docker compose down -v
```

---

## E2E Analysis Script

Run inside the api container (database is accessible at the internal hostname `db`):

```bash
docker compose exec api python3 scripts/e2e_brokencrystals.py
```

Outputs: discovered assets, OCSF events, IP grouping, confidence distribution, severity breakdown.
