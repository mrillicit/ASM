# ASM Platform

An open-source **Attack Surface Management** platform that continuously discovers, enumerates, and tracks your organisation's external attack surface. Seed it with one or more domains; it runs a 3-stage pipeline of open-source security tools, deduplicates every finding across scans, and exposes everything through a REST API and React dashboard.

---

## Features

- **3-stage pipeline**: discovery → enumeration → vuln_scan
- **9 integrated tools**: subfinder, dnsx, pd-httpx, naabu, katana, nmap, gowitness, feroxbuster, nuclei
- **Zero-code tool integration**: add a YAML descriptor in `tools/` — no source changes needed
- **Stable deduplication**: fingerprint-based (`sha256(tool:asset:finding_type)`) — findings accumulate across scans, never reset
- **Confidence scoring**: `low → medium → high` as the same finding is confirmed across multiple runs
- **OCSF 1.1 events**: every finding stores a structured OCSF event in the database
- **React dashboard**: per-scan Tools/Findings/Targets tabs, domain filter, severity + tool dropdowns
- **REST API**: full CRUD for scans, findings, assets, and tool registry
- **Async worker pool**: 4 ARQ workers backed by Redis — `POST /scans` returns immediately
- **Docker-only**: nothing to install on the host; all tools run inside containers

---

## Quick Start

```bash
git clone https://github.com/your-org/asm-platform
cd asm-platform

# Build images, run migrations, start all 6 services
docker compose up --build -d

# Verify
curl -s http://localhost:8000/health
# {"status":"ok","service":"asm-platform"}

# Open dashboard
open http://localhost:3000
```

Default API key: `changeme` — override with `API_KEY=your-secret docker compose up -d`

---

## Trigger Your First Scan

```bash
curl -s -X POST http://localhost:8000/scans \
  -H "X-API-Key: changeme" \
  -H "Content-Type: application/json" \
  -d '{"targets": ["example.com"], "mode": "full"}' | jq
```

```json
{
  "scan_run_id": "3c99da1d-013d-4913-a1a9-9b6d5cc207b4",
  "status": "pending",
  "message": "Scan queued for 1 target(s)"
}
```

Poll status:
```bash
curl -s http://localhost:8000/scans/3c99da1d-013d-4913-a1a9-9b6d5cc207b4 \
  -H "X-API-Key: changeme" | jq .status
```

---

## Architecture

```
Browser → http://localhost:3000  (React Dashboard)
curl   → http://localhost:8000   (REST API + Redis enqueue)
                                        ↓
                              4× ARQ Worker Replicas
                                        ↓
              discovery → enumeration → vuln_scan   (stage-gate pipeline)
                                        ↓
                                  PostgreSQL
                          (findings deduplicated by fingerprint)
```

**Services:**

| Service | Port | Description |
|---------|------|-------------|
| `db` | 5432 | PostgreSQL 16 |
| `redis` | 6379 | Redis 7 task queue |
| `api` | 8000 | FastAPI REST API |
| `worker-tier1` | — | 4 ARQ worker replicas |
| `dashboard` | 3000 | React + Vite web UI |

---

## Integrated Tools

| Tool | Stage | Type | What it finds |
|------|-------|------|---------------|
| subfinder | discovery | T1 | Passive subdomain enumeration |
| dnsx | discovery | T1 | DNS resolution + A record extraction |
| pd-httpx | enumeration | T1 | HTTP probing, status codes, tech detection |
| naabu | enumeration | T1 | Fast port scanning (JSONL native) |
| katana | enumeration | T1 | Web crawling, endpoint discovery |
| nmap | enumeration | T1 | Service version fingerprinting |
| gowitness | enumeration | T2 | Visual recon (screenshots) |
| feroxbuster | enumeration | T1 | Content brute-force (directory discovery) |
| nuclei | vuln_scan | T1 | Template-based vulnerability detection |

---

## Pipeline

Each stage feeds the next via the **stage-gate**:

1. **discovery** — subfinder + dnsx enumerate subdomains from seed domains; IPs extracted from DNS A records
2. **enumeration** — naabu, nmap, pd-httpx, katana, feroxbuster, gowitness probe discovered domains/IPs/URLs
3. **vuln_scan** — nuclei runs templates against all discovered HTTP endpoints

Run only selected stages or tools:
```bash
# Discovery only
curl ... -d '{"targets": ["example.com"], "stages": ["discovery"]}'

# Single tool
curl ... -d '{"targets": ["example.com"], "tools": ["subfinder"]}'
```

---

## Dashboard

`http://localhost:3000` — dark-themed React SPA with 5 pages:

| Page | Description |
|------|-------------|
| **Dashboard** | Asset count, finding count, API health |
| **Scans** | Trigger scans (targets, mode, stage checkboxes) |
| **Scan Detail** | Per-scan Tools / Findings / Targets tabs; domain + tool + severity filters; auto-refresh |
| **Findings** | All findings across all scans; domain, tool, severity filters; paginated |
| **Tools** | Tool registry; Enable / Disable toggle per tool |

---

## API Reference

All endpoints (except `/health`) require `X-API-Key` header.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Liveness check (no auth) |
| `POST` | `/scans` | Trigger a new scan |
| `GET` | `/scans/{id}` | Scan status + total findings |
| `GET` | `/scans/{id}/findings` | Scan findings (`?tool=&severity=&domain=`) |
| `GET` | `/scans/{id}/targets` | Seed + discovered assets for a scan |
| `GET` | `/scans/{id}/tool_summary` | Per-tool stats (status, duration, count) |
| `GET` | `/findings` | All findings (`?severity=&tool=&domain=&asset=`) |
| `GET` | `/assets` | Asset inventory (`?type=domain\|ip\|url`) |
| `POST` | `/assets` | Pre-seed asset inventory |
| `GET` | `/assets/{id}/findings` | Findings for one asset |
| `GET` | `/tools` | Tool registry |
| `PATCH` | `/tools/{name}` | Enable or disable a tool |

---

## Adding a New Tool

No code changes required — drop a YAML file in `tools/`:

```yaml
name: mytool
version: "1.0.0"
enabled: true
tier: 1
stage: enumeration

execution:
  input_type: url
  batch_input: true
  batch_flag: "-l"
  chunk_size: 200
  timeout_seconds: 3600
  output_format: jsonl
  mode_profiles:
    full:
      args: ["-l", "{{targets_file}}", "--json"]
    quick:
      args: ["-l", "{{targets_file}}", "--json", "--quick"]

output_parser:
  asset_field: url
  asset_type: url
  finding_type: discovered_path
  severity: info
  title_template: "Path found: {{url}}"
  detail_fields: [status_code, content_length]

ocsf:
  class_uid: 4002
  class_name: "HTTP Activity"
  category_uid: 4
  activity_id: 1
  severity_id: 1
  status_id: 1
  field_mappings:
    dst_endpoint.hostname: url
    metadata.product.name: mytool
```

For Tier 1 tools: add the binary to `worker/Dockerfile`.
For Tier 2 tools: set `tier: 2` and `execution.image: ghcr.io/your/tool:version`.

---

## Deduplication

```
fingerprint = sha256(f"{tool_name}:{asset_value}:{finding_type}")
```

- Stable across scans — `scan_run_id` is **not** part of the hash
- Re-discovering the same finding: `source_count++`, `last_seen` updated
- Confidence auto-promotes: `1→low`, `2–3→medium`, `≥4→high`

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | — | Required: `postgresql+asyncpg://user:pass@host:5432/db` |
| `API_KEY` | `changeme` | REST API auth key — always override in production |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis connection string |

---

## Running Tests

```bash
pip install -r requirements.txt
python3 -m pytest tests/ -v
# 136 tests, 0 failures
```

---

## Project Structure

```
src/
  api.py           FastAPI routes, auth, CORS, Redis enqueue
  engine.py        Scan orchestrator — stage loop, filters
  stage_gate.py    Asset collection and promotion between stages
  tool_loader.py   YAML plugin loader
  tool_executor.py Subprocess runner (T1) + Docker runner (T2)
  normalizer.py    JSONL/XML parser, title rendering, OCSF events
  repositories.py  DB operations — fingerprint, upserts, confidence
  models.py        SQLAlchemy 2.x async models (6 tables)
  queue/tasks.py   ARQ worker settings + run_scan_task

tools/             One YAML descriptor per tool
worker/Dockerfile  Shared image: Python + all T1 tool binaries
dashboard/         React + Vite SPA
migrations/        Alembic async migrations
tests/             pytest-asyncio suite (136 tests)
docs/              Architecture + user guide
```

---

## License

MIT
