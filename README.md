<div align="center">

# ASM Platform

### Open-Source Attack Surface Management

[![Tests](https://img.shields.io/badge/tests-208%20passing-brightgreen?style=flat-square&logo=pytest)](tests/)
[![Python](https://img.shields.io/badge/python-3.12-blue?style=flat-square&logo=python)](https://python.org)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED?style=flat-square&logo=docker)](docker-compose.yml)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110-009688?style=flat-square&logo=fastapi)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react)](dashboard/)
[![License](https://img.shields.io/badge/license-MIT-purple?style=flat-square)](LICENSE)

**Continuously discovers, enumerates, and tracks your organisation's external attack surface.**  
Seed it with domains → a 4-stage pipeline of open-source security tools runs asynchronously,  
deduplicates every finding across scans, and surfaces everything through a REST API and dark dashboard.

[Quick Start](#quick-start) · [Architecture](#architecture) · [Tools](#integrated-tools) · [API Reference](#api-reference) · [Dashboard](#dashboard)

</div>

---

## Pipeline

```mermaid
flowchart LR
    A([🌐 Seed Domains]) --> B

    subgraph B [" Stage 1 · Discovery "]
        direction TB
        B1[subfinder] --- B2[dnsx]
        B2 --- B3[assetfinder]
        B3 --- B4[crt.sh]
    end

    subgraph C [" Stage 2 · Permutation "]
        direction TB
        C1[altdns] --- C2[gotator]
    end

    subgraph D [" Stage 3 · Enumeration "]
        direction TB
        D1[naabu] --- D2[nmap]
        D2 --- D3[pd-httpx]
        D3 --- D4[katana]
        D4 --- D5[feroxbuster]
    end

    subgraph E [" Stage 4 · Vuln Scan "]
        direction TB
        E1[nuclei] --- E2[wpscan]
        E2 --- E3[snallygaster]
        E3 --- E4[SSL Labs]
    end

    B --> C --> D --> E --> F([📊 Findings DB])
```

---

## Architecture

```mermaid
graph TB
    Browser["🖥️ Browser\nlocalhost:3000"] -->|React SPA| Dashboard
    Curl["⚡ curl / API client"] -->|HTTP| API

    subgraph Services ["Docker Compose Services"]
        Dashboard["dashboard\nReact + Vite"]
        API["api :8000\nFastAPI"]
        Worker["worker-tier1\n4× ARQ replicas"]
        Redis["redis :6379\nTask Queue"]
        DB["db :5432\nPostgreSQL 16"]
        Migrate["migrate\nAlembic one-shot"]
    end

    API -->|enqueue_job| Redis
    Redis -->|dequeue| Worker
    Worker -->|upsert findings| DB
    API -->|query| DB
    Migrate -->|schema| DB

    style Dashboard fill:#1e2235,stroke:#7c8cff,color:#e2e8f0
    style API fill:#1e2235,stroke:#7c8cff,color:#e2e8f0
    style Worker fill:#1e2235,stroke:#4ade80,color:#e2e8f0
    style Redis fill:#1e2235,stroke:#f87171,color:#e2e8f0
    style DB fill:#1e2235,stroke:#60a5fa,color:#e2e8f0
```

### Services

| Service | Port | Description |
|---------|:----:|-------------|
| `db` | 5432 | PostgreSQL 16 |
| `redis` | 6379 | Redis 7 task queue |
| `migrate` | — | One-shot Alembic migration runner |
| `api` | **8000** | FastAPI REST API |
| `worker-tier1` | — | ARQ worker pool (4 replicas, configurable) |
| `dashboard` | **3000** | React + Vite SPA |

---

## Quick Start

> [!NOTE]
> **Requirements:** Docker + Docker Compose. Nothing else needs to be installed on the host.

```bash
git clone https://github.com/mrillicit/ASM
cd ASM

# Build images, run DB migrations, start all services
docker compose up --build -d

# Confirm everything is healthy
curl -s http://localhost:8000/health | jq
# {"status":"ok","service":"asm-platform","db":"ok","redis":"ok"}

# Open the dashboard
open http://localhost:3000
```

> [!WARNING]
> Default API key is `changeme`. **Always override before exposing to a network:**
> ```bash
> API_KEY=your-secret docker compose up -d
> ```

---

## Trigger Your First Scan

```bash
# Trigger a full scan — returns 202 immediately with a scan ID
curl -s -X POST http://localhost:8000/scans \
  -H "X-API-Key: changeme" \
  -H "Content-Type: application/json" \
  -d '{
    "org_id": "00000000-0000-0000-0000-000000000001",
    "targets": ["example.com"],
    "mode": "full"
  }' | jq
```

```json
{
  "scan_run_id": "3c99da1d-013d-4913-a1a9-9b6d5cc207b4",
  "status": "pending",
  "message": "Scan queued for 1 target(s)"
}
```

```bash
# Poll scan status
curl -s http://localhost:8000/scans/3c99da1d-013d-4913-a1a9-9b6d5cc207b4 \
  -H "X-API-Key: changeme" | jq .status

# List findings when done
curl -s "http://localhost:8000/findings?org_id=00000000-0000-0000-0000-000000000001&severity=high" \
  -H "X-API-Key: changeme" | jq '.findings[] | .title'
```

---

## Features

| | Feature | Details |
|:-:|---------|---------|
| 🔍 | **4-stage pipeline** | `discovery → permutation → enumeration → vuln_scan` |
| 🛠️ | **30+ integrated tools** | 9 active out-of-the-box, 20+ descriptor-ready |
| ⚡ | **Zero-code tool integration** | Drop a YAML file in `tools/` — no source changes needed |
| 🔐 | **Stable deduplication** | `sha256(tool:asset:finding_type)` fingerprint; findings accumulate, never reset |
| 📈 | **Confidence scoring** | `low → medium → high` as same finding is confirmed by more tool runs |
| 🏢 | **Multi-tenancy** | Every asset, scan, and finding scoped to `org_id`; switch orgs in dashboard nav |
| 🔄 | **Finding lifecycle** | Status workflow: `open → acknowledged → resolved / false_positive` |
| 🎯 | **CMS gating** | wpscan/joomscan/droopescan only fire when ≥2 tools confirm the CMS |
| 🚀 | **Intra-stage parallelism** | All tools within a stage run concurrently via `asyncio.gather` |
| 📋 | **OCSF 1.1 events** | Every finding stores a structured OCSF event in the database |
| 🌐 | **REST API** | 18 endpoints; `POST /scans` returns immediately (202) with a scan ID |
| 📊 | **Dark dashboard** | 6-page React SPA: Dashboard, Scans, Scan Detail, Findings, Tools, Orgs |
| 🐳 | **Docker-only** | Nothing to install on host; all tool binaries live in worker image |

---

## Integrated Tools

### 🟢 Active (run out of the box)

| Tool | Stage | What it finds |
|------|-------|---------------|
| subfinder v2.6.3 | discovery | Passive subdomain enumeration |
| dnsx v1.2.1 | discovery | DNS resolution + A record extraction |
| assetfinder v0.1.1 | discovery | Additional passive subdomain sources |
| altdns | permutation | DNS permutation from discovered subdomains |
| pd-httpx v1.3.9 | enumeration | HTTP probing, status codes, tech detection |
| naabu v2.3.7 | enumeration | Fast port scanning |
| katana v1.5.0 | enumeration | Web crawling, endpoint discovery |
| nmap | enumeration | Service version fingerprinting |
| feroxbuster v2.13.1 | enumeration | Directory + content discovery |
| nuclei v3.6.0 | vuln_scan | Template-based vulnerability detection |
| subjack | enumeration | Subdomain takeover detection |
| snallygaster | vuln_scan | Sensitive file discovery |

### 🔑 Descriptor-ready (enabled when API keys are set)

| Tool | Stage | Required env var |
|------|-------|:---------------:|
| crt.sh | discovery | *(none)* |
| Shodan | discovery | `SHODAN_API_KEY` |
| VirusTotal | discovery | `VIRUSTOTAL_API_KEY` |
| TheHarvester | discovery | *(none)* |
| Hunter.io | discovery | `HUNTER_IO_API_KEY` |
| SSL Labs | vuln_scan | *(none)* |
| Mozilla Observatory | vuln_scan | *(none)* |
| HIBP | vuln_scan | `HIBP_API_KEY` |
| wpscan | vuln_scan | `WPSCAN_API_TOKEN` *(optional)* |
| joomscan | vuln_scan | *(none)* |
| droopescan | vuln_scan | *(none)* |

> [!NOTE]
> CMS scanners (wpscan / joomscan / droopescan) require **≥2 tools** to confirm the CMS before firing (`required_tech_consensus: 2`).

---

## Dashboard

`http://localhost:3000` — 6 pages behind a dark shell with org switcher:

```
┌─────────────────────────────────────────────────────────┐
│  ASM Platform          [Org: default ▼]                 │
│  Dashboard · Scans · Findings · Tools · Orgs            │
├─────────────────────────────────────────────────────────┤
│  ┌──────────┐  ┌──────────┐  ┌──────────┐              │
│  │  142     │  │   38     │  │   UP     │              │
│  │  Assets  │  │ Findings │  │   API    │ db:ok        │
│  └──────────┘  └──────────┘  └──────────┘ redis:ok     │
│                                                         │
│  [ View Scans ]  [ View Findings ]  [ Manage Tools ]    │
└─────────────────────────────────────────────────────────┘
```

| Page | Description |
|------|-------------|
| **Dashboard** | Asset count, finding count, API health (db + redis sub-checks) |
| **Scans** | Trigger scans: targets, mode, stage checkboxes |
| **Scan Detail** | Per-scan Tools / Findings / Targets tabs; severity pills; 5s auto-refresh |
| **Findings** | All findings across scans; severity, tool, domain, status filters; inline status update |
| **Tools** | Tool registry; Enable / Disable per tool without restarting |
| **Orgs** | Create orgs; switch active org; active org highlighted |

---

## API Reference

All endpoints except `/health` require `X-API-Key` header.

| Method | Path | Status | Description |
|:------:|------|:------:|-------------|
| `GET` | `/health` | 200 | DB + Redis liveness check *(no auth)* |
| `POST` | `/orgs` | 201 | Create organisation |
| `GET` | `/orgs` | 200 | List organisations |
| `GET` | `/orgs/{id}` | 200 | Get organisation |
| `POST` | `/scans` | **202** | Trigger scan *(async, returns scan ID immediately)* |
| `GET` | `/scans/{id}` | 200 | Scan status + total findings |
| `GET` | `/scans/{id}/findings` | 200 | Paginated findings (`?tool=&severity=&domain=&org_id=`) |
| `GET` | `/scans/{id}/targets` | 200 | Seed + discovered assets |
| `GET` | `/scans/{id}/tool_summary` | 200 | Per-tool stats (status, duration, findings count) |
| `GET` | `/scans/{id}/progress` | 200 | Per-stage tool completion counts |
| `GET` | `/assets` | 200 | Asset inventory (`?type=domain\|ip\|url&org_id=`) |
| `POST` | `/assets` | 201 | Pre-seed assets *(bypasses discovery)* |
| `GET` | `/assets/{id}/findings` | 200 | Findings for one asset |
| `GET` | `/findings` | 200 | All findings (`?severity=&tool=&domain=&status=&org_id=`) |
| `PATCH` | `/findings/{id}/status` | 200 | Update finding status (`?org_id=` required) |
| `GET` | `/tools` | 200 | Tool registry |
| `PATCH` | `/tools/{name}` | 200 | Enable or disable a tool |

---

## Data Model

```mermaid
erDiagram
    organizations {
        uuid id PK
        string name
        timestamp created_at
    }
    assets {
        uuid id PK
        uuid org_id FK
        string type
        string value
        string[] tags
        jsonb metadata
        timestamp first_seen
        timestamp last_seen
    }
    scan_runs {
        uuid id PK
        uuid org_id FK
        string status
        string mode
        string[] targets
        timestamp started_at
        timestamp finished_at
    }
    findings {
        uuid id PK
        uuid org_id FK
        uuid asset_id FK
        string fingerprint
        string severity
        string confidence
        string status
        int source_count
        timestamp last_seen
    }
    tool_executions {
        uuid id PK
        uuid scan_run_id FK
        string tool_name
        string stage
        string status
        int duration
    }
    tool_registry {
        uuid id PK
        string name
        string stage
        bool enabled
        jsonb config
    }

    organizations ||--o{ assets : "owns"
    organizations ||--o{ scan_runs : "owns"
    organizations ||--o{ findings : "owns"
    assets ||--o{ findings : "has"
    scan_runs ||--o{ tool_executions : "runs"
```

---

## Deduplication

```
fingerprint = sha256(f"{tool_name}:{asset_value}:{finding_type}")
```

- Stable across scans — `scan_run_id` is **not** part of the hash
- Re-discovering the same finding increments `source_count` and updates `last_seen`
- Confidence auto-promotes: `source_count=1 → low`, `2–3 → medium`, `≥4 → high`
- Nuclei findings include `template_id` and `matcher_name` in the hash to prevent template collisions

---

## Environment Variables

| Variable | Default | Description |
|----------|:-------:|-------------|
| `API_KEY` | `changeme` | REST API auth key — **always override in production** |
| `DATABASE_URL` | — | `postgresql+asyncpg://user:pass@host:5432/db` |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis connection string |
| `ARQ_WORKER_REPLICAS` | `4` | Number of concurrent scan worker containers |
| `SHODAN_API_KEY` | — | Shodan (optional — tool skips gracefully if absent) |
| `VIRUSTOTAL_API_KEY` | — | VirusTotal (optional) |
| `HUNTER_IO_API_KEY` | — | Hunter.io (optional) |
| `HIBP_API_KEY` | — | Have I Been Pwned (optional) |
| `WPSCAN_API_TOKEN` | — | wpscan (optional — runs without vuln DB if absent) |

```bash
cp .env.example .env
# Edit .env, then:
docker compose up -d
```

---

## Running Tests

```bash
# Install Python deps (no Docker needed for tests)
pip install -r requirements.txt

# Run the full test suite
python3 -m pytest tests/ -v
# 208 tests, 0 failures
```

Tests use `pytest-asyncio` with mocked DB sessions — no live PostgreSQL or Redis required.

---

## Common Operations

```bash
# Scale workers for large scans
ARQ_WORKER_REPLICAS=8 docker compose up -d worker-tier1

# View worker logs
docker compose logs -f worker-tier1

# View API logs
docker compose logs -f api

# Stop everything
docker compose down

# Wipe DB and start clean
docker compose down -v && docker compose up --build -d

# Run a discovery-only scan
curl -s -X POST http://localhost:8000/scans \
  -H "X-API-Key: changeme" -H "Content-Type: application/json" \
  -d '{"org_id":"00000000-0000-0000-0000-000000000001","targets":["example.com"],"stages":["discovery"]}' | jq

# Run a single tool
curl -s -X POST http://localhost:8000/scans \
  -H "X-API-Key: changeme" -H "Content-Type: application/json" \
  -d '{"org_id":"00000000-0000-0000-0000-000000000001","targets":["example.com"],"tools":["subfinder"]}' | jq

# Pre-seed assets (skip discovery, jump straight to vuln_scan)
curl -s -X POST http://localhost:8000/assets \
  -H "X-API-Key: changeme" -H "Content-Type: application/json" \
  -d '{"org_id":"00000000-0000-0000-0000-000000000001","assets":[{"type":"url","value":"https://example.com"}]}' | jq

# Mark a finding as false positive
curl -s -X PATCH "http://localhost:8000/findings/{id}/status?org_id=00000000-0000-0000-0000-000000000001" \
  -H "X-API-Key: changeme" -H "Content-Type: application/json" \
  -d '{"status":"false_positive"}' | jq
```

---

## Adding a New Tool

No source code changes needed — drop a YAML descriptor in `tools/`:

```yaml
name: mytool
version: "1.0.0"
enabled: true
tier: 1          # 1 = subprocess in worker image, 2 = on-demand Docker container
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
```

- **Tier 1** — add binary to `worker/Dockerfile`; rebuild with `docker compose build`
- **Tier 2** — set `execution.type: docker` and `execution.image:`; image pulled on demand
- **HTTP API tools** — set `execution.type: http_api` with `base_url`, `endpoints`, `rate_limit_rps`

---

## Project Structure

```
src/
  api.py            FastAPI routes, auth, CORS, Redis enqueue
  engine.py         Scan orchestrator — stage loop, intra-stage parallelism
  stage_gate.py     Asset collection and promotion between stages
  tool_loader.py    YAML plugin loader + deep validation
  tool_executor.py  Subprocess runner (T1) + Docker runner (T2) + HTTP API runner
  normalizer.py     JSONL/XML/JSON parser, title rendering, OCSF events
  repositories.py   DB operations — fingerprint, upserts, confidence, status
  models.py         SQLAlchemy 2.x async models (7 tables)
  database.py       Async engine + session factory
  queue/
    tasks.py        ARQ WorkerSettings + run_scan_task

tools/              One YAML descriptor per tool (30+ files)
worker/
  Dockerfile        Shared image: Python 3.12 + all T1 binaries
dashboard/          React + Vite SPA (src/pages/*.jsx)
migrations/         Alembic async migrations
tests/              pytest-asyncio suite (208 tests)
docs/               Architecture diagram + user guide
```

---

## License

MIT — see [LICENSE](LICENSE)

---

<div align="center">

Built with FastAPI · PostgreSQL · Redis · React · Docker

</div>
