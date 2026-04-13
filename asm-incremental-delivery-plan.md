# ASM Tool — Incremental Delivery Plan

> **Version**: 1.1
> **Date**: 2026-03-26
> **Purpose**: Break the full architecture into small, testable delivery milestones.
> Each milestone ends with a **Gate** — a defined set of checks that must pass before work on the next milestone begins.
> If a gate fails, bugs are fixed in the current milestone, not carried forward.

---

## How to Use This Plan

1. Work through one milestone at a time — do not start the next until the gate passes
2. At each gate, run the listed checks manually or as automated tests
3. If a check fails, fix it before proceeding — log what went wrong in `docs/bug-log.md`
4. The full architecture plan (`asm-architecture-plan.md`) is the reference — this plan tells you *what to build in what order*

---

## Milestone Map

```
M1: Skeleton + DB + one tool (Subfinder only, no API)
  └── Gate 1: Subfinder runs, findings saved to DB

M2: YAML plugin loader + second tool (Nmap)
  └── Gate 2: Both tools run via YAML config, no core code changes needed to add Nmap

M2.5: Worker Infrastructure (Redis + worker pool)
  └── Gate 2.5: Manually enqueued job picked up by worker, findings in DB

M3: Basic REST API (trigger scan, read findings)
  └── Gate 3: curl can trigger a scan and read results

M4: OCSF inline mapping
  └── Gate 4: findings.ocsf populated, export file written

M5: Full pipeline stages (Discovery → Enum → Vuln Scan) + Nuclei
  └── Gate 5: 3-stage pipeline runs end-to-end with 3 tools

M6: Multi-target + scan profiles
  └── Gate 6: multi-target scan and stage filter both work

M7: Asset persistence + dedup validation
  └── Gate 7: re-scanning same target does not grow finding count

M8: Dashboard (minimal UI)
  └── Gate 8: findings visible in browser

M9: Hardening — concurrency cap, health check, volume wiring
  └── Gate 9: system survives 50-subdomain scan without crashing

M10: Add any new tool — zero code changes
  └── Gate 10: new tool integrated via YAML only, no PR to core
```

---

## Milestone 1 — Skeleton, DB, and One Tool (Subfinder)

### Goal
The smallest possible end-to-end path: run Subfinder against a target, save findings to PostgreSQL. No API, no YAML plugin system yet. Just prove the pipeline core works.

### Scope
- Docker Compose with `api` + `db` + `redis` services (no dashboard — Redis added now even though M1 doesn't use the queue, adding it later breaks docker-compose significantly)
- PostgreSQL schema: `assets`, `scan_runs`, `scan_targets`, `tool_executions`, `findings` tables — with `mode` column on `scan_runs`, `source_count`/`confidence`/`sources` columns on `findings`, and `chunk_index`/`chunk_total`/`tier` columns on `tool_executions` from day one
- `tool_loader.py` — hardcoded Subfinder config (NOT YAML yet — that's M2)
- `tool_executor.py` — runs subfinder via asyncio subprocess inside the worker container, captures stdout
- `normalizer.py` — parses Subfinder JSONL, upserts findings
- `engine.py` — single-stage, single-tool, no stage concept yet
- Alembic migration for the schema (with `downgrade()`)
- One Python script `scripts/run_scan.py` to trigger a scan directly (no API)
- `worker/Dockerfile` stub — installs subfinder only for M1

### What is explicitly NOT in this milestone
- YAML plugin system
- REST API
- OCSF mapping
- Multi-tool or multi-stage
- Dashboard

### Deliverables
```
src/pipeline/engine.py          ← single-tool runner
src/pipeline/tool_executor.py   ← asyncio subprocess + Docker
src/pipeline/normalizer.py      ← Subfinder output → findings
src/domain/models.py            ← SQLAlchemy models
src/domain/repository.py        ← DB upsert helpers
alembic/versions/001_initial_schema.py
scripts/run_scan.py             ← manual trigger
worker/Dockerfile               ← stub with subfinder installed
docker-compose.yml              ← api + db + redis
```

### Gate 1 — Must pass before M2

| Check | How to verify |
|---|---|
| DB schema created | `alembic upgrade head` runs clean |
| Subfinder runs | `python scripts/run_scan.py example.com` exits without exception |
| Findings saved | `SELECT count(*) FROM findings;` returns > 0 |
| Re-run dedup | Run same scan twice — finding count stays the same, `last_seen` updates |
| Alembic downgrade | `alembic downgrade -1` runs clean |
| No hardcoded tool name in `engine.py` | `grep "subfinder" src/pipeline/engine.py` returns zero |

---

## Milestone 2 — YAML Plugin Loader + Second Tool (Nmap)

### Goal
Prove the plugin model: replace the hardcoded Subfinder config with a YAML descriptor, then add Nmap by dropping a second YAML file — zero changes to `engine.py`, `normalizer.py`, or `tool_executor.py`.

### Scope
- `tool_loader.py` — reads `tools/*.yaml`, validates schema, builds `ToolDescriptor` objects
- `tools/subfinder.yaml` — full YAML descriptor for Subfinder
- `tools/nmap.yaml` — full YAML descriptor for Nmap
- `engine.py` updated to read tools from registry (not hardcoded)
- `normalizer.py` updated to use `tool.output_parser` config
- Both tools run in the same stage for now (no stage concept yet — that's M5)

### YAML files to write in this milestone
- `subfinder.yaml` — stage: discovery, tier: 1, input_type: domain, output: JSONL, batch_input: true, batch_flag: -dL, mode_profiles.full and mode_profiles.quick declared
- `nmap.yaml` — stage: enumeration, tier: 1 (Nmap goes into worker/Dockerfile, not as a per-execution Docker image), input_type: ip, output: JSONL (with `-oJ` flag), batch_input: true, batch_flag: -iL, mode_profiles.full and mode_profiles.quick declared (args may be identical for now)

### Gate 2 — Must pass before M2.5

| Check | How to verify |
|---|---|
| Subfinder still works | Same Gate 1 scan passes with YAML-based config |
| Nmap added with zero core changes | Add `nmap.yaml`, run scan, verify Nmap findings in DB — no edits to `engine.py`, `normalizer.py`, or `tool_executor.py` |
| Nmap is Tier 1 | Nmap binary is in `worker/Dockerfile`, not spawned as an on-demand Docker container |
| Validator rejects bad YAML | Remove required field from a YAML, verify startup error is clear |
| Unknown YAML fields ignored | Add a fake field to `subfinder.yaml`, verify no crash |
| Tool names absent from core | `grep -r "subfinder\|nmap" src/pipeline/ src/domain/` → zero results |
| `enabled: false` works | Set `nmap.yaml` enabled: false, run scan, verify Nmap did NOT run |
| Batch flag verified manually | Run `subfinder -dL targets.txt -json -silent` and `nmap -iL targets.txt -oJ` manually — confirm expected output before writing YAML |
| mode_profiles present | `grep -L "mode_profiles" tools/*.yaml` → zero results |

---

## Milestone 2.5 — Worker Infrastructure

### Goal
Set up Redis + worker pool before building the API, since the API depends on the queue. Prove that a job can be enqueued, picked up by a worker, executed, and results written to DB.

### Scope
- Redis already in docker-compose from M1 — confirm it is healthy
- `src/queue/producer.py` — enqueue a job (tool name + targets file path + scan_run_id)
- `src/queue/consumer.py` — pull and execute a job
- `worker/Dockerfile` — core container with subfinder + nmap installed
- `worker/worker.py` — pulls jobs from Redis, executes tool via subprocess, writes results to DB
- Chunker: splits target list into chunks of chunk_size (default 200), writes each chunk to a targets file
- `deploy.replicas: 4` for worker-tier1 in docker-compose

### What is explicitly NOT in this milestone
- Tier 2 worker (that's M5)
- Stage gating (that's M3)
- REST API (that's M3)

### Deliverables
```
src/queue/producer.py       ← enqueues jobs into Redis
src/queue/consumer.py       ← worker job handler
src/queue/stage_gate.py     ← stub only (stage gating implemented in M3)
worker/Dockerfile           ← core container with subfinder + nmap
worker/worker.py            ← pulls jobs, executes tool, writes results to DB
```

### Gate 2.5 — Must pass before M3

| Check | How to verify |
|---|---|
| Manual enqueue → worker picks up | Manually enqueue a job into Redis → verify worker picks it up → verify findings in DB |
| 2 worker replicas → no duplication | Run with 2 worker replicas → verify both pull different jobs (no duplicate execution) |
| Worker crash recovery | Kill one worker mid-job → verify job returns to queue and another worker picks it up |
| Chunker splits correctly | Target list of 500 domains → verify 3 chunks created (200, 200, 100) |
| Results written to DB | After worker completes → `SELECT count(*) FROM findings;` > 0 |

---

## Milestone 3 — Basic REST API

### Goal
Replace the manual `scripts/run_scan.py` trigger with a proper REST API. `POST /scans` enqueues jobs into Redis and returns 202. Workers execute via the queue built in M2.5.

### Scope
- FastAPI app with API key middleware
- `POST /api/v1/scans` — enqueues jobs into Redis, returns `202 Accepted` with scan ID (single target for now, multi-target is M6)
- `GET /api/v1/scans/{id}` — get scan run status
- `GET /api/v1/scans/{id}/findings` — get findings for a scan run
- `GET /health` — DB connectivity + registry check
- Stage gate implemented in `src/queue/stage_gate.py` — Stage 2 only fires after all Stage 1 jobs complete and DB asset count is confirmed
- `docker-compose.yml` updated to expose port 8000

### What is explicitly NOT in this milestone
- `POST /api/v1/assets` (pre-seeding)
- `PATCH /api/v1/tools/{name}`
- `POST /api/v1/tools/reload`
- OCSF endpoints
- Dashboard

### Gate 3 — Must pass before M4

| Check | How to verify |
|---|---|
| Trigger scan | `curl -X POST /api/v1/scans -H "X-API-Key: ..." -d '{"targets":["example.com"],"mode":"full"}'` returns 202 |
| Non-blocking | Response arrives in < 1 second (scan enqueues into Redis, does not wait for completion) |
| Redis queue shows jobs | After POST: inspect Redis queue — jobs are present for Stage 1 tools |
| Workers pull jobs | `docker logs asm-worker-tier1` shows jobs being picked up |
| Poll for completion | `GET /api/v1/scans/{id}` transitions from `pending` → `running` → `completed` |
| Stage gate fires Stage 2 | After Stage 1 completes: Stage 2 jobs appear in Redis queue |
| Read findings | `GET /api/v1/scans/{id}/findings` returns findings with correct structure |
| Invalid API key | Request without key returns 401 |
| Health endpoint | `GET /health` returns 200 when DB is up; if DB stopped, returns 503 |
| Missing target validation | `POST /scans` with no `targets` field returns 422 |

---

## Milestone 4 — OCSF Inline Mapping

### Goal
Add OCSF 1.1 event generation. Every finding gets an `ocsf` JSONB column populated. Export file written at scan completion.

### Scope
- Add `ocsf JSONB` column to `findings` table (Alembic migration `002_add_ocsf_column.py`)
- Add `ocsf:` block to `subfinder.yaml` and `nmap.yaml` descriptors
- `src/pipeline/ocsf_mapper.py` — maps `Finding` → OCSF 1.1 dict using YAML config
- `src/pipeline/ocsf_exporter.py` — writes `{scan_id}_ocsf.json` to `/exports` volume
- `GET /api/v1/scans/{id}/ocsf` — returns array of OCSF events
- `GET /api/v1/scans/{id}/ocsf/export` — serves the JSON file
- `exports` named volume added to docker-compose

### Gate 4 — Must pass before M5

| Check | How to verify |
|---|---|
| Alembic migration clean | `alembic upgrade head` and `alembic downgrade -1` both pass |
| OCSF column populated | After scan: `SELECT ocsf IS NOT NULL FROM findings LIMIT 1;` → true |
| Class UID matches YAML | `SELECT findings.ocsf->>'class_uid' FROM findings;` matches `ocsf.class_uid` in YAML |
| `finding.uid` = fingerprint | `SELECT ocsf->'finding'->>'uid' = fingerprint FROM findings LIMIT 5;` → all true |
| Time is milliseconds | `SELECT (ocsf->>'time')::bigint > 1000000000000 FROM findings LIMIT 1;` → true |
| `unmapped` present | `SELECT ocsf->'unmapped' IS NOT NULL FROM findings LIMIT 1;` → true |
| Export file written | After scan: `/exports/{scan_id}_ocsf.json` exists on volume, valid JSON |
| Empty scan export | Trigger scan against unreachable target → export file still created, contains `[]` |
| No hardcoded tool name in mapper | `grep "subfinder\|nmap" src/pipeline/ocsf_mapper.py` → zero results |
| New YAML class_uid used | Change `nmap.yaml` ocsf.class_uid to 2001, run scan, verify new findings use 2001 |

---

## Milestone 5 — Full 3-Stage Pipeline + Nuclei

### Goal
Implement the stage-ordering logic (Discovery → Enumeration → Vuln Scan) and add Nuclei as the third tool. Stage 1 output feeds Stage 2, Stage 2 output feeds Stage 3. This is the first fully working end-to-end ASM pipeline.

### Scope
- `src/queue/stage_gate.py` — full implementation: collects assets from DB after Stage N completes, enqueues Stage N+1 jobs
- `scan_targets` table — assets discovered in Stage 1 inserted with `origin: discovered`
- `tools/nuclei.yaml` — Stage 3 descriptor, tier: 1, input_type: url, OCSF class 2004, batch_input: true, mode_profiles.full and mode_profiles.quick declared
- `tools/wpscan.yaml` — Stage 3 descriptor, tier: 2, own container image, batch_input: true, mode_profiles.full and mode_profiles.quick declared
- Tier 2 worker manager: spins up wpscan container on job receipt, stops and removes it on completion (try/finally)
- `tool_executions` status reflects stage and tier: each row has `stage` and `tier` columns populated

### Gate 5 — Must pass before M6

| Check | How to verify |
|---|---|
| Stage order enforced | Stage 2 tool `started_at` is always after Stage 1 `finished_at` (query `tool_executions`) |
| Discovered assets persisted | After scan: `SELECT origin, count(*) FROM scan_targets GROUP BY origin;` shows both `seed` and `discovered` rows |
| Nuclei runs on discovered assets | Nuclei `tool_executions` row shows assets from Stage 1 output as targets |
| One tool failure doesn't kill stage | Set invalid image for Subfinder, verify Amass still runs in Stage 1 |
| Stage 2 has zero assets if Stage 1 finds nothing | Scan unreachable domain → Stage 2 and 3 produce zero executions (graceful) |
| Confidence scoring verified | Run subfinder + amass on same target → verify `source_count=2`, `confidence='medium'` on shared findings |
| Tier 2 container lifecycle | wpscan spins up, completes, container removed — verify with `docker ps -a | grep wpscan` → zero results after scan |

---

## Milestone 6 — Multi-Target + Scan Profiles

### Goal
Extend the scan trigger to accept multiple targets and optional stage/tool filters. Users can now run targeted scans (discovery only, or specific tools only).

### Scope
- `POST /api/v1/scans` — update payload to accept `targets: [...]` array (was single target)
- `POST /api/v1/scans` — add optional `stages: [...]` and `tools: [...]` filter fields
- `engine.py` — respect stage/tool filters; skip filtered-out tools without changing STAGE_ORDER
- Warn in API response if stage filter requested but no prior discovery data exists for the target
- `GET /api/v1/assets` — list all known assets
- `POST /api/v1/assets` — pre-seed asset inventory before scanning

### Gate 6 — Must pass before M7

| Check | How to verify |
|---|---|
| Multi-target scan | `POST /scans` with 2 targets → `scan_targets` has 2 seed rows → findings for both targets present |
| Stage filter | `POST /scans` with `stages: [discovery]` → only Stage 1 tool executions exist in `tool_executions` |
| Tool filter | `POST /scans` with `tools: [subfinder]` → only Subfinder ran, not Amass |
| Warning on skip | `POST /scans` with `stages: [vuln_scan]` on new target → response contains `warnings` array |
| Pre-seed assets | `POST /api/v1/assets` with `[{type: domain, value: example.com}]` → asset appears in `GET /assets` |
| Concurrent asset upsert safe | Trigger 2 simultaneous scans with same target → no 500 errors, no unique constraint crash |

---

## Milestone 7 — Asset Persistence & Dedup Validation

### Goal
Validate that the asset-centric dedup model works correctly across multiple scans. Run the same scan multiple times and verify the system behaves exactly as designed.

### Scope
- No new features — this is a validation milestone
- Write automated tests for all dedup and asset persistence scenarios
- Fix any bugs found during validation before continuing
- Add `GET /api/v1/assets/{id}/findings` — all findings for a given asset across all scans
- Add `GET /api/v1/findings` — paginated global findings with `?asset=`, `?severity=`, `?tool=` filters

### Gate 7 — Must pass before M8

| Check | How to verify |
|---|---|
| Dedup across scans | Run same scan 3 times → `SELECT count(*) FROM findings;` stays constant after run 1 |
| `last_seen` updates | `SELECT last_seen FROM findings WHERE fingerprint = 'X';` advances on each re-scan |
| `first_seen` stable | Same query: `first_seen` never changes after initial discovery |
| Asset cross-scan history | `GET /api/v1/assets/{id}/findings` returns findings from multiple scan runs |
| Findings filter | `GET /findings?severity=high` returns only high findings |
| Findings filter | `GET /findings?tool=nuclei` returns only Nuclei findings |
| `tool_registry` LEFT JOIN | Disable a tool → `GET /findings` still works, no crash |

---

## Milestone 8 — Minimal Dashboard

### Goal
A browser-readable view of the data. Users should be able to see scan runs, findings, and tool status without using `curl`.

### Scope
- React + Vite app in `dashboard/`
- Pages: Dashboard (counts), Scans list, Scan detail, Findings table, Tools list
- All data from REST API only — no direct DB access
- Enable/disable tools via `PATCH /api/v1/tools/{name}`
- `POST /api/v1/tools/reload` callable from the Tools page
- `docker-compose.yml` updated with `dashboard` service on port 3000

### Gate 8 — Must pass before M9

| Check | How to verify |
|---|---|
| Dashboard loads | `http://localhost:3000` loads without console errors |
| Scan visible | Trigger a scan via API → scan appears in Scans list page |
| Findings visible | Scan detail page shows findings with severity, title, asset |
| Filter works | Findings page filter by severity returns correct results |
| Tool toggle | Disable a tool from UI → `PATCH /tools/{name}` called → tool no longer runs in next scan |
| No hardcoded API key | API key read from `VITE_API_KEY` env var, never in source code |

---

## Milestone 9 — Hardening

### Goal
Make the system production-ready for real scan workloads. Fix the rough edges identified during M1–M8. No new features.

### Scope
- Structured logging: every tool execution logs command, exit code, duration, first 500 bytes of stderr
- Semaphore concurrency verified under load (run a scan that discovers 50+ subdomains)
- `GET /health` verified to fail correctly when DB is down
- Docker socket warning comment added to Compose file
- All Alembic migrations verified to have `downgrade()` functions
- `OCSF_EXPORT_DIR` env var respected, defaults to `/exports`
- All `latest` Docker image tags replaced with pinned versions across all YAML files
- Scan stuck in `running` if server restarts mid-scan — add a startup job that resets orphaned `running` scans to `failed` on API startup

### Gate 9 — Must pass before M10

| Check | How to verify |
|---|---|
| Structured logging | Trigger a scan → `docker logs asm-api` shows per-tool log lines with exit code and duration |
| 50-subdomain load | Create a scan with 50 known subdomains seeded → scan completes without OOM or crash |
| Orphaned scan recovery | Start scan → kill API → restart API → orphaned scan status changes to `failed` |
| Health under DB failure | `docker stop asm-db` → `GET /health` returns 503 → `docker start asm-db` → returns 200 |
| No `latest` image tags | `grep "image:.*:latest" tools/*.yaml` → zero results |
| All migrations have downgrade | `grep -L "def downgrade" alembic/versions/*.py` → zero results |

---

## Milestone 10 — Plug In a New Tool (Validation Milestone)

### Goal
Prove the entire architecture goal: a brand-new open-source tool can be integrated with zero changes to any core module, just a YAML descriptor file.

### Suggested new tool for this milestone: `httpx` (HTTP probing)
- Input: domain or IP
- Stage: enumeration
- Output: JSONL with `url`, `status_code`, `title`, `tech`
- OCSF class: 4001 (Network Activity)

### Steps to follow
1. Run `docker run projectdiscovery/httpx:v1.3.9 -l targets.txt -json -silent` against a sample target
2. Capture 5 lines of actual output
3. Write `tools/httpx.yaml` from the actual output (not from docs)
4. Call `POST /api/v1/tools/reload`
5. Trigger a scan
6. Verify findings appear

### Gate 10 — Final gate

| Check | How to verify |
|---|---|
| Zero core changes | `git diff src/` → empty (no changes to `engine.py`, `normalizer.py`, `ocsf_mapper.py`, queue modules, or worker.py) |
| New tool YAML has mode_profiles | `grep "mode_profiles" tools/httpx.yaml` → both `full` and `quick` present |
| Batch mode verified | Tool executes once for all targets (one `tool_executions` row per chunk), not one row per asset |
| For Tier 1 tools: binary in Dockerfile | `grep "httpx" worker/Dockerfile` → binary installed |
| For Tier 2 tools: container cleanup | After scan: `docker ps -a | grep <tool>` → zero results |
| httpx findings in DB | `SELECT * FROM findings WHERE tool_name = 'httpx' LIMIT 5;` returns rows |
| OCSF class correct | `SELECT ocsf->>'class_uid' FROM findings WHERE tool_name = 'httpx' LIMIT 1;` = `'4001'` |
| httpx in tools list | `GET /api/v1/tools` includes httpx with `enabled: true` |
| httpx visible in dashboard | Findings page filterable by `tool=httpx` |

---

## Bug Log Template

When a gate check fails, log it before fixing:

```
## Bug Log

| # | Milestone | Gate Check | What Failed | Root Cause | Fix Applied |
|---|---|---|---|---|---|
| 1 | M1 | Findings saved | count(*) returned 0 | Normalizer skipped rows missing 'ip_addresses' field | Added .get() with empty list default |
```

Create this file at `docs/bug-log.md` when the first bug is found.

---

## Dependency Map

```
M1 (skeleton + Subfinder)
 └─▶ M2 (YAML plugin + Nmap)
      └─▶ M2.5 (worker infrastructure — Redis + worker pool)
           └─▶ M3 (REST API — enqueues into Redis, stage gate)
                └─▶ M4 (OCSF)
                     └─▶ M5 (3-stage pipeline + Nuclei + wpscan Tier 2)
                          └─▶ M6 (multi-target + profiles)
                               └─▶ M7 (dedup validation)
                                    └─▶ M8 (dashboard)
                                         └─▶ M9 (hardening)
                                              └─▶ M10 (new tool = proof of architecture)
```

Each milestone is a strict dependency. M5 cannot start until M4 gate passes.

---

## Tool Introduction Schedule

| Milestone | Tool Added | Tier | Why at this milestone |
|---|---|---|---|
| M1 | Subfinder | Tier 1 | Simplest Go binary, proves core pipeline |
| M2 | Nmap | Tier 1 | Different input/output, proves YAML plugin model |
| M4 | (no new tool) | — | Adding OCSF to existing tools, keep scope narrow |
| M5 | Nuclei | Tier 1 | Third stage, vuln findings, full pipeline |
| M5 | wpscan | Tier 2 | First Tier 2 tool, proves on-demand container lifecycle |
| M10 | httpx or any tool | Tier 1 or 2 | Final proof: YAML only, zero core changes |
| Post-M10 | Amass, Masscan, custom tools | Tier 1 or 2 | Add freely — architecture is proven |
