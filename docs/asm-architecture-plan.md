# ASM Tool — Architecture Plan

> **Version**: 1.4 (post-validation fixes applied 2026-04-06)
> **Date**: 2026-03-26
> **Status**: Draft
> **Methodology**: Make-Plan (Phase-based, LLM-executable)

---

## Requirements Summary (Confirmed via Q&A)

| Dimension | Decision |
|---|---|
| **Target scope** | External attack surface + Internal network (CIDR ranges — internal tool YAML descriptors to be authored post-M2) |
| **Scan trigger** | Multiple targets per scan run (`targets: [...]`), optional stage/tool filter |
| **Asset persistence** | Discovered assets saved to `assets` table (persistent across scans) |
| **Scan profiles** | Stage/tool filter in trigger payload (`stages:`, `tools:`) |
| **Deployment** | Containerized (Docker / Kubernetes) |
| **Output** | Structured JSON / PostgreSQL database, OCSF 1.1 format |
| **OCSF classes** | Detection Finding (2001), Vulnerability Finding (2004), Network Activity (4001) |
| **OCSF storage** | `ocsf JSONB` column on `findings` table + JSON file export per scan |
| **Plugin interface** | YAML config descriptor (no code changes to core) |
| **Execution model** | Two-tier containers (Tier 1 core always-running + Tier 2 specialist on-demand) + Redis task queue + batch input per tool per stage |
| **Scan modes** | `full` (default, built now — depth-first, all tools, aggressive flags) and `quick` (planned, future phase — fast shallow scan) |
| **Worker pool** | 4 Tier 1 workers + 2 Tier 2 workers, single server |
| **Batch input** | Tools receive targets file, one execution per tool per stage, chunk size 200 hosts default |
| **Confidence scoring** | source_count + confidence level on findings (low/medium/high) |
| **Asset model** | Asset-centric (findings anchor to domain/IP) |
| **Storage** | PostgreSQL with JSONB for raw tool output |
| **Failure policy** | Skip & continue (log error, mark tool errored) |
| **Auth** | API key (simple, internal use) |
| **UI** | REST API + basic dashboard |
| **Multi-tenancy** | Single org now (not blocking future addition) |
| **Rate limiting** | Not now (tools self-regulate) |
| **Core invariant** | Pipeline + DB schema + API contract ALL stay stable when adding/removing tools |
| **Tool removal** | Soft disable only (past findings preserved) |
| **Legal guardrails** | None (trusted operators) |
| **Deployment** | Single self-hosted server, Docker Compose with worker replicas |
| **Priority** | Depth and result quality over speed |

---

## Architecture Overview

```
┌──────────────────────────────────────────────────────────────────────┐
│                          ASM Platform                                │
│                                                                      │
│  ┌──────────┐    ┌──────────────────────────────────────────────┐   │
│  │  REST API│    │            Orchestrator Core                  │   │
│  │ (FastAPI)│───▶│  Stage-gated Pipeline + Queue Manager        │   │
│  └──────────┘    └──────────────────┬───────────────────────────┘   │
│        ▲                            │ enqueues jobs                  │
│        │                            ▼                                │
│  ┌──────────┐    ┌──────────────────────────────────────────────┐   │
│  │Dashboard │    │              Redis Task Queue                 │   │
│  │ (React)  │    │  stage-gated: Stage N+1 only after Stage N   │   │
│  └──────────┘    └──────┬───────────────────────┬──────────────┘   │
│                          │                       │                   │
│              ┌───────────▼──────────┐  ┌────────▼──────────────┐   │
│              │  Tier 1 Worker Pool  │  │  Tier 2 Worker Pool   │   │
│              │  (4 workers)         │  │  (2 workers, on-demand│   │
│              │  Core Container      │  │  per scan run)        │   │
│              │  subfinder ✓         │  │  wpscan    (Ruby)     │   │
│              │  amass ✓             │  │  sqlmap    (Python)   │   │
│              │  nmap ✓              │  │  theHarvester         │   │
│              │  nuclei ✓            │  │  nikto     (Perl)     │   │
│              │  httpx ✓             │  │  (own image per tool) │   │
│              │  masscan ✓           │  └───────────────────────┘   │
│              └──────────────────────┘                               │
│                                                                      │
│  ┌───────────────────────────────────────────────────────────────┐  │
│  │                    PostgreSQL (Asset DB)                       │  │
│  │  assets | scan_runs | scan_targets | tool_executions |         │  │
│  │  findings (+ source_count, confidence) | tool_registry        │  │
│  └───────────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Core Design Principles

1. **The Orchestrator owns the contract** — tools are dumb executors. The YAML descriptor defines all behavior.
2. **Asset-centric data model** — every finding links to an asset (domain, IP, URL). Tools don't define the data shape.
3. **Additive by default** — adding a tool = dropping a YAML file. No code changes to core.
4. **Soft removal** — disabling a tool = `enabled: false` in YAML. History preserved.
5. **Pipeline immutability** — tools declare which stage they belong to. Stage boundaries are fixed in core. Tools cannot break stage ordering.
6. **Schema stability** — raw tool output stored as JSONB. Normalized fields are typed and versioned separately.
7. **OCSF as the standard output contract** — all tool findings are mapped to OCSF 1.1 events. Raw output is preserved alongside. OCSF mapping lives in YAML, not in core code.
8. **Two-tier execution** — Tier 1 core container runs always (Go/C tools, zero startup cost). Tier 2 specialist containers spin up per scan run on demand (Python/Ruby/Perl tools).
9. **Batch input over per-asset execution** — tools receive a targets file, not individual assets. One execution per tool per stage. Chunks control stability, not speed.
10. **Confidence-weighted findings** — the same finding discovered by multiple tools increases `source_count` and `confidence`. High-confidence findings (4+ sources) are prioritized in reporting.
11. **Scan modes as a first-class concept** — `full` mode (default) runs all tools with depth-first flags. `quick` mode (future) runs a subset with fast flags. Both declared in YAML from day one. Core never changes when adding a new mode.

---

## Phase 0 — Documentation Discovery

### Goal
Identify and lock down the actual APIs, frameworks, and patterns before writing a line of implementation code.

### Tasks
- [ ] Read FastAPI docs for background task patterns and dependency injection
- [ ] Read SQLAlchemy 2.x async patterns for PostgreSQL
- [ ] Confirm FastAPI BackgroundTasks behavior — does it survive request lifecycle? (Answer: yes for in-process tasks; document the caveat that tasks are lost on server restart mid-scan)
- [ ] Study existing YAML-descriptor plugin patterns (Nuclei templates for inspiration)
- [ ] Read Docker SDK for Python (tool container execution)
- [ ] Research Redis task queue options — Celery vs ARQ vs RQ for Python async workers. Confirm which integrates cleanest with FastAPI async.
- [ ] Verify batch input flags for each planned tool: subfinder (-dL), amass (-df), nmap (-iL), nuclei (-l), httpx (-l), masscan (-iL)
- [ ] Research Docker SDK for Python — specifically `docker.from_env().containers.run()` for Tier 2 on-demand containers
- [ ] Check existing open-source ASM frameworks (osmedeus, reconFTW) for prior art on pipeline stage design
- [ ] Read OCSF 1.1 schema spec — confirm exact field names for classes 2001, 2004, 4001 (ocsf-schema.org)
- [ ] Identify mandatory vs optional OCSF fields per class — build the minimum required field list
- [ ] Review `python-ocsf-sdk` or equivalent library availability; if none, plan to build a thin mapper

### Deliverable
A locked "Allowed APIs" list: exact import paths, async patterns, YAML schema version, container execution method.

### Anti-patterns to guard against
- Do NOT invent Celery APIs — read the actual task signature
- Do NOT assume Docker SDK method names — verify against docs
- Do NOT copy reconFTW's monolithic bash approach — understand it as prior art only

---

## Phase 1 — Core Domain Models & Database Schema

### Goal
Define the PostgreSQL schema that will NOT change when tools are added or removed.

### What to implement

#### Tables

```sql
-- Core asset entity (the anchor of everything)
CREATE TABLE assets (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    type        VARCHAR(50) NOT NULL,  -- domain, ip, url, cidr
    value       TEXT NOT NULL UNIQUE,
    tags        JSONB DEFAULT '{}',
    created_at  TIMESTAMPTZ DEFAULT now(),
    updated_at  TIMESTAMPTZ DEFAULT now()
);

-- A scan run = one triggered execution (may cover multiple targets)
CREATE TABLE scan_runs (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    status      VARCHAR(20) NOT NULL DEFAULT 'pending',
    mode        VARCHAR(10) NOT NULL DEFAULT 'full',  -- full | quick
    config      JSONB NOT NULL DEFAULT '{}',
    started_at  TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ DEFAULT now()
);

-- Many-to-many: which assets are in scope for a scan run
-- Also records whether an asset was a seed target (provided by user) or discovered
CREATE TABLE scan_targets (
    scan_run_id  UUID NOT NULL REFERENCES scan_runs(id),
    asset_id     UUID NOT NULL REFERENCES assets(id),
    origin       VARCHAR(20) NOT NULL DEFAULT 'seed',  -- seed | discovered
    PRIMARY KEY (scan_run_id, asset_id)
);

-- One row per tool execution per scan
CREATE TABLE tool_executions (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_run_id  UUID NOT NULL REFERENCES scan_runs(id),
    tool_name    VARCHAR(100) NOT NULL,
    stage        VARCHAR(50) NOT NULL,
    tier         INTEGER NOT NULL DEFAULT 1,       -- 1 = core container, 2 = specialist
    chunk_index  INTEGER NOT NULL DEFAULT 0,
    chunk_total  INTEGER NOT NULL DEFAULT 1,
    status       VARCHAR(20) NOT NULL DEFAULT 'pending',  -- pending|running|completed|errored|skipped
    raw_output   JSONB,
    error_msg    TEXT,
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ
);

-- Normalized findings anchored to assets
CREATE TABLE findings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id),
    scan_run_id     UUID NOT NULL REFERENCES scan_runs(id),
    tool_name       VARCHAR(100) NOT NULL,
    finding_type    VARCHAR(100) NOT NULL,
    severity        VARCHAR(20),
    title           TEXT NOT NULL,
    detail          JSONB NOT NULL DEFAULT '{}',
    ocsf            JSONB,
    fingerprint     TEXT NOT NULL,
    source_count    INTEGER NOT NULL DEFAULT 1,
    confidence      VARCHAR(10) NOT NULL DEFAULT 'low',  -- low | medium | high
    sources         JSONB NOT NULL DEFAULT '[]',          -- list of tool names that found this
    fingerprint_version INTEGER NOT NULL DEFAULT 1,       -- algorithm version; increment if fingerprint formula changes
    first_seen      TIMESTAMPTZ DEFAULT now(),
    last_seen       TIMESTAMPTZ DEFAULT now(),
    UNIQUE(asset_id, fingerprint)
);

CREATE INDEX idx_findings_ocsf ON findings USING GIN(ocsf);

-- Tool registry (mirrors YAML on disk, synced at startup)
CREATE TABLE tool_registry (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        VARCHAR(100) NOT NULL UNIQUE,
    stage       VARCHAR(50) NOT NULL,
    version     TEXT,
    enabled     BOOLEAN DEFAULT true,
    config      JSONB NOT NULL DEFAULT '{}'
);
```

### Key design decisions
- `findings` has a `fingerprint` unique constraint — dedup is enforced at DB level
- `raw_output` is JSONB — tool output schema never needs a migration
- `tool_registry` is populated from YAML at startup — source of truth stays YAML files on disk

### Key design decisions (OCSF, scan targets, asset persistence)
- OCSF is stored inline as `findings.ocsf JSONB` — no separate table, one write per finding, full traceability in a single row
- `scan_targets` junction table replaces `scan_runs.target TEXT` — supports multi-target scans and tracks whether each asset was a user seed or auto-discovered
- Discovered assets are upserted into `assets` table (persistent) — same asset across scan runs gets the same row, `last_seen` on findings handles temporal tracking
- OCSF mapping is driven by the tool YAML descriptor (`ocsf:` block) — no hardcoded class assignments in code

### Verification checklist
- [ ] `findings(asset_id, fingerprint)` unique constraint enforced
- [ ] `scan_runs` status transitions are validated (no invalid states)
- [ ] Foreign keys are all indexed
- [ ] JSONB columns have GIN indexes for query performance

### Anti-pattern guards
- Do NOT put tool-specific columns in `findings` — use `detail JSONB`
- Do NOT store file paths in `raw_output` — store actual content
- Do NOT skip the `fingerprint` column — dedup without it becomes painful

---

## Phase 2 — Tool YAML Descriptor Schema

### Goal
Define the complete YAML schema that describes any tool. This is the single contract between tool authors and the orchestrator.

### What to implement

#### YAML Tool Descriptor (`/tools/subfinder.yaml`)

```yaml
# Tool Descriptor Schema v1
name: subfinder
version: "2.6.3"
enabled: true
tier: 1                   # 1 = core container | 2 = specialist (own image)
stage: discovery
description: "Fast passive subdomain enumeration"

# Tier 1 tools use the shared core container — no image needed here
# Tier 2 tools specify their own image:
# container:
#   image: "wpscanteam/wpscan:3.8.25"

runtime: go                     # go | c | python | ruby | perl — enforced: tier 1 requires go or c

execution:
  input_type: domain
  batch_input: true               # tool accepts a targets file
  batch_flag: "-dL"               # flag used to pass the targets file
  chunk_size: 200                 # max targets per chunk (stability, not speed)
  timeout_seconds: 3600           # 1 hour — depth over speed
  output_format: jsonl
  output_capture: stdout          # stdout (default) | file — use file for tools that write output to disk

auth:
  type: none                      # none (default) | env_var | header
  # credential_key: MY_API_TOKEN  # env var name when type=env_var

  # Mode profiles — full is default and only mode built now
  # quick mode args are declared now so the structure is ready
  mode_profiles:
    full:                         # depth-first, all sources, aggressive
      args:
        - "-dL"
        - "{{targets_file}}"
        - "-all"                  # all sources including slow ones
        - "-json"
        - "-silent"
    quick:                        # fast, passive only — FUTURE PHASE, not built yet
      args:
        - "-dL"
        - "{{targets_file}}"
        - "-json"
        - "-silent"

output_parser:
  type: jsonl
  asset_field: "host"
  asset_type: domain
  finding_type: subdomain
  severity: info
  title_template: "Subdomain discovered: {{host}}"
  detail_fields:
    - ip_addresses
    - sources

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
    src_endpoint.hostname: "host"
    metadata.product.name: "subfinder"
    finding.title: "{{title}}"
```

#### Tier 2 Tool Descriptor Example (`/tools/wpscan.yaml`)

```yaml
# Tier 2 Specialist Tool Example
name: wpscan
version: "3.8.25"
enabled: true
tier: 2                           # own container, spun up per scan run
stage: vuln_scan
description: "WordPress vulnerability scanner"

runtime: ruby                         # go | c | python | ruby | perl — tier 2 allows any runtime

container:
  image: "wpscanteam/wpscan:3.8.25"   # Tier 2 always declares own image

execution:
  input_type: url
  batch_input: true
  batch_flag: "--url-list"
  chunk_size: 50                        # WordPress scans are heavy — smaller chunks
  timeout_seconds: 7200                 # 2 hours
  output_capture: stdout                # stdout | file

  mode_profiles:
    full:
      args:
        - "--url-list"
        - "{{targets_file}}"
        - "--enumerate"
        - "ap,at,cb,dbe"        # all plugins, themes, config backups, db exports
        - "--format"
        - "json"
    quick:                              # FUTURE PHASE
      args:
        - "--url-list"
        - "{{targets_file}}"
        - "--format"
        - "json"

output_parser:
  type: json
  asset_field: "target_url"
  asset_type: url
  finding_type: vuln
  severity: high
  title_template: "WordPress vulnerability: {{target_url}}"
  detail_fields:
    - interesting_findings
    - vulnerabilities

error_handling:
  on_timeout: skip
  on_nonzero_exit: skip
  max_retries: 0

ocsf:
  class_uid: 2004
  class_name: "Vulnerability Finding"
  category_uid: 2
  activity_id: 1
  severity_id: 4
  status_id: 1
  field_mappings:
    dst_endpoint.hostname: "target_url"
    finding.title: "{{title}}"
```

#### Schema rules (enforced by orchestrator at load time)
- `name` must be unique across all YAML files
- `stage` must be one of: `discovery`, `enumeration`, `vuln_scan`, `custom`
- `tier` must be 1 or 2. Tier 2 tools must declare `container.image`. Tier 1 tools use the shared core container.
- `runtime` must be one of: `go`, `c`, `python`, `ruby`, `perl`. **Tier 1 tools must declare `runtime: go` or `runtime: c`** — enforced by validator. Tier 2 tools may use any runtime.
- `execution.input_type` must be one of: `domain`, `ip`, `url`, `cidr`
- `execution.batch_input` must be `true` — per-asset execution is not supported
- `execution.mode_profiles.full` is required — `quick` is optional but strongly encouraged from day one
- `execution.output_capture` must be `stdout` or `file` (default: `stdout`)
- `auth.type` must be `none`, `env_var`, or `header` (default: `none`)
- `output_parser.asset_field` must exist in the tool's actual output

### Tool Descriptor Validator (runs at startup)

```python
# src/tool_loader.py
def validate_descriptor(descriptor: dict) -> None:
    required = ["name", "stage", "tier", "runtime", "execution", "output_parser"]
    for field in required:
        if field not in descriptor:
            raise InvalidDescriptorError(f"Missing required field: {field}")
    valid_stages = {"discovery", "enumeration", "vuln_scan", "custom"}
    if descriptor["stage"] not in valid_stages:
        raise InvalidDescriptorError(f"Invalid stage: {descriptor['stage']}")
    if descriptor["tier"] not in (1, 2):
        raise InvalidDescriptorError(f"Invalid tier: {descriptor['tier']} — must be 1 or 2")
    valid_runtimes = {"go", "c", "python", "ruby", "perl"}
    if descriptor["runtime"] not in valid_runtimes:
        raise InvalidDescriptorError(f"Invalid runtime: {descriptor['runtime']}")
    # Tier 1 must be a compiled Go or C binary — no interpreted runtimes in the shared container
    if descriptor["tier"] == 1 and descriptor["runtime"] not in ("go", "c"):
        raise InvalidDescriptorError(
            f"Tier 1 tools must use runtime 'go' or 'c', got '{descriptor['runtime']}'. "
            "Python/Ruby/Perl tools must be Tier 2 with their own container image."
        )
    if descriptor["tier"] == 2 and "container" not in descriptor:
        raise InvalidDescriptorError("Tier 2 tools must declare container.image")
    if not descriptor.get("execution", {}).get("batch_input"):
        raise InvalidDescriptorError("execution.batch_input must be true")
    if "mode_profiles" not in descriptor.get("execution", {}):
        raise InvalidDescriptorError("execution.mode_profiles is required — declare both full and quick")
    valid_output_capture = {"stdout", "file"}
    output_capture = descriptor.get("execution", {}).get("output_capture", "stdout")
    if output_capture not in valid_output_capture:
        raise InvalidDescriptorError(f"execution.output_capture must be 'stdout' or 'file', got '{output_capture}'")
    valid_auth_types = {"none", "env_var", "header"}
    auth_type = descriptor.get("auth", {}).get("type", "none")
    if auth_type not in valid_auth_types:
        raise InvalidDescriptorError(f"auth.type must be one of {valid_auth_types}, got '{auth_type}'")
```

### Verification checklist
- [ ] Validator rejects YAML missing required fields
- [ ] `{{target}}` template renders correctly for all input types
- [ ] Validator runs at startup before any scan is accepted
- [ ] Unknown fields in YAML are ignored (forward compatibility)

### Anti-pattern guards
- Do NOT put business logic in YAML — only declarative config
- Do NOT allow `{{arbitrary_template}}` — only `{{target}}` is supported in v1
- Do NOT version YAML files by filename — use the `version` field inside
- Do NOT use array index syntax in `ocsf.field_mappings` in v1 — flat key → OCSF path only

---

## Phase 3 — Pipeline Engine

### Goal
Implement the stage-gated pipeline using Redis task queue. Orchestrator enqueues jobs. Workers pull and execute. Stage N+1 only starts after all Stage N jobs complete.

### Execution flow

```
Trigger scan(targets, mode='full')
  │
  ▼
Orchestrator:
  1. Create scan_run in DB (status=running, mode=full)
  2. Upsert seed targets into assets + scan_targets
  3. Chunk targets into groups of chunk_size
  4. Enqueue Stage 1 jobs into Redis for each (tool, chunk) pair
  │
  ▼
Redis Queue (stage_1_jobs):
  [subfinder, chunk_1] → Tier 1 Worker 1
  [subfinder, chunk_2] → Tier 1 Worker 2
  [amass, chunk_1]     → Tier 1 Worker 3
  [amass, chunk_2]     → Tier 1 Worker 4
  │
  ▼ (all Stage 1 jobs complete)
Orchestrator:
  5. Collect discovered assets from DB
  6. Chunk into groups, enqueue Stage 2 jobs
  │
  ▼
Redis Queue (stage_2_jobs):
  [nmap, chunk_1]   → Tier 1 Worker
  [httpx, chunk_1]  → Tier 1 Worker
  [wpscan, chunk_1] → Tier 2 Worker (spun up now)
  │
  ▼ (all Stage 2 jobs complete)
  ...Stage 3...
  │
  ▼
COMPLETE → update scan_run status, trigger OCSF export
```

#### Key modules

```python
# src/queue/producer.py  — enqueues jobs into Redis
# src/queue/consumer.py  — worker job handler
# src/queue/stage_gate.py — monitors stage completion, enqueues next stage
# worker/worker.py       — pulls jobs from Redis, executes tools, writes results to DB
```

### Verification checklist
- [ ] Stage order is always `discovery → enumeration → vuln_scan` regardless of YAML order
- [ ] Stage N+1 only starts after all Stage N jobs report DB write confirmed (not just Redis status)
- [ ] Tool failures do not abort the stage — errored jobs are logged and skipped
- [ ] Timeout enforced per tool using `tool.execution.timeout_seconds`
- [ ] New tools in existing stages slot in without modifying the orchestrator
- [ ] Workers pull jobs concurrently — no duplicate execution of same job

### Startup restart recovery (required)

On API container start, before accepting scan requests, run a reconciliation pass:

```python
# src/api/main.py — called in FastAPI startup event
async def reconcile_orphaned_scans():
    """
    Any scan_run stuck in 'running' at startup was interrupted mid-execution
    (server restart, OOM kill, etc). Mark them failed so users are not left
    waiting on a scan that will never complete.
    """
    await db.execute(
        "UPDATE scan_runs SET status='failed', finished_at=now() "
        "WHERE status='running'"
    )
```

The chosen queue library **must** support job visibility timeout and automatic re-queuing of crashed workers (ARQ supports this via heartbeat; Celery supports it via `task_acks_late`). Confirm this during Phase 0 library selection.

### Anti-pattern guards
- Do NOT hardcode tool names in the orchestrator — it reads from registry only
- Do NOT start Stage 2 based on Redis job count — check PostgreSQL asset count
- Do NOT iterate per-asset in the execution loop — chunk the target list and pass the file once
- Do NOT pass raw subprocess output directly to DB — always go through output parser first
- Do NOT assume in-progress Redis jobs survive a restart — always reconcile `scan_runs` on startup

---

## Phase 4 — Output Normalizer & Deduplication

### Goal
Parse each tool's raw output into normalized `findings` rows using the tool's YAML `output_parser` config.

### What to implement

```python
# src/pipeline/normalizer.py

class OutputNormalizer:
    def normalize(self, raw: str, tool: ToolDescriptor, scan_run_id: UUID) -> list[Finding]:
        findings = []
        rows = self._parse_raw(raw, tool.output_parser.type)
        for row in rows:
            asset_value = row.get(tool.output_parser.asset_field)
            if not asset_value:
                continue
            detail = {k: row.get(k) for k in tool.output_parser.detail_fields}
            title = tool.output_parser.title_template.replace(
                "{{" + tool.output_parser.asset_field + "}}", asset_value
            )
            fingerprint = hashlib.sha256(
                f"{tool.name}:{asset_value}:{tool.output_parser.finding_type}".encode()
            ).hexdigest()
            findings.append(Finding(
                asset_value=asset_value,
                asset_type=tool.output_parser.asset_type,
                scan_run_id=scan_run_id,
                tool_name=tool.name,
                finding_type=tool.output_parser.finding_type,
                severity=tool.output_parser.severity,
                title=title,
                detail=detail,
                fingerprint=fingerprint,
            ))
        return findings
```

#### Upsert on dedup fingerprint — with confidence scoring

```python
# Confidence upsert — increments source_count when multiple tools find same finding
INSERT INTO findings (..., source_count, confidence, sources)
VALUES (..., 1, 'low', '["subfinder"]')
ON CONFLICT (asset_id, fingerprint)
DO UPDATE SET
  last_seen    = now(),
  source_count = findings.source_count + 1,
  sources      = findings.sources || '["new_tool_name"]'::jsonb,
  confidence   = CASE
    WHEN findings.source_count + 1 >= 4 THEN 'high'
    WHEN findings.source_count + 1 >= 2 THEN 'medium'
    ELSE 'low'
  END,
  ocsf = EXCLUDED.ocsf
```

### Verification checklist
- [ ] Fingerprint is deterministic (same tool + asset + finding_type always same hash)
- [ ] Upsert used, not INSERT — re-scans don't create duplicate findings
- [ ] `detail` field is always a dict, never a string
- [ ] `asset_value` from tool output is validated before saving
- [ ] `source_count` increments correctly when two tools find the same finding in the same scan
- [ ] `confidence` transitions: 1 source = low, 2-3 sources = medium, 4+ sources = high
- [ ] `sources` JSONB array does not accumulate duplicate tool names

### Anti-pattern guards
- Do NOT include `scan_run_id` in the fingerprint — same finding across runs = same fingerprint
- Do NOT use tool's raw row as `detail` directly — extract only declared `detail_fields`
- Do NOT generate a new UUID for each upsert — the conflict on `(asset_id, fingerprint)` is the dedup key

---

## Phase 4.5 — OCSF Mapper & Export

### Goal
After each finding is normalized, produce an OCSF 1.1 event and store it inline in `findings.ocsf` (no separate table). At scan completion, export all OCSF events for the scan as a JSON file.

### OCSF class mapping by tool stage

| Tool / Finding Type | OCSF Class UID | Class Name |
|---|---|---|
| Subfinder / Amass (subdomain) | 4003 | DNS Activity |
| Nmap / Masscan (open port) | 4001 | Network Activity |
| httpx (HTTP service) | 4001 | Network Activity |
| Nuclei (vuln template hit) | 2004 | Vulnerability Finding |
| Generic / unknown | 2001 | Detection Finding |

> The correct class is declared in each tool's YAML `ocsf.class_uid` — not hardcoded in the mapper.

### OCSF event structure (class 2004 — Vulnerability Finding)

```json
{
  "class_uid": 2004,
  "class_name": "Vulnerability Finding",
  "category_uid": 2,
  "activity_id": 1,
  "severity_id": 3,
  "status_id": 1,
  "time": 1711449600000,
  "metadata": {
    "version": "1.1.0",
    "product": {
      "name": "nuclei",
      "version": "3.1.0",
      "vendor_name": "ProjectDiscovery"
    }
  },
  "finding": {
    "title": "SQL Injection detected: admin.example.com",
    "uid": "<fingerprint>",
    "first_seen_time": 1711449600000,
    "last_seen_time": 1711449600000
  },
  "vulnerabilities": [{
    "title": "SQL Injection",
    "severity": "High",
    "cve": { "uid": "CVE-2024-XXXX" }
  }],
  "dst_endpoint": {
    "hostname": "admin.example.com",
    "ip": "1.2.3.4"
  },
  "unmapped": {}
}
```

### What to implement

```python
# src/pipeline/ocsf_mapper.py

OCSF_SEVERITY_MAP = {
    "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5
}

class OCSFMapper:
    def map_finding(self, finding: Finding, tool: ToolDescriptor) -> dict:
        ocsf_cfg = tool.ocsf
        base = {
            "class_uid":    ocsf_cfg.class_uid,
            "class_name":   ocsf_cfg.class_name,
            "category_uid": ocsf_cfg.category_uid,
            "activity_id":  ocsf_cfg.activity_id,
            "severity_id":  OCSF_SEVERITY_MAP.get(finding.severity, 0),
            "status_id":    ocsf_cfg.status_id,
            "time":         int(finding.first_seen.timestamp() * 1000),
            "metadata": {
                "version": "1.1.0",
                "product": {"name": tool.name, "version": tool.version}
            },
            "finding": {
                "title":           finding.title,
                "uid":             finding.fingerprint,
                "first_seen_time": int(finding.first_seen.timestamp() * 1000),
                "last_seen_time":  int(finding.last_seen.timestamp() * 1000),
            },
            "unmapped": finding.detail,  # tool-specific detail goes here
        }
        # Apply field_mappings from YAML
        for ocsf_path, tool_field in ocsf_cfg.field_mappings.items():
            value = self._resolve_field(finding, tool_field)
            if value is not None:
                self._set_nested(base, ocsf_path, value)
        return base

    def _resolve_field(self, finding: Finding, field_expr: str):
        # supports "detail.ip_addresses[0]" style paths
        ...

    def _set_nested(self, obj: dict, path: str, value):
        # sets "dst_endpoint.hostname" → obj["dst_endpoint"]["hostname"] = value
        ...
```

#### OCSF write (inline on findings upsert)

```python
# In normalizer, OCSF event is built and stored inline — no separate table write
ocsf_event = ocsf_mapper.map_finding(finding, tool)
# The upsert now includes the ocsf column:
INSERT INTO findings (..., ocsf) VALUES (..., :ocsf_event)
ON CONFLICT (asset_id, fingerprint)
DO UPDATE SET last_seen = now(),
              ocsf = EXCLUDED.ocsf  -- refresh OCSF event on re-scan
```

#### JSON file export (at scan completion)

```python
# src/pipeline/ocsf_exporter.py

class OCSFExporter:
    async def export_scan(self, scan_run_id: UUID, output_dir: Path) -> Path:
        # Query findings.ocsf directly — no separate table needed
        findings = await db.get_findings_with_ocsf(scan_run_id)
        output_path = output_dir / f"{scan_run_id}_ocsf.json"
        with open(output_path, "w") as f:
            json.dump([f.ocsf for f in findings if f.ocsf] or [], f, indent=2, default=str)
        return output_path
```

Export directory: mounted volume at `/exports/<scan_run_id>/ocsf.json`, configurable via env var `OCSF_EXPORT_DIR`.
**Important**: `exports/` must be a Docker volume mount — not a directory inside the container image (data lost on restart).

### Verification checklist
- [ ] Each finding's `ocsf` column is populated after normalizer runs
- [ ] `findings.ocsf->>'class_uid'` matches `ocsf.class_uid` declared in tool YAML
- [ ] `severity_id` correctly maps from string severity (info→1, critical→5)
- [ ] `findings.ocsf->'finding'->>'uid'` matches `findings.fingerprint` (traceability)
- [ ] JSON export file is valid JSON and contains all events for the scan — even if zero findings (exports `[]`)
- [ ] `unmapped` field captures any detail not covered by `field_mappings`
- [ ] Adding a new tool with a different OCSF class requires only a YAML change — no code change
- [ ] `exports/` directory is a mounted volume, confirmed to persist across container restarts

### Anti-pattern guards
- Do NOT hardcode `class_uid` per tool name in `OCSFMapper` — read from `tool.ocsf.class_uid`
- Do NOT include secrets or raw credentials in the `unmapped` field
- Do NOT use Python `datetime.timestamp()` without converting to milliseconds — OCSF `time` is epoch milliseconds
- Do NOT skip the `unmapped` field — unknown detail should go there, not be silently dropped
- Do NOT use array index syntax (`ip_addresses[0]`) in `ocsf.field_mappings` in v1 — flat keys only

---

## Phase 5 — REST API

### Goal
Expose scan management and findings retrieval as a REST API secured with API key auth.

### Endpoints

```
# Scan management
POST   /api/v1/scans              — trigger a new scan
  Body: {
    "targets": ["enterprise.com", "10.0.0.0/24"],
    "mode": "full",              -- full (default) | quick (future)
    "stages": ["discovery"],     -- optional filter
    "tools": ["subfinder"]       -- optional filter
  }
GET    /api/v1/scans              — list scan runs
GET    /api/v1/scans/{id}         — get scan run status + tool execution breakdown
GET    /api/v1/scans/{id}/findings — get findings for a scan run
GET    /api/v1/scans/{id}/ocsf    — get OCSF events for a scan (JSON array of findings.ocsf)
GET    /api/v1/scans/{id}/ocsf/export — download OCSF JSON file for a scan

# Asset management
GET    /api/v1/assets             — list known assets (?type=domain&tag=)
POST   /api/v1/assets             — pre-seed assets (add known domains/IPs before scanning)
GET    /api/v1/assets/{id}        — get asset detail
GET    /api/v1/assets/{id}/findings — all findings for an asset across all scans

# Findings
GET    /api/v1/findings           — paginated findings with filters (?asset=, ?severity=, ?tool=, ?type=)

# Tools
GET    /api/v1/tools              — list registered tools (from YAML + DB state)
PATCH  /api/v1/tools/{name}       — enable/disable a tool (soft remove)
POST   /api/v1/tools/reload       — re-read all YAML files and sync registry

# Health
GET    /health                    — readiness check (DB connectivity, tool registry loaded)
```

### API Key middleware

```python
# src/api/auth.py
API_KEY_HEADER = "X-API-Key"

async def require_api_key(request: Request):
    key = request.headers.get(API_KEY_HEADER)
    if key != settings.API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")
```

### Verification checklist
- [ ] All endpoints require API key header
- [ ] `POST /scans` validates target format before accepting
- [ ] `GET /findings` supports `?asset=`, `?severity=`, `?tool=` filters
- [ ] `PATCH /tools/{name}` only updates `enabled` field — no other mutations via API
- [ ] Scan trigger is async — returns `202 Accepted` with scan ID immediately

### Anti-pattern guards
- Do NOT expose raw DB IDs that could enumerate records
- Do NOT accept target in scan trigger without basic format validation
- Do NOT block the API thread waiting for scan completion

---

## Phase 6 — Dashboard (Minimal)

### Goal
A lightweight React dashboard that consumes the REST API. Minimal — not a full application.

### Pages

| Page | Description |
|---|---|
| `/` Dashboard | Count cards: total assets, open findings by severity, recent scans |
| `/scans` | List of scan runs with status and finding counts |
| `/scans/{id}` | Scan detail: tool execution statuses + findings |
| `/findings` | Filterable findings table (asset, severity, tool, type) |
| `/tools` | Registered tools list with enable/disable toggle |

### Stack
- React + Vite (minimal, no Next.js overhead)
- TailwindCSS (fast styling)
- React Query (API state management)
- No auth UI needed (API key managed externally)

### Verification checklist
- [ ] Dashboard reads from `/api/v1/` only — no direct DB access
- [ ] Findings table supports filter by severity, tool, asset
- [ ] Tool enable/disable calls `PATCH /api/v1/tools/{name}`
- [ ] No hardcoded API keys in frontend code — reads from env var

---

## Phase 7 — Docker Compose & Container Wiring

### Goal
Full docker-compose setup that wires orchestrator, DB, and tool containers.

### `docker-compose.yml` structure

```yaml
services:
  api:
    build: ./src
    environment:
      - DATABASE_URL=postgresql+asyncpg://asm:asm@db:5432/asm
      - REDIS_URL=redis://redis:6379/0
      - API_KEY=${ASM_API_KEY}
      - OCSF_EXPORT_DIR=/exports
    depends_on:
      db:
        condition: service_healthy
      redis:
        condition: service_healthy
    ports: ["8000:8000"]
    volumes:
      # NOTE: docker.sock intentionally NOT mounted here — only worker-tier2-manager needs it
      - exports:/exports

  worker-tier1:
    # Base image must be pinned to a specific digest in worker/Dockerfile
    # (e.g. FROM ubuntu:22.04@sha256:<digest>) to ensure nmap/masscan libc compatibility
    build: ./worker          # Core container with all Go/C tools installed
    environment:
      - DATABASE_URL=postgresql+asyncpg://asm:asm@db:5432/asm
      - REDIS_URL=redis://redis:6379/0
      - WORKER_TIER=1
    depends_on:
      - redis
      - db
    deploy:
      replicas: 4            # 4 parallel Tier 1 workers
    volumes:
      - exports:/exports
      - workspaces:/workspaces   # shared workspace for targets files (Tier 1 reads from here)

  worker-tier2-manager:
    build: ./src             # Orchestrator manages Tier 2 container lifecycle
    environment:
      - DATABASE_URL=postgresql+asyncpg://asm:asm@db:5432/asm
      - REDIS_URL=redis://redis:6379/0
      - WORKER_TIER=2
    depends_on:
      - redis
      - db
    volumes:
      # WARNING: docker.sock grants root-equivalent host access. Only mount here, never in api service.
      # Long-term migration path: Docker-in-Docker → Kubernetes Jobs API (see pitfall P-15)
      - /var/run/docker.sock:/var/run/docker.sock
      - exports:/exports
      - workspaces:/workspaces   # manager writes targets files here; Tier 2 containers mount same volume

  redis:
    image: redis:7-alpine
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 5

  dashboard:
    build: ./dashboard
    environment:
      - VITE_API_URL=http://localhost:8000
    ports: ["3000:3000"]

  db:
    image: postgres:16
    environment:
      POSTGRES_DB: asm
      POSTGRES_USER: asm
      POSTGRES_PASSWORD: asm
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U asm"]
      interval: 5s
      timeout: 5s
      retries: 5

volumes:
  pgdata:
  exports:
  workspaces:    # shared between tier1 workers and tier2-manager; targets files written here per scan/chunk
```

### Verification checklist
- [ ] API service connects to DB on startup, runs migrations via Alembic
- [ ] `depends_on: db: condition: service_healthy` used — API does not start until Postgres is ready
- [ ] `GET /health` returns 200 when DB is reachable, 503 when not
- [ ] Tool containers are pulled at startup via `docker pull` in entrypoint
- [ ] `ASM_API_KEY` comes from `.env` file, never hardcoded
- [ ] DB volume persists across restarts
- [ ] `exports` named volume is mounted — OCSF files survive container restart

---

## Phase 8 — Verification & End-to-End Test

### Goal
Prove the full pipeline works end-to-end with at least one tool.

### Test scenarios

1. **Add new tool test**: Drop a new YAML file → `POST /api/v1/tools/reload` → verify tool appears in `GET /api/v1/tools` → trigger scan → verify findings
2. **Disable tool test**: `PATCH /tools/subfinder {enabled: false}` → trigger scan → verify subfinder does NOT run → verify other tools still run
3. **Tool failure test**: Set invalid container image in YAML → trigger scan → verify scan completes with tool marked `errored` → verify other tools ran
4. **Dedup test**: Run same scan twice → verify finding count does not increase (only `last_seen` updates)
5. **Schema stability test**: Add new tool YAML → verify no DB migration required → verify existing findings untouched
6. **Multi-target scan test**: `POST /scans` with `targets: [domain1.com, domain2.com]` → verify `scan_targets` has 2 seed rows → verify findings discovered for both
7. **Stage filter test**: `POST /scans` with `stages: [discovery]` → verify only Stage 1 tools ran → no Nmap or Nuclei executions
8. **Asset persistence test**: Run discovery scan → verify discovered subdomains appear in `GET /api/v1/assets` → run second scan → verify same asset rows, only `last_seen` updated on re-found findings
9. **OCSF mapping test**: Run scan with Nuclei → verify `findings.ocsf->>'class_uid'` = `'2004'` → verify `finding.uid` matches `findings.fingerprint`
10. **OCSF export test**: Call `GET /api/v1/scans/{id}/ocsf/export` → verify valid JSON file on volume → verify all events present → verify `schema_version=1.1.0`
11. **OCSF class override test**: Change a tool's `ocsf.class_uid` in YAML → `POST /tools/reload` → run scan → verify new findings use updated class — zero code changes made
12. **Health check test**: Stop Postgres → `GET /health` returns 503 → restart Postgres → `GET /health` returns 200

### Verification checklist
- [ ] All 12 test scenarios pass
- [ ] `docker-compose up` results in working API within 60 seconds
- [ ] `GET /api/v1/findings` returns normalized results from at least one tool
- [ ] `GET /api/v1/scans/{id}/ocsf` returns valid OCSF 1.1 events
- [ ] OCSF export file passes basic JSON schema validation against OCSF 1.1 spec

---

## Directory Structure

```
planning-asm/
├── docs/
│   ├── asm-architecture-plan.md      ← this file
│   └── asm-pitfalls.md               ← pitfall document
├── src/
│   ├── api/
│   │   ├── main.py                   ← FastAPI app + /health endpoint
│   │   ├── auth.py                   ← API key middleware
│   │   └── routes/
│   │       ├── scans.py
│   │       ├── assets.py
│   │       ├── findings.py
│   │       └── tools.py
│   ├── pipeline/
│   │   ├── engine.py                 ← Orchestrator / stage-gate logic
│   │   ├── normalizer.py             ← raw output → findings + ocsf inline
│   │   ├── ocsf_mapper.py            ← findings → OCSF 1.1 event dict
│   │   └── ocsf_exporter.py          ← scan → OCSF JSON file on volume
│   ├── queue/
│   │   ├── producer.py               ← enqueues jobs into Redis
│   │   ├── consumer.py               ← worker job handler
│   │   └── stage_gate.py             ← monitors stage completion, enqueues next stage
│   ├── domain/
│   │   ├── models.py                 ← SQLAlchemy models
│   │   └── repository.py             ← DB access layer
│   └── tool_loader.py                ← YAML loader + validator
├── worker/
│   ├── Dockerfile                    ← Core container with all Tier 1 tools installed
│   └── worker.py                     ← pulls jobs from Redis, executes tools, saves results
├── alembic/
│   ├── env.py
│   └── versions/                     ← migration files (each must have downgrade())
├── tools/
│   ├── subfinder.yaml
│   ├── amass.yaml
│   ├── nmap.yaml
│   ├── nuclei.yaml
│   ├── httpx.yaml
│   └── wpscan.yaml
├── dashboard/
│   └── (React + Vite app)
├── config/
│   └── settings.py
├── tests/
│   ├── test_pipeline.py
│   ├── test_normalizer.py
│   ├── test_ocsf_mapper.py           ← OCSF mapping correctness
│   └── test_api.py
└── docker-compose.yml
```

> **Note**: `exports/` is a Docker named volume (`exports:/exports`), not a directory in the project tree. OCSF export files are written there and persist across container restarts.

---

## How to Add a New Tool (Runbook)

1. **Determine tier and runtime:**
   - Go/C binary → `tier: 1`, `runtime: go` or `runtime: c`. Add binary to `worker/Dockerfile`.
   - Python/Ruby/Perl → `tier: 2`, set correct `runtime:`. Find or build a Docker image. No `worker/Dockerfile` changes.
   - If no public image exists for a Tier 2 tool, create `tools/dockerfiles/<tool_name>/Dockerfile` and build/push to a local registry.
2. Run the tool manually against a sample target. Capture 3–5 lines of actual output. Write `output_parser` fields from real output keys — not from docs.
3. Declare both `full` and `quick` arg profiles in YAML even if `quick` is identical to `full` for now.
4. Set `batch_input: true` and verify the tool's batch flag with a manual test run.
5. Set `output_capture: stdout` (default) unless the tool writes to a file — in that case use `output_capture: file` and ensure the output path is mounted via the `workspaces` volume.
6. Set `auth.type: none` unless the tool requires credentials — use `env_var` and reference a named env var.
7. Pin container image version — never use `:latest`.
8. Call `POST /api/v1/tools/reload`.
9. Zero code changes to core.

**Zero code changes to core. Zero DB migrations.**

## How to Disable a Tool (Runbook)

1. Option A: Set `enabled: false` in the YAML file → restart
2. Option B: `PATCH /api/v1/tools/<name>` with `{"enabled": false}` (persisted in DB)

**Past findings are preserved. The tool simply won't run in future scans.**
