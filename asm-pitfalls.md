# ASM Tool — Pitfall Document

> **Version**: 1.2
> **Date**: 2026-03-26
> **Purpose**: Prevent known failure modes during implementation and future tool additions
> **Read this before**: writing any core module, adding any tool, or changing the DB schema

---

## How to Use This Document

Each pitfall has:
- **Risk level**: Critical / High / Medium
- **When it hits**: The phase or situation where this bites you
- **The trap**: What developers naturally do that causes the problem
- **The fix**: The correct pattern to follow
- **Detection**: How to verify you haven't fallen into this trap

---

## Category 1 — Plugin / Tool Descriptor Pitfalls

### P-01 | Hardcoding tool names in the pipeline engine

| Field | Value |
|---|---|
| **Risk** | Critical |
| **When it hits** | Phase 3 — Pipeline Engine |

**The trap**: Writing `if tool.name == "subfinder": do_special_thing()` anywhere in `PipelineEngine`, `OutputNormalizer`, or any core module.

**Why it happens**: The first tool you integrate (e.g. Subfinder) works differently from others. You patch in a special case. It seems harmless. Then you add 5 more tools and the engine has 10 conditionals.

**The fix**: ALL tool-specific behavior must live in the YAML descriptor. If a tool needs special handling, add a new optional YAML field (e.g. `output_parser.pre_filter`) and handle that field generically.

**Detection**:
```bash
grep -r "subfinder\|amass\|nuclei\|nmap" src/pipeline/ src/api/
# Should return zero results
```

---

### P-02 | Trusting tool output schema without validation

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 4 — Normalizer |

**The trap**: Assuming the tool always outputs the fields your YAML descriptor expects. Nuclei's output schema changes between versions. Subfinder's `-json` flag output has changed across major versions.

**Why it happens**: You test with one version of a tool, it works, you ship. Tool container gets updated, output schema shifts, normalizer silently drops all findings (or crashes).

**The fix**:
- In `OutputNormalizer`, use `.get()` with defaults, never direct key access
- Log a warning when `asset_field` is missing from a row (don't silently skip)
- Pin tool container image versions in YAML (`image: subfinder:v2.6.3` not `latest`)
- Write a schema smoke test per tool: run the tool against a known target, verify output shape

**Detection**:
```python
# This should NEVER appear in normalizer code:
asset_value = row["host"]           # ← KeyError waiting to happen

# This is correct:
asset_value = row.get("host")
if not asset_value:
    logger.warning("Missing asset_field 'host' in row: %s", row)
    continue
```

---

### P-03 | Using `latest` image tag for tool containers

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 7 — Docker wiring, ongoing |

**The trap**: `image: projectdiscovery/nuclei:latest` in your YAML. Two months later Nuclei v3 ships with a different output schema. Your scans silently change behavior.

**The fix**: Always pin to a specific version tag in YAML. Add a `version_check` optional field to YAML so the tool loader can warn if pinned version != installed version.

**Detection**: Grep all tool YAMLs:
```bash
grep "image:.*:latest" tools/
# Should return zero results
```

---

### P-04 | Schema mismatch between YAML `output_parser` and actual tool output

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 4 — when first adding a new tool |

**The trap**: Writing the YAML descriptor from memory or documentation, not from actual tool output. The `asset_field` you declare doesn't match the actual JSON key the tool emits.

**The fix**: Before writing the YAML descriptor for any tool:
1. Run the tool manually: `docker run projectdiscovery/subfinder:v2.6.3 -d example.com -json -silent`
2. Capture 3-5 lines of real output
3. Write your YAML `output_parser` fields from the actual keys, not from docs

**Detection**: Add a dry-run/validate mode to the tool loader:
```bash
asm-cli tools validate subfinder.yaml --sample-output sample.jsonl
# Should confirm all declared fields exist in sample
```

---

## Category 2 — Database Schema Pitfalls

### P-05 | Adding tool-specific columns to the `findings` table

| Field | Value |
|---|---|
| **Risk** | Critical |
| **When it hits** | Anytime a new tool type is added |

**The trap**: Nuclei needs a `template_id` column. Nmap needs a `port` and `protocol` column. You keep adding columns to `findings`. After 10 tools, the table has 30 nullable columns, 90% of which are null for any given row.

**The fix**: Use `detail JSONB`. The `findings` table core columns are fixed forever:
```
id, asset_id, scan_run_id, tool_name, finding_type, severity, title, detail, fingerprint, first_seen, last_seen
```
Tool-specific data lives in `detail`. Query it with `detail->>'template_id'`.

**Detection**: Any PR that adds a column to `findings` beyond the 11 core columns is a red flag and requires explicit justification.

---

### P-06 | Including `scan_run_id` in the dedup fingerprint

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 4 — Normalizer |

**The trap**: Fingerprint = `hash(tool_name + asset + finding_type + scan_run_id)`. Every scan creates new findings. After 100 scans, you have 100x duplicate findings for the same subdomain.

**Why it happens**: `scan_run_id` is in scope when computing fingerprint. It feels natural to include it.

**The fix**: Fingerprint = `hash(tool_name + asset_value + finding_type)`. This is stable across runs. Use the DB upsert to update `last_seen` on re-discovery.

**Detection**:
```python
# Search for scan_run_id in fingerprint computation
grep -n "scan_run_id" src/pipeline/normalizer.py
# Should NOT appear near fingerprint= lines
```

---

### P-07 | Running migrations in production without a rollback plan

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | During development iterations |

**The trap**: Using `alembic upgrade head` in the entrypoint without a corresponding downgrade script. When a migration goes wrong, you can't roll back without manual SQL.

**The fix**: Every Alembic migration must have a `downgrade()` function. Test downgrade in dev before shipping.

**Detection**: Check every migration file:
```bash
grep -L "def downgrade" alembic/versions/*.py
# Should return zero results
```

---

## Category 3 — Pipeline Engine Pitfalls

### P-08 | Using bare `asyncio.gather()` without `return_exceptions=True`

| Field | Value |
|---|---|
| **Risk** | Critical |
| **When it hits** | Phase 3 — Pipeline Engine |

**The trap**: `await asyncio.gather(*tasks)`. One tool raises an exception. The entire gather cancels. Other tools' results are lost. Scan fails completely.

**The fix**: Always `await asyncio.gather(*tasks, return_exceptions=True)`. Check results for exceptions and log them. Never propagate.

**Detection**:
```bash
grep "asyncio.gather" src/pipeline/engine.py
# Every occurrence should have return_exceptions=True
```

---

### P-09 | Stage input contamination (Stage 2 gets Stage 1's in-progress assets)

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 3 — Stage input resolution |

**The trap**: Stage 2 (Enumeration) reads assets from the DB while Stage 1 (Discovery) is still running. It gets partial results. Some assets discovered by Subfinder mid-run are passed to Nmap, others aren't, depending on timing.

**The fix**: Stage 1 must be fully `await`ed before Stage 2 starts. Assets for Stage 2 are fetched from DB only after all Stage 1 tool_executions have status `completed` or `errored`.

```python
async def run_scan(self, scan_run_id, target):
    for stage in self.STAGE_ORDER:
        tools = self.registry.get_tools_for_stage(stage, enabled_only=True)
        assets = await self._get_stage_inputs(stage, scan_run_id, target)
        await self._run_stage(...)  # ← awaited, not fire-and-forget
        # Stage 2 starts ONLY after this await returns
```

**Detection**: Write a test that asserts Stage 2 tool execution timestamps are all AFTER Stage 1 tool completion timestamps.

---

### P-10 | No timeout on subprocess execution

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 3 — ToolExecutor |

**The trap**: `await proc.communicate()` with no timeout. A tool hangs (network issue, stuck process). The entire scan hangs forever. The scan_run stays in `running` state permanently.

**The fix**: Always wrap `proc.communicate()` in `asyncio.wait_for(timeout=tool.execution.timeout_seconds)`. Kill the process on timeout. Mark tool execution as `timeout`.

**Detection**:
```bash
grep "proc.communicate()" src/pipeline/tool_executor.py
# Should NEVER appear without wait_for() wrapper
```

---

### P-11 | Scan fanout explosion with large asset inventory

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | Stage 2 execution on large discovery results |

**The trap**: Discovery finds 500 subdomains. Stage 2 runs Nmap against all 500. That's 500 concurrent Nmap processes. The host runs out of file descriptors. Docker daemon crashes.

**Why it happens**: The pipeline engine does `for tool in tools: for asset in assets: spawn()`. With 3 enumeration tools and 500 assets, that's 1500 concurrent containers.

**The fix**: Add a `max_concurrency` field to the pipeline engine config (default: 20). Use `asyncio.Semaphore` to cap concurrent executions per stage.

```python
sem = asyncio.Semaphore(settings.MAX_STAGE_CONCURRENCY)
async def bounded_run(tool, asset):
    async with sem:
        return await self._run_tool(tool, asset, scan_run_id)
```

**Note**: Not implementing rate limiting in MVP is fine — but add the Semaphore pattern from day 1. It's cheap insurance.

---

## Category 4 — API & Interface Pitfalls

### P-12 | Blocking the API thread on scan execution

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 5 — REST API |

**The trap**: `POST /scans` kicks off the scan and waits for it to finish before returning. Scan takes 10 minutes. Request times out. Client doesn't know if scan started.

**The fix**: `POST /scans` returns `202 Accepted` with a `scan_id` immediately. The scan runs as a background task. The client polls `GET /scans/{id}` for status.

```python
@router.post("/scans", status_code=202)
async def trigger_scan(payload: ScanRequest, background_tasks: BackgroundTasks):
    scan_run = await create_scan_run(payload.target)
    background_tasks.add_task(pipeline.run_scan, scan_run.id, payload.target)
    return {"scan_id": scan_run.id, "status": "pending"}
```

---

### P-13 | Exposing raw PostgreSQL UUIDs as sequential IDs

| Field | Value |
|---|---|
| **Risk** | Low (but worth noting) |
| **When it hits** | API design |

**The trap**: If you accidentally use sequential integer IDs, endpoints like `/scans/1`, `/scans/2` allow enumeration. You can infer how many scans have run.

**The fix**: Use UUIDs as primary keys (already in the schema). This is already correct in the plan — just don't let anyone add integer sequence IDs "for convenience."

---

## Category 5 — Operational Pitfalls

### P-14 | No structured logging from tool executions

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | Debugging, phase 8 + post-launch |

**The trap**: Tool stdout/stderr logged to container stdout only. When a scan fails silently, you have no way to know which tool errored, what command was run, or what output was returned.

**The fix**: Store `error_msg` and the first N bytes of stderr in `tool_executions.error_msg`. Log the full command run, the exit code, and the duration for every tool execution.

---

### P-15 | Docker socket exposure in production

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 7 — Docker wiring |

**The trap**: The orchestrator needs to spawn tool containers, so you mount `/var/run/docker.sock` into the API container. This gives the API container root-equivalent access to the host.

**The fix options**:
1. **Short-term (MVP)**: Mount the socket, but document the security risk. Never expose the API to the public internet without additional controls.
2. **Medium-term**: Use Docker-in-Docker (dind) or a dedicated job runner that owns the socket.
3. **Long-term**: Use Kubernetes Jobs API instead of Docker socket.

**Detection**: Add a warning to the Compose file:
```yaml
# WARNING: Docker socket mount gives this container host-level access.
# Do not expose the API service to untrusted networks.
volumes:
  - /var/run/docker.sock:/var/run/docker.sock
```

---

### P-16 | YAML files loaded once at startup with no reload mechanism

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | Adding/disabling tools post-launch |

**The trap**: You add a new YAML file, expect the tool to be available, trigger a scan — nothing happens. The tool registry was loaded at startup and the new file wasn't picked up.

**The fix**: Add a `POST /api/v1/tools/reload` endpoint (even basic) that re-reads all YAML files and syncs the tool registry. Document this in the runbook.

---

### P-17 | Not testing the "remove a tool" path

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | Phase 8 — Verification |

**The trap**: You test adding tools carefully. You never test disabling one. Turns out `GET /api/v1/findings` has a JOIN that crashes when a `tool_name` in findings has no matching registry entry (tool was removed).

**The fix**: All queries that join `findings` to `tool_registry` must use LEFT JOIN, not INNER JOIN. Test with a tool disabled and verify queries still work.

---

## Category 6 — OCSF Mapping Pitfalls

### P-18 | Hardcoding OCSF class_uid per tool name in the mapper

| Field | Value |
|---|---|
| **Risk** | Critical |
| **When it hits** | Phase 4.5 — OCSFMapper |

**The trap**: Writing `if tool.name == "nuclei": class_uid = 2004` in `OCSFMapper`. You now have the same hardcoded tool names problem as P-01, just in a different file.

**The fix**: `class_uid` comes from `tool.ocsf.class_uid` in the YAML descriptor. The mapper reads it generically. A new tool gets its OCSF class by declaring it in YAML.

**Detection**:
```bash
grep -n "nuclei\|nmap\|subfinder\|amass" src/pipeline/ocsf_mapper.py
# Should return zero results
```

---

### P-19 | Using epoch seconds instead of epoch milliseconds for OCSF `time` field

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 4.5 — OCSFMapper |

**The trap**: `"time": int(finding.first_seen.timestamp())` → produces e.g. `1711449600`. OCSF 1.1 requires the `time` field in **epoch milliseconds**, not seconds. SIEMs and downstream consumers will parse the timestamp as year 1970 or throw a validation error.

**The fix**: `"time": int(finding.first_seen.timestamp() * 1000)`

**Detection**:
```python
# Unit test: verify time field is > 1e12 (milliseconds since epoch are in the trillions)
assert ocsf_event["time"] > 1_000_000_000_000
```

---

### P-20 | Dropping `unmapped` detail instead of preserving it

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | Phase 4.5 — OCSFMapper |

**The trap**: When a tool's `detail` fields don't have a corresponding OCSF `field_mappings` entry, they are silently dropped. An analyst later asks "where's the Nuclei template ID in the OCSF event?" — it's gone.

**The fix**: ALL `finding.detail` keys that are not covered by `field_mappings` must land in `event["unmapped"]`. This is an OCSF convention for tool-specific data that has no standard field.

**Detection**:
```python
# Test: finding with detail={"template_id": "cve-2024"} not in field_mappings
# → ocsf_event["unmapped"]["template_id"] == "cve-2024"
assert ocsf_event.get("unmapped", {}).get("template_id") == "cve-2024"
```

---

### P-21 | OCSF `finding.uid` not matching `findings.fingerprint`

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 4.5 — OCSFMapper |

**The trap**: Using a new UUID for `finding.uid` in the OCSF event instead of the existing `findings.fingerprint`. Traceability is broken — you can't link an OCSF event back to a finding row, and dedup is meaningless across events.

**The fix**: `ocsf_event["finding"]["uid"] = finding.fingerprint` — always. The fingerprint is already unique and stable across runs. It's the natural join key.

**Detection**:
```bash
grep -n "uuid4\|gen_random_uuid\|uuid()" src/pipeline/ocsf_mapper.py
# Should return zero results (no new UUIDs generated in mapper)
```

---

### P-24 | `POST /scans` with multiple targets — upsert collision on `assets`

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Phase 5 — when multi-target scans go live |

**The trap**: Two simultaneous scans both discover the same subdomain. Both try to `INSERT INTO assets (value=...) UNIQUE`. One succeeds. The other crashes with a unique constraint violation. The scan fails.

**The fix**: The `assets` upsert must use `ON CONFLICT (value) DO NOTHING` (or `DO UPDATE SET updated_at = now()`), not a plain INSERT. Same pattern as findings dedup.

```sql
INSERT INTO assets (type, value) VALUES (:type, :value)
ON CONFLICT (value) DO UPDATE SET updated_at = now()
RETURNING id
```

**Detection**: Write a test that triggers two concurrent scans targeting overlapping assets and verifies neither crashes.

---

### P-25 | Stage filter (`stages:` in payload) silently skips dependent stages

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | Phase 5 — scan profile filtering |

**The trap**: User triggers `POST /scans` with `stages: [vuln_scan]` but no discovery was run first. Stage 3 (Nuclei) has zero assets to scan because the `assets` table has no entries for this target. The scan completes with zero findings and no error. User thinks the scan ran correctly.

**The fix**: When a stage filter is provided, check whether prerequisite stages have already produced assets for this target. If not, warn in the API response:
```json
{
  "scan_id": "...",
  "status": "pending",
  "warnings": ["vuln_scan stage requested but no prior discovery data found for target example.com. Consider running discovery first."]
}
```

---

### P-26 | `GET /health` not checking tool registry — returns 200 with broken config

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | Phase 7 — deployment |

**The trap**: `GET /health` only checks DB connectivity. But the YAML tool registry failed to load (bad YAML syntax in one file). The API starts, health returns 200, but every scan immediately fails because the registry is empty.

**The fix**: Health check must verify: (1) DB reachable, (2) at least one tool is registered and enabled.

```python
@router.get("/health")
async def health():
    db_ok = await check_db_connection()
    registry_ok = len(tool_registry.get_all_enabled()) > 0
    if not db_ok or not registry_ok:
        raise HTTPException(503, detail={
            "db": db_ok,
            "registry": registry_ok
        })
    return {"status": "ok"}

---

### P-22 | OCSF export file not generated when scan has zero findings

| Field | Value |
|---|---|
| **Risk** | Low |
| **When it hits** | Phase 4.5 — OCSFExporter |

**The trap**: `OCSFExporter` only runs if findings exist. If a scan returns zero results (e.g. all tools errored, or target has no open ports), no export file is created. Downstream consumers crash on missing file.

**The fix**: Always produce the export file at scan completion, even if empty. An empty scan = `[]` (empty JSON array), not a missing file.

```python
# Always write, even if events list is empty
json.dump(events or [], f, ...)
```

---

### P-23 | OCSF `severity_id` mismatch with tool-declared severity string

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | Phase 4.5 — OCSFMapper |

**The trap**: Nuclei uses severity strings like `"info"`, `"low"`, `"medium"`, `"high"`, `"critical"`. Your `OCSF_SEVERITY_MAP` only handles lowercase. A tool outputs `"High"` (capital H) or `"INFO"`. The map returns `0` (Unknown) for every finding.

**The fix**: Normalize severity to lowercase before mapping:
```python
severity_str = (finding.severity or "").lower()
severity_id = OCSF_SEVERITY_MAP.get(severity_str, 0)
```

**Detection**: Add a test with severity values `"High"`, `"HIGH"`, `"high"` — all should map to `severity_id=4`.

---

## Category 7 — Execution Model & Queue Pitfalls

### P-27 | Running tools per-asset instead of per-stage batch

| Field | Value |
|---|---|
| **Risk** | Critical |
| **When it hits** | Phase 3 — Pipeline Engine |

**The trap**: `for asset in assets: run_tool(tool, asset)` — spawning one execution per asset. With 2000 subdomains and 5 tools, that's 10,000 executions. Even with the core container always running, the overhead of 10,000 subprocess calls, result writes, and queue messages will bottleneck the scan.

**The fix**: Collect all assets for the stage, write to a targets file, pass the file to the tool once. One execution per tool per chunk. The tool handles its own internal parallelism.

**Detection**:
```bash
grep -n "for asset in assets" src/pipeline/engine.py
# Should return zero results. Asset iteration happens only in the chunker, not in the execution loop.
```

---

### P-28 | Ignoring `quick` mode in YAML design even though it's not built yet

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | When adding `quick` mode in a future phase |

**The trap**: Shipping tool YAMLs without `mode_profiles` structure because quick mode isn't needed yet. When you add quick mode later, every YAML file needs to be rewritten. If you have 40+ tools at that point, that's 40+ files to update.

**The fix**: Declare `mode_profiles.full` and `mode_profiles.quick` in every YAML from day one. Quick args can be identical to full args initially — that's fine. The structure is what matters.

**Detection**:
```bash
grep -L "mode_profiles" tools/*.yaml
# Should return zero results.
```

---

### P-29 | Stage gate race condition in queue

| Field | Value |
|---|---|
| **Risk** | Critical |
| **When it hits** | Phase 3 — Redis queue + stage gating |

**The trap**: Orchestrator checks "are all Stage 1 jobs done?" by counting completed jobs. But a worker marks a job complete in Redis before writing its findings to PostgreSQL. Stage 2 starts with incomplete asset data.

**The fix**: Job completion = Redis status AND PostgreSQL write confirmed. Workers must write to DB and acknowledge job only after DB write succeeds. Stage gate checks DB directly for asset count, not Redis job count.

**Detection**: Write a test that introduces 100ms artificial DB write delay in the worker and verifies Stage 2 still gets complete Stage 1 results.

---

### P-30 | Confidence score not updated when same finding re-discovered in same scan

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | Phase 4 — Normalizer, when multiple tools run in same stage |

**The trap**: subfinder finds `api.enterprise.com`. amass finds the same. Both run in Stage 1 simultaneously. Both try to upsert. The `source_count` increment happens in SQL `DO UPDATE SET source_count = findings.source_count + 1`. But if both upserts hit simultaneously, PostgreSQL serializes them correctly — however the `sources` JSONB append can produce duplicates if not guarded.

**The fix**: Use `jsonb_array_elements` to check before appending tool name to sources. Or use a DB-level unique constraint on the sources array elements.

**Detection**: Run two tools simultaneously that both find the same subdomain. Verify `source_count = 2` and `sources` has exactly 2 entries, not duplicates.

---

### P-31 | Tier 2 container not cleaned up after scan

| Field | Value |
|---|---|
| **Risk** | Medium |
| **When it hits** | Phase 7 — Docker wiring |

**The trap**: wpscan container spins up for a scan. Scan completes. Container is not explicitly stopped and removed. Next scan spins up another wpscan container. After 10 scans, 10 wpscan containers are sitting idle consuming memory.

**The fix**: Worker tier-2 manager must call `container.stop()` + `container.remove()` after the job completes, regardless of success or failure. Use try/finally to guarantee cleanup.

**Detection**: After 3 scans involving Tier 2 tools: `docker ps -a | grep wpscan` → should return zero results.

---

### P-32 | Chunk size too large causes OOM mid-scan

| Field | Value |
|---|---|
| **Risk** | High |
| **When it hits** | Stage 2, nmap full port scan (-p-) on large chunks |

**The trap**: Default chunk_size=200. nmap -p- against 200 hosts simultaneously holds all results in memory before writing. On a memory-constrained machine this causes OOM kill. The tool_execution is marked errored but the cause is invisible.

**The fix**: nmap and other memory-intensive tools should declare a smaller `chunk_size` override in their YAML (e.g. 50 for nmap -p-). The global default of 200 is for lightweight tools.

**Detection**: Each tool YAML should have an explicit `chunk_size` set, not relying on global default.

---

## Summary: Top 5 Must-Not-Break Rules

| # | Rule |
|---|---|
| 1 | `PipelineEngine` must contain ZERO tool-specific code — tools are purely config-driven |
| 2 | `findings` table core schema never gains tool-specific columns — use `detail JSONB` |
| 3 | Fingerprint never includes `scan_run_id` — cross-run dedup depends on this |
| 4 | `asyncio.gather` always uses `return_exceptions=True` — pipeline never fails on one tool |
| 5 | Stage 2 never starts before Stage 1 fully completes — no timing race on asset inputs |
| 6 | `OCSFMapper` contains zero tool-specific code — `class_uid` comes from YAML only |
| 7 | OCSF `time` is epoch milliseconds — multiply `timestamp()` by 1000 |
| 8 | `finding.uid` in OCSF equals `findings.fingerprint` — never generate a new UUID in the mapper |
| 9 | Tools always receive a targets file — never iterate per-asset in the execution loop |
| 10 | Every tool YAML declares both `full` and `quick` mode_profiles from day one |
| 11 | Stage gate checks PostgreSQL asset count, not Redis job count |
| 12 | Tier 2 containers are always stopped and removed after scan completion |

---

## Pitfall Checklist (Use Before Each Phase)

Before starting implementation of each phase, verify:

- [ ] No tool names hardcoded in core modules
- [ ] All tool output accessed via `.get()`, never direct key access
- [ ] All Docker image versions pinned in YAML
- [ ] `asyncio.gather` always uses `return_exceptions=True`
- [ ] All subprocesses have timeout enforcement
- [ ] Fingerprint does not include `scan_run_id`
- [ ] All DB queries on findings use LEFT JOIN for tool_registry
- [ ] `POST /scans` returns 202, not blocking
- [ ] No `latest` tags in tool YAML files
- [ ] `assets` table upsert uses `ON CONFLICT DO UPDATE`, not plain INSERT
- [ ] Stage filter with no prior discovery assets produces a warning, not a silent empty scan
- [ ] `GET /health` checks both DB connectivity AND tool registry having at least one enabled tool
- [ ] `exports/` is a Docker named volume, not a directory in the project tree
- [ ] No tool names hardcoded in `OCSFMapper`
- [ ] OCSF `time` field is epoch milliseconds (> 1e12), not seconds
- [ ] `event["finding"]["uid"]` equals `findings.fingerprint` — no new UUIDs in mapper
- [ ] Severity strings lowercased before mapping to `severity_id`
- [ ] OCSF export file always written even when scan has zero findings
- [ ] `unmapped` field captures all detail keys not in `field_mappings`
- [ ] Tools execute in batch mode (targets file), not per-asset loop
- [ ] Every YAML has `mode_profiles.full` and `mode_profiles.quick` declared
- [ ] Stage gate reads from PostgreSQL, not Redis job status
- [ ] Tier 2 containers cleaned up after every scan (try/finally pattern)
- [ ] Memory-intensive tools (nmap -p-) have smaller chunk_size than default
