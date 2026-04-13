"""Parses raw tool output and upserts findings — driven entirely by descriptor."""
import json
import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from .repositories import build_fingerprint, upsert_asset, upsert_finding

logger = logging.getLogger(__name__)


def _render_title(template: str, record: dict) -> str:
    # Flatten one level of nested dicts (e.g. info.severity → severity)
    ctx = {}
    for k, v in record.items():
        if isinstance(v, dict):
            for nk, nv in v.items():
                ctx.setdefault(nk, nv)   # nested key available without prefix
                ctx[f"{k}.{nk}"] = nv    # also available as "info.severity"
        else:
            ctx[k] = v
    for k, v in ctx.items():
        template = template.replace(f"{{{{{k}}}}}", str(v))
    return template


def build_ocsf_event(descriptor: dict, record: dict, title: str) -> dict | None:
    """Build an OCSF 1.1 event from the descriptor's ocsf section and the raw record."""
    ocsf_cfg = descriptor.get("ocsf")
    if not ocsf_cfg:
        return None

    event: dict = {
        "class_uid": ocsf_cfg.get("class_uid"),
        "class_name": ocsf_cfg.get("class_name"),
        "category_uid": ocsf_cfg.get("category_uid"),
        "activity_id": ocsf_cfg.get("activity_id"),
        "severity_id": ocsf_cfg.get("severity_id", 1),
        "status_id": ocsf_cfg.get("status_id", 1),
        "time": datetime.now(timezone.utc).isoformat(),
        "metadata": {
            "version": "1.1.0",
            "product": {"name": descriptor.get("name", "unknown")},
        },
        "finding": {"title": title},
    }

    # Apply field_mappings — dot-notation keys set nested paths from record values
    for ocsf_path, source in ocsf_cfg.get("field_mappings", {}).items():
        # source may be "{{title}}" (template), a record field name, or a literal constant
        if source.startswith("{{") and source.endswith("}}"):
            field = source[2:-2]
            value = title if field == "title" else record.get(field)
        elif source in record:
            # It's a record field reference
            value = record[source]
        else:
            # Treat as a literal constant (e.g. product name "subfinder")
            value = source

        if value is None:
            continue

        # Set nested path (e.g. "dst_endpoint.ip" → event["dst_endpoint"]["ip"])
        parts = ocsf_path.split(".")
        node = event
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value

    return event


async def normalize_output(
    raw_lines: list[str],
    descriptor: dict,
    scan_run_id: uuid.UUID,
    session: AsyncSession,
) -> int:
    parser = descriptor["output_parser"]
    tool_name = descriptor["name"]
    asset_field = parser["asset_field"]
    asset_type = parser["asset_type"]
    finding_type = parser["finding_type"]
    severity = parser.get("severity")
    title_template = parser.get("title_template", f"{{{{ {asset_field} }}}}")
    detail_fields = parser.get("detail_fields", [])

    saved = 0
    for line in raw_lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            logger.debug("Skipping non-JSON line: %s", line[:100])
            continue

        asset_value = record.get(asset_field)
        if not asset_value:
            continue

        # Infer actual asset type from value when it contains a URL scheme
        actual_asset_type = asset_type
        if asset_type in ("url", "domain"):
            if asset_value.startswith(("http://", "https://")):
                actual_asset_type = "url"
            else:
                actual_asset_type = "domain"

        # Use per-record severity when available (e.g. nuclei info.severity)
        actual_severity = (
            record.get("info", {}).get("severity")
            or record.get("severity")
            or severity
        )

        asset = await upsert_asset(session, actual_asset_type, asset_value)
        # Use fingerprint_fields from YAML when present (e.g. port scanners),
        # otherwise fall back to nuclei-style template-id / matcher-name.
        fp_fields = parser.get("fingerprint_fields", [])
        if fp_fields:
            template_id  = ":".join(str(record.get(f) or "") for f in fp_fields)
            matcher_name = ""
        else:
            template_id  = record.get("template-id") or ""
            matcher_name = record.get("matcher-name") or ""
        fingerprint  = build_fingerprint(
            tool_name, asset_value, finding_type, template_id, matcher_name
        )
        title = _render_title(title_template, record)
        detail = {f: record.get(f) for f in detail_fields if record.get(f) is not None}
        ocsf_event = build_ocsf_event(descriptor, record, title)

        await upsert_finding(
            session=session,
            asset_id=asset.id,
            scan_run_id=scan_run_id,
            tool_name=tool_name,
            finding_type=finding_type,
            title=title,
            fingerprint=fingerprint,
            severity=actual_severity,
            detail=detail,
            ocsf=ocsf_event,
        )
        saved += 1

    logger.info("%s: saved %d findings", tool_name, saved)
    return saved
