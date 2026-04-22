"""Parses raw tool output and upserts findings — driven entirely by descriptor."""
import json
import logging
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from .repositories import build_fingerprint, upsert_asset, upsert_finding

logger = logging.getLogger(__name__)


def _get_field(record: dict, field: str):
    """Get a value from a record using dot-notation (e.g. 'request.endpoint')."""
    if "." in field:
        parts = field.split(".", 1)
        sub = record.get(parts[0])
        if isinstance(sub, dict):
            return _get_field(sub, parts[1])
        return None
    return record.get(field)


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


def _parse_nmap_xml(raw_lines: list[str]) -> list[dict]:
    """Parse nmap XML output (-oX -) into flat dicts, one per open port."""
    records = []
    try:
        xml_text = "\n".join(raw_lines)
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        logger.warning("nmap XML parse error: %s", e)
        return records

    for host in root.findall("host"):
        addr_el = host.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host.find("address")
        if addr_el is None:
            continue
        address = addr_el.get("addr", "")
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            svc_el = port_el.find("service")
            record = {
                "address": address,
                "portid": port_el.get("portid", ""),
                "protocol": port_el.get("protocol", ""),
                "state": state_el.get("state", ""),
                "service_name": svc_el.get("name", "") if svc_el is not None else "",
                "product": svc_el.get("product", "") if svc_el is not None else "",
                "version": svc_el.get("version", "") if svc_el is not None else "",
            }
            records.append(record)
    return records


def _parse_sslscan_xml(raw_lines: list[str]) -> list[dict]:
    """Parse sslscan XML output into flat finding dicts, one per issue found."""
    records = []
    try:
        xml_text = "\n".join(raw_lines)
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        logger.warning("sslscan XML parse error: %s", e)
        return records

    for ssltest in root.findall("ssltest"):
        host = ssltest.get("host", "")
        port = ssltest.get("port", "")

        # Weak protocol findings (TLS 1.0 or TLS 1.1 enabled)
        for proto_el in ssltest.findall("protocol"):
            proto_type = proto_el.get("type", "")
            proto_version = proto_el.get("version", "")
            enabled = proto_el.get("enabled", "0")
            if proto_type == "tls" and proto_version in ("1.0", "1.1") and enabled == "1":
                records.append({
                    "host": host,
                    "port": port,
                    "finding_type": "tls_weak_protocol",
                    "protocol": f"TLSv{proto_version}",
                    "severity": "medium",
                })

        # Heartbleed finding
        for hb_el in ssltest.findall("heartbleed"):
            if hb_el.get("vulnerable", "0") == "1":
                records.append({
                    "host": host,
                    "port": port,
                    "finding_type": "heartbleed",
                    "sslversion": hb_el.get("sslversion", ""),
                    "severity": "critical",
                })

        # Insecure renegotiation (supported=1 AND secure=0)
        reneg_el = ssltest.find("renegotiation")
        if reneg_el is not None:
            if reneg_el.get("supported", "0") == "1" and reneg_el.get("secure", "0") == "0":
                records.append({
                    "host": host,
                    "port": port,
                    "finding_type": "insecure_renegotiation",
                    "severity": "medium",
                })

    return records


async def normalize_output(
    raw_lines: list[str],
    descriptor: dict,
    scan_run_id: uuid.UUID,
    session: AsyncSession,
    org_id: uuid.UUID | None = None,
) -> int:
    parser = descriptor["output_parser"]
    output_format = parser.get("type", "jsonl")
    tool_name = descriptor["name"]
    asset_field = parser["asset_field"]
    asset_type = parser["asset_type"]
    finding_type = parser["finding_type"]
    severity = parser.get("severity")
    title_template = parser.get("title_template", f"{{{{ {asset_field} }}}}")
    detail_fields = parser.get("detail_fields", [])

    # Convert bulk output formats to flat record dicts before main loop
    if output_format == "xml":
        records = _parse_nmap_xml(raw_lines)
    elif output_format == "xml_sslscan":
        records = _parse_sslscan_xml(raw_lines)
    elif output_format == "json_object":
        raw_text = "\n".join(raw_lines)
        try:
            obj = json.loads(raw_text)
            if isinstance(obj, dict):
                records = [obj]
            else:
                records = obj  # fallback: treat as array
        except json.JSONDecodeError:
            logger.warning("%s: json_object parse failed", tool_name)
            return 0
    elif output_format == "json_array":
        # Each raw_line may be a complete JSON array (per-target batch_input:false tools)
        # or all lines together form one array (single-run tools). Try per-line first.
        records = []
        for line in raw_lines:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, list):
                    records.extend(obj)
                else:
                    records.append(obj)
            except json.JSONDecodeError:
                pass
        if not records and raw_lines:
            # Fallback: try joining all lines as one JSON blob
            try:
                obj = json.loads("\n".join(raw_lines))
                records = obj if isinstance(obj, list) else [obj]
            except json.JSONDecodeError:
                logger.warning("%s: json_array parse failed", tool_name)
                return 0
    elif output_format == "nested_json":
        raw_text = "\n".join(raw_lines)
        try:
            obj = json.loads(raw_text)
            data_path = parser.get("data_path", "")
            for key in data_path.split("."):
                if key and isinstance(obj, dict):
                    obj = obj.get(key, [])
            if not isinstance(obj, (list, dict)):
                logger.warning("%s: nested_json data_path resolved to non-object", tool_name)
                return 0
            records = obj if isinstance(obj, list) else [obj]
        except (json.JSONDecodeError, AttributeError):
            logger.warning("%s: nested_json parse failed", tool_name)
            return 0
    elif output_format == "lines":
        line_field = parser.get("line_field", "host")
        records = []
        for line in raw_lines:
            line = line.strip()
            if line and not line.startswith("#"):
                records.append({line_field: line})
    else:
        records = None  # parsed inline below (jsonl default)

    saved = 0
    iterable = records if records is not None else raw_lines
    for item in iterable:
        if records is not None:
            record = item  # already a dict from XML parser
        else:
            line = item
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                logger.debug("Skipping non-JSON line: %s", line[:100])
                continue

        # Apply record_filter if configured (e.g. feroxbuster type=response only)
        record_filter = parser.get("record_filter")
        if record_filter:
            filter_val = _get_field(record, record_filter["field"])
            if filter_val != record_filter["value"]:
                continue

        asset_value = _get_field(record, asset_field)
        if not asset_value:
            continue

        # crt.sh name_value can contain multiple newline-separated names —
        # only use the first non-wildcard, non-empty value
        if isinstance(asset_value, str) and "\n" in asset_value:
            candidates = [v.strip() for v in asset_value.split("\n") if v.strip()]
            asset_value = next((v for v in candidates if not v.startswith("*")), candidates[0] if candidates else None)
            if not asset_value:
                continue

        # Strip leading wildcard prefix (e.g. *.domain.com → domain.com)
        if isinstance(asset_value, str) and asset_value.startswith("*."):
            asset_value = asset_value[2:]

        # Infer actual asset type from value when it contains a URL scheme
        actual_asset_type = asset_type
        if asset_type in ("url", "domain"):
            if asset_value.startswith(("http://", "https://")):
                actual_asset_type = "url"
            else:
                actual_asset_type = "domain"

        # Use per-record finding_type when available (e.g. sslscan findings)
        actual_finding_type = record.get("finding_type") or finding_type

        # Use per-record severity when available (e.g. nuclei info.severity, sslscan)
        actual_severity = (
            record.get("info", {}).get("severity")
            or record.get("severity")
            or severity
        )

        asset = await upsert_asset(session, org_id, actual_asset_type, asset_value)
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
            tool_name, asset_value, actual_finding_type, template_id, matcher_name
        )
        title = _render_title(title_template, record)
        detail = {f: _get_field(record, f) for f in detail_fields if _get_field(record, f) is not None}
        ocsf_event = build_ocsf_event(descriptor, record, title)

        await upsert_finding(
            session=session,
            org_id=org_id,
            asset_id=asset.id,
            scan_run_id=scan_run_id,
            tool_name=tool_name,
            finding_type=actual_finding_type,
            title=title,
            fingerprint=fingerprint,
            severity=actual_severity,
            detail=detail,
            ocsf=ocsf_event,
        )
        saved += 1

    logger.info("%s: saved %d findings", tool_name, saved)
    return saved
