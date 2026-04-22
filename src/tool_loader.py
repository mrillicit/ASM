"""
M2: YAML plugin loader — reads all *.yaml files from tools/ directory.
Core code never changes when adding/removing tools.
"""
import logging
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

TOOLS_DIR = Path(__file__).parent.parent / "tools"
REQUIRED_FIELDS = {"name", "stage", "tier", "execution", "output_parser"}


def load_tools(tools_dir: Path | None = None) -> list[dict[str, Any]]:
    """Load all enabled tool descriptors from YAML files."""
    directory = tools_dir or TOOLS_DIR
    if not directory.exists():
        logger.warning("tools/ directory not found at %s — no tools loaded", directory)
        return []

    tools = []
    for path in sorted(directory.glob("*.yaml")):
        descriptor = _load_yaml(path)
        if descriptor is None:
            continue
        if not descriptor.get("enabled", True):
            logger.debug("Skipping disabled tool: %s", path.name)
            continue
        tools.append(descriptor)
        logger.info("Loaded tool: %s (stage=%s tier=%d)", descriptor["name"], descriptor["stage"], descriptor.get("tier", 1))

    logger.info("Total tools loaded: %d", len(tools))
    return tools


def _load_yaml(path: Path) -> dict[str, Any] | None:
    try:
        with path.open() as f:
            descriptor = yaml.safe_load(f)
        if not isinstance(descriptor, dict):
            logger.error("Invalid YAML descriptor (not a dict): %s", path.name)
            return None
        missing = REQUIRED_FIELDS - descriptor.keys()
        if missing:
            logger.error("Tool descriptor %s missing required fields: %s", path.name, missing)
            return None
        # Deep structural validation
        exec_cfg = descriptor.get("execution", {})
        mode_profiles = exec_cfg.get("mode_profiles", {})
        if exec_cfg.get("type") != "http_api":
            if "full" not in mode_profiles:
                logger.error("Tool %s missing execution.mode_profiles.full — skipping", descriptor.get("name"))
                return None
            if not isinstance(mode_profiles["full"].get("args", None), list):
                logger.error("Tool %s execution.mode_profiles.full.args must be a list — skipping", descriptor.get("name"))
                return None
        output_parser = descriptor.get("output_parser", {})
        if not output_parser.get("asset_field") and not output_parser.get("finding_type"):
            logger.warning("Tool %s output_parser has neither asset_field nor finding_type", descriptor.get("name"))
        return descriptor
    except yaml.YAMLError as e:
        logger.error("Failed to parse %s: %s", path.name, e)
        return None
    except OSError as e:
        logger.error("Failed to read %s: %s", path.name, e)
        return None
