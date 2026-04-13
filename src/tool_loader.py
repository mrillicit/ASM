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
        return descriptor
    except yaml.YAMLError as e:
        logger.error("Failed to parse %s: %s", path.name, e)
        return None
    except OSError as e:
        logger.error("Failed to read %s: %s", path.name, e)
        return None
