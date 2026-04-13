"""CLI entrypoint: trigger a scan directly without the REST API."""
import argparse
import asyncio
import json
import logging
import sys

sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.dirname(__file__)))

from src.database import AsyncSessionLocal
from src.engine import run_scan

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


async def main(targets: list[str], mode: str) -> None:
    async with AsyncSessionLocal() as session:
        result = await run_scan(targets, mode=mode, session=session)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run an ASM scan")
    parser.add_argument("--target", dest="targets", action="append", required=True,
                        metavar="DOMAIN", help="Target domain (repeatable)")
    parser.add_argument("--mode", default="full", choices=["full", "quick"],
                        help="Scan mode (default: full)")
    args = parser.parse_args()
    asyncio.run(main(args.targets, args.mode))
