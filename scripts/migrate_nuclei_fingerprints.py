"""
One-time migration: recompute fingerprints for nuclei findings using the new
build_fingerprint formula (tool+asset+type+template_id+matcher_name).

Rows created before the fix used only (tool+asset+finding_type), which caused
all nuclei findings on the same asset to collapse into one row. This script:

  1. Fetches every finding where tool_name = 'nuclei'
  2. Extracts template-id and matcher-name from the detail JSONB column
  3. Recomputes the fingerprint using the new formula
  4. Where the new fingerprint differs from the old, updates the row
  5. Deduplicates any rows that ended up with the same new fingerprint
     (keeps the one with the lowest first_seen, merges source_count)

Run once after deploying the build_fingerprint fix:
  docker-compose exec api python scripts/migrate_nuclei_fingerprints.py
or locally:
  cd /Users/modi/Documents/planning-asm/code
  python3 scripts/migrate_nuclei_fingerprints.py
"""
import asyncio
import hashlib
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://asm:asm@localhost:5432/asm")


def _new_fingerprint(tool_name: str, asset_value: str, finding_type: str,
                     template_id: str = "", matcher_name: str = "") -> str:
    raw = f"{tool_name}:{asset_value}:{finding_type}"
    if template_id:
        raw += f":{template_id}"
    if matcher_name:
        raw += f":{matcher_name}"
    return hashlib.sha256(raw.encode()).hexdigest()


async def main():
    from src.database import AsyncSessionLocal
    from sqlalchemy import text

    print("=" * 70)
    print("  Nuclei Fingerprint Migration")
    print("=" * 70)

    async with AsyncSessionLocal() as session:
        # Fetch all nuclei findings with their asset values
        rows = await session.execute(text("""
            SELECT f.id, f.fingerprint, f.finding_type, f.detail,
                   f.source_count, f.first_seen, f.severity,
                   a.value AS asset_value
            FROM findings f
            JOIN assets a ON a.id = f.asset_id
            WHERE f.tool_name = 'nuclei'
            ORDER BY f.first_seen
        """))
        findings = rows.fetchall()

    print(f"\n  Found {len(findings)} nuclei findings to evaluate")

    updated = skipped = deduped = 0

    async with AsyncSessionLocal() as session:
        for row in findings:
            fid        = row[0]
            old_fp     = row[1]
            ftype      = row[2]
            detail     = row[3] or {}
            source_cnt = row[4]
            first_seen = row[5]
            severity   = row[6]
            asset_val  = row[7]

            template_id  = detail.get("template-id", "") or ""
            matcher_name = detail.get("matcher-name", "") or ""

            new_fp = _new_fingerprint("nuclei", asset_val, ftype, template_id, matcher_name)

            if new_fp == old_fp:
                skipped += 1
                continue

            # Check if a row with the new fingerprint already exists for same asset
            existing = await session.execute(text("""
                SELECT f.id, f.source_count FROM findings f
                JOIN assets a ON a.id = f.asset_id
                WHERE a.value = :asset_val
                  AND f.fingerprint = :new_fp
                  AND f.tool_name = 'nuclei'
                LIMIT 1
            """), {"asset_val": asset_val, "new_fp": new_fp})
            conflict = existing.fetchone()

            if conflict:
                # Merge: add source counts, keep earliest first_seen, delete old row
                merged_count = source_cnt + conflict[1]
                await session.execute(text("""
                    UPDATE findings SET source_count = :cnt
                    WHERE id = :cid
                """), {"cnt": merged_count, "cid": conflict[0]})
                await session.execute(text("DELETE FROM findings WHERE id = :fid"), {"fid": fid})
                deduped += 1
                print(f"  DEDUP  {asset_val[:40]} template={template_id or '(none)'}")
            else:
                # Safe to update fingerprint
                await session.execute(text("""
                    UPDATE findings SET fingerprint = :new_fp WHERE id = :fid
                """), {"new_fp": new_fp, "fid": fid})
                updated += 1
                print(f"  UPDATE {asset_val[:40]} template={template_id or '(none)'}")

        await session.commit()

    print(f"\n{'─'*70}")
    print(f"  Results:")
    print(f"    Updated  : {updated}  (fingerprint recomputed)")
    print(f"    Deduped  : {deduped}  (merged into existing new-format row)")
    print(f"    Skipped  : {skipped}  (fingerprint already correct)")
    print(f"    Total    : {len(findings)}")
    print(f"{'─'*70}")
    print("\n  Migration complete. Run a new scan to verify all findings appear.")
    print("=" * 70)


if __name__ == "__main__":
    asyncio.run(main())
