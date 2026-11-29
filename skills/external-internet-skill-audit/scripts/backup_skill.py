#!/usr/bin/env python3
"""Create a safe, verified backup of an installed skill before it is edited.

Local-only: copies files, makes NO network calls. Never overwrites an existing
backup (the first backup is the pristine original), and by default stores
backups OUTSIDE the skills directory so the agent runtime cannot load a backup
as a duplicate skill.

Examples:
  python3 scripts/backup_skill.py --skill diagram-design
  python3 scripts/backup_skill.py --skill dagu --dry-run
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_SPEC = importlib.util.spec_from_file_location("scanner", HERE / "scan_skills.py")
scanner = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(scanner)


def free_backup_path(backup_root: Path, skill_id: str) -> Path:
    base = backup_root / f"{skill_id}{scanner.BACKUP_MARKER}"
    if not base.exists():
        return base
    index = 2
    while (backup_root / f"{base.name}.{index}").exists():
        index += 1
    return backup_root / f"{base.name}.{index}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--skill", required=True, help="skill id (directory name)")
    parser.add_argument("--root", action="append", type=Path, default=[],
                        help="skills directory to search (default: standard locations)")
    parser.add_argument("--backup-root", type=Path,
                        help="where to store backups (default: <skills-root>/../skill-audit-backups)")
    parser.add_argument("--dry-run", action="store_true", help="show what would be copied")
    args = parser.parse_args(argv)

    roots = [("custom", r) for r in args.root] if args.root else scanner.skill_roots()
    results, missing = [], True
    for source, root in roots:
        skill_dir = root / args.skill
        if not (skill_dir / "SKILL.md").is_file():
            continue
        missing = False
        backup_root = args.backup_root or root.parent / "skill-audit-backups"
        target = free_backup_path(backup_root, args.skill)
        record = {"skill": args.skill, "source": source, "original": str(skill_dir),
                  "backup": str(target), "dry_run": args.dry_run}
        if not args.dry_run:
            backup_root.mkdir(parents=True, exist_ok=True)
            shutil.copytree(skill_dir, target, symlinks=True)
            if scanner.tree_digest(skill_dir) != scanner.tree_digest(target):
                shutil.rmtree(target)
                print(f"error: backup verification failed for {skill_dir}", file=sys.stderr)
                return 1
            record["verified"] = True
        results.append(record)
    if missing:
        print(f"error: skill '{args.skill}' not found in {[str(r) for _, r in roots]}",
              file=sys.stderr)
        return 1
    print(json.dumps(results, ensure_ascii=False, indent=2))
    if not args.dry_run:
        print("\nVerify edits with:  diff -qr <backup> <original>", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
