#!/usr/bin/env python3
"""Install SpiderX OSS skills into Antigravity, Claude Code, or Codex CLI.

Dry-run by default so nothing is copied to your user profile until you pass
``--apply``. Existing destination folders are skipped unless ``--force`` is set.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKILLS_SRC = ROOT / "skills"

TARGETS = {
    "antigravity": pathlib.Path.home() / ".gemini" / "config" / "skills",
    "claude": pathlib.Path.home() / ".claude" / "skills",
    "codex": pathlib.Path.home() / ".agents" / "skills",
}


def _is_link_or_junction(path: pathlib.Path) -> bool:
    if path.is_symlink():
        return True
    is_junc = getattr(os.path, "isjunction", None)
    return bool(is_junc and is_junc(path))


def _contains_symlink(directory: pathlib.Path) -> bool:
    for item in directory.rglob("*"):
        if _is_link_or_junction(item):
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Copy SpiderX OSS SKILL.md skills into Antigravity, Claude Code, or Codex."
    )
    parser.add_argument(
        "--target",
        choices=["antigravity", "claude", "codex", "all"],
        required=True,
        help="Which AI assistant skill directory to target.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually copy files (without this flag, prints a dry-run preview).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace existing skill directories with the same name.",
    )
    args = parser.parse_args()

    selected = list(TARGETS.keys()) if args.target == "all" else [args.target]
    if _is_link_or_junction(SKILLS_SRC):
        print("Refusing to read skills from a symlinked source directory.")
        return 1
    skill_dirs = sorted(
        p for p in SKILLS_SRC.iterdir()
        if p.is_dir() and not _is_link_or_junction(p) and (p / "SKILL.md").is_file()
    )
    if not skill_dirs:
        print("No skills found in", SKILLS_SRC)
        return 1

    mode = "APPLY" if args.apply else "DRY-RUN"
    print(f"[{mode}] SpiderX OSS skills: {[p.name for p in skill_dirs]}")
    for name in selected:
        dest_root = TARGETS[name]
        if dest_root.exists() and _is_link_or_junction(dest_root):
            print(f"Skipping {name}: target directory is a symlink/junction ({dest_root})")
            continue
        print(f"\nTarget: {name} -> {dest_root}")
        for sdir in skill_dirs:
            if _contains_symlink(sdir):
                print(f"  SKIP (contains symlink): {sdir.name}")
                continue
            dest = dest_root / sdir.name
            if dest.exists() and _is_link_or_junction(dest):
                print(f"  SKIP (destination is symlink/junction): {dest}")
                continue
            if dest.exists() and not args.force:
                print(f"  SKIP (exists; pass --force to replace): {dest}")
                continue
            print(f"  {'COPY' if args.apply else 'PLAN'}: {sdir.name}/SKILL.md -> {dest}")
            if args.apply:
                dest_root.mkdir(parents=True, exist_ok=True)
                if dest.exists():
                    shutil.rmtree(dest)
                shutil.copytree(sdir, dest, symlinks=True)
    if not args.apply:
        print("\nRe-run with --apply to install these skills.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
