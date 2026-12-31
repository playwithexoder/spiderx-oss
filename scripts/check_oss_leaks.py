#!/usr/bin/env python3
"""Secret & optional local-terms leak guard for SpiderX OSS.

Checks the repository for hardcoded API keys and private key blocks. You can
also pass an external, untracked denylist file via the ``SPIDERX_LEAK_TERMS_FILE``
environment variable (one term per line, `#` comments allowed) so private brand
or client names never have to be committed inside this public repository.
"""

from __future__ import annotations

import os
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "__pycache__", ".ruff_cache", ".pytest_cache", "assets", ".venv"}
TEXT_EXTS = {
    ".py", ".js", ".css", ".html", ".md", ".txt", ".yml", ".yaml",
    ".json", ".toml", ".bat", ".sh", ".csv",
}

SECRET_RES = [
    re.compile(r"AIza[0-9A-Za-z_\-]{25,}"),
    re.compile(r"sk-[0-9A-Za-z_\-]{20,}"),
    re.compile(r"ghp_[0-9A-Za-z]{25,}"),
    re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"),
]


def _load_external_terms() -> list[str]:
    terms_path = os.environ.get("SPIDERX_LEAK_TERMS_FILE", "").strip()
    if not terms_path:
        return []
    p = pathlib.Path(terms_path)
    if not p.is_file():
        return []
    out: list[str] = []
    for raw in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            out.append(line.lower())
    return out


def scan_repo() -> list[str]:
    hits: list[str] = []
    extra_terms = _load_external_terms()
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(ROOT).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if path.suffix.lower() not in TEXT_EXTS and path.name != "LICENSE":
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(ROOT).as_posix()
        low = text.lower()
        for rx in SECRET_RES:
            if rx.search(text):
                hits.append(f"{rel}: matched secret pattern {rx.pattern}")
        for term in extra_terms:
            if term in low:
                hits.append(f"{rel}: matched external denylist term")
    return hits


def main() -> int:
    hits = scan_repo()
    if hits:
        print("OSS LEAK CHECK FAILED:")
        for h in hits:
            print("  -", h)
        return 1
    print("OSS leak check PASSED: 0 secrets or denylist matches found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
