# SpiderX OSS — Agent Guide (`AGENTS.md`)

SpiderX OSS is a local-first, MIT-licensed technical SEO crawler and deterministic page checker.

## Core Commands

- Install dependencies: `pip install -r requirements.txt ruff`
- Single-page audit (JSON): `python spiderx_oss.py audit <url> --json`
- Multi-page crawl + export: `python spiderx_oss.py crawl <url> --max-pages 40 -o report.xlsx`
- `/llms.txt` check: `python spiderx_oss.py llms <url>`
- Schema.org validation: `python spiderx_oss.py schema <url>`
- Redirect chain trace: `python spiderx_oss.py redirects <url>`
- Compare two crawl JSON snapshots: `python spiderx_oss.py diff old.json new.json --json`
- Launch local Web UI (`http://127.0.0.1:5007`): `python app.py`

## Verification

- Leak guard: `python scripts/check_oss_leaks.py`
- Lint: `ruff check app.py spiderx_oss.py shared engine tests scripts --select E,F,W --ignore E501,W291,W293`
- Tests: `python -m unittest discover -s tests -v`

## Safety Guardrails

- All outbound HTTP fetches enforce SSRF protection (`allow_local=False`). Never bypass `is_safe_url()`.
- Never invent search volumes, traffic stats, or audit findings—report only exact tool output.
- Keep exports formula-safe via `safe_sheet_cell()` and XML-escaped via `xml.sax.saxutils.escape()`.
- Avoid `innerHTML` with untrusted strings in `static/`.
