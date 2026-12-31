# Contributing to SpiderX OSS

Thanks for helping improve **SpiderX OSS**.

## Ground Rules

- Keep checks **deterministic, factual, and testable offline** against small HTML fixtures.
- Do not add mandatory external API keys, paid SDKs, analytics beacons, or remote font/script CDNs.
- Every outbound HTTP helper must go through `engine.net_client.SmartHttpClient` with SSRF checks enabled (`allow_local=False`).
- Escape spreadsheet cells with `safe_sheet_cell()` and XML nodes with `xml.sax.saxutils.escape()`.
- Avoid `innerHTML` with untrusted content in `static/`.

## Development Workflow

```bash
pip install -r requirements.txt ruff
ruff check app.py spiderx_oss.py shared engine tests scripts --select E,F,W --ignore E501,W291,W293
python scripts/check_oss_leaks.py
python -m unittest discover -s tests -v
```

## Pull Requests

1. Open an issue first for larger changes so we can agree on scope.
2. Add a focused unit test in `tests/`.
3. Keep PRs small, readable, and strictly scoped to the fix or check.
