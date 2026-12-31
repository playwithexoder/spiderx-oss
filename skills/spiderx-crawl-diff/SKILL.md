---
name: spiderx-crawl-diff
description: Compare two SpiderX OSS crawl JSON snapshots to detect fixed issues, new regressions, added/removed URLs, and HTTP status shifts. Use after deploys or SEO fixes.
---

# SpiderX OSS — Crawl Diff

Measure exactly what improved or regressed between two saved SpiderX OSS crawls.

## Workflow

1. Run the comparison against the older baseline and newer crawl JSON files:
   ```bash
   python spiderx_oss.py diff "<old-crawl.json>" "<new-crawl.json>" --json
   ```
   Omit `--json` for a formatted Markdown report.
2. Highlight exact summary counts:
   - `added_pages_count`, `removed_pages_count`
   - `fixed_issues_count`, `new_regressions_count`, `persistent_issues_count`
   - `status_shifts_count`, `title_changes_count`
3. Call out `new_regressions` and `status_shifts` first so the user catches broken deployments right away.

## Guardrails

- Always treat the first argument as the older baseline and the second as the newer crawl.
