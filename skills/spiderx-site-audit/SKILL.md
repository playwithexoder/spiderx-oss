---
name: spiderx-site-audit
description: Crawl a public website locally with SpiderX OSS and report real technical SEO issues, status codes, duplicates, canonicals, and exportable CSV/XLSX/XML reports. Use when asked to crawl or audit an entire site.
---

# SpiderX OSS — Site Audit

Run a polite, SSRF-safe local crawl using `spiderx_oss.py` from the SpiderX OSS directory (no cloud uploads or paid APIs required).

## Workflow

1. Confirm dependencies exist (`pip install -r requirements.txt` if missing).
2. Run a bounded crawl and save the JSON snapshot so it can be diffed later:
   ```bash
   python spiderx_oss.py crawl "<URL>" --max-pages 40 -o crawl.json --json
   ```
   Use `-o report.xlsx`, `-o pages.csv`, or `-o sitemap.xml` when the user asks for a spreadsheet or sitemap export.
3. Read the exact JSON output (`pages_crawled`, `ok_200`, `errors`, `total_issues`, `high_issues`, `medium_issues`, `low_issues`, `avg_response_ms`) and inspect `crawl.json` for concrete URLs and `issue_items`.
4. Present findings grouped by severity (`HIGH` → `MEDIUM` → `LOW`) with exact affected URLs and short, practical fixes.
5. Remind the user that `crawl.json` can be compared after fixes using the `spiderx-crawl-diff` skill.

## Guardrails

- Public `http://` or `https://` URLs only — never bypass SSRF protections.
- Report only verified crawl output; never invent traffic, rankings, or backlink estimates.
