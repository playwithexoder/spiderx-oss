---
name: spiderx-page-check
description: Run all deterministic SpiderX OSS technical SEO checks on a single public URL (head hygiene, pixel widths, Schema.org, social cards, SSR vs CSR split, mobile viewport, soft-404, redirects). Use when asked to audit or debug one page.
---

# SpiderX OSS — Deep Page Check

Inspect one public webpage with every deterministic module in `spiderx_oss.py`.

## Workflow

1. Execute the single-page audit in JSON mode:
   ```bash
   python spiderx_oss.py audit "<URL>" --json
   ```
2. Optional targeted follow-ups when needed:
   - Schema only: `python spiderx_oss.py schema "<URL>"`
   - Redirect hops only: `python spiderx_oss.py redirects "<URL>"`
3. Summarize exact metrics:
   - HTTP status, response time (`response_ms`), word count, indexability, canonical, title & description character/pixel widths, H1 count, images missing `alt`.
   - Deep checks: Schema.org blocks, Open Graph/X card issues, SSR vs CSR risk, mobile viewport findings, soft-404 flag, `/llms.txt` status, and redirect `hop_count`.
4. List `issue_items` ordered from `HIGH` to `LOW` with concrete HTML/header fixes.

## Guardrails

- Never disable SSRF validation or claim rankings/Core Web Vitals field data that this offline check does not measure.
