---
name: spiderx-llms-check
description: Validate /llms.txt and /llms-full.txt endpoints, reject HTML SPA catch-all fallbacks, and generate a clean starter /llms.txt draft using SpiderX OSS. Use when asked about AI crawler readiness or llms.txt.
---

# SpiderX OSS — `/llms.txt` Check

Check whether a public domain serves genuine plain-text AI orientation files instead of missing pages or HTML SPA rewrites.

## Workflow

1. Run the check:
   ```bash
   python spiderx_oss.py llms "<URL>"
   ```
2. Report exact results for:
   - `/llms.txt` (`exists`, `status_code`, `content_type`, `word_count`, `has_h1`, `has_summary_blockquote`, `sections`, `links_count`)
   - `/llms-full.txt` (`exists`, `status_code`, `content_type`, `word_count`)
   - HTML discovery links (`has_describedby_llms_link`, `has_indexnow_meta`)
   - `issues` and `recommendations`
3. If `/llms.txt` is missing or served as `text/html`, share the returned `starter_draft` adapted with verified pages from the site so it returns `HTTP 200 text/plain; charset=utf-8`.

## Guardrails

- Never fabricate pages, pricing, or contact details in a drafted `/llms.txt`.
