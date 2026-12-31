# SpiderX OSS Plugin Rules

- Only run SpiderX OSS against public `http://` or `https://` URLs the user asks to inspect. Never disable or bypass SSRF checks (`allow_local=False`).
- Always report exact findings returned by `spiderx_oss.py` (`status_code`, `title_length`, `word_count`, `issue_items`, `/llms.txt` status). Never invent rankings, traffic numbers, or SEO scores.
- Prefer `--json` output when summarizing results so counts, URLs, and issue messages stay exact.
