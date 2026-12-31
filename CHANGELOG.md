# Changelog

## v1.0.0 — Initial Open-Source Release

### Added
- Clean-room MIT release of **SpiderX OSS** (`127.0.0.1:5007`) with zero external CDNs or telemetry.
- Concurrent polite BFS crawler with RFC-9309 `robots.txt`, `sitemap.xml` seeding, and adaptive throttling.
- Deterministic checks: on-page/head hygiene, pixel widths, hreflang/canonical, Schema.org, social cards, `/llms.txt` & `/llms-full.txt`, SSR vs CSR split, mobile ergonomics, assets, and soft-404 detection.
- Utilities: redirect chain tracer, orphan page radar, crawl diff engine, IndexNow dry-run builder, and offline Canvas 2D internal link graph (`/graph`).
- Safe exports: CWE-1236-escaped CSV and XLSX, plus standards-compliant XML sitemaps.
- Security hardening: SSRF guards across redirects, strict CSP (no inline scripts/styles), CSRF/Origin checks, `assert_safe_bind()`, rate limiting, safe XML parsing, and symlink guards on crawl delete/load.
- Automated leak guard (`scripts/check_oss_leaks.py`), GitHub CI workflow, issue templates, banner, screenshots, and launch promo video.
