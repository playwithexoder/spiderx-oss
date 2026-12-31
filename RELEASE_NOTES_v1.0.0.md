# SpiderX OSS v1.0.0

A fast, local-first web crawler and deterministic technical SEO engine — free, MIT licensed, and runs completely on your own machine with zero subscriptions or telemetry.

## Highlights

- **Local Web UI + CLI:** Run `python app.py` (or `Start_SpiderX_OSS.bat` on Windows) for the dashboard at `http://127.0.0.1:5007`, or use `python spiderx_oss.py` for automated scripts.
- **Deterministic SEO Checks:** Status codes, canonicals, trailing-slash duplicates, title/meta pixel widths, H1 hierarchy, body-closed `<head>` tags, Schema.org JSON-LD, Open Graph/X cards, `/llms.txt`, SSR vs CSR rendering split, mobile viewport checks, assets, and soft-404 detection.
- **Site Ops & Visual Link Graph:** Redirect hop tracer, sitemap-vs-crawl orphan radar, historical crawl diff, IndexNow dry-run payload builder, and offline Canvas 2D `/graph` viewer.
- **Safe Exports:** Formula-safe CSV and Excel (`.xlsx`), plus escaped XML sitemaps.
- **Hardened by Default:** Strict SSRF guards, loopback-only default bind, strict CSP without inline scripts, CSRF/Host validation, safe XML parsing, and symlink protection on local crawl storage.

## Assets Included in This Release

- `assets/banner.png` — GitHub hero banner
- `assets/logo.svg` & `assets/logo-square.png` — Matching geometric SpiderX OSS mark (`512×512` avatar + vector SVG)
- `assets/screenshot-desktop.png` — Live desktop workspace screenshot (`1440×900`)
- `assets/screenshot-mobile.png` — Live mobile screenshot (`375×812`)
- `assets/spiderx-oss-launch.mp4` — 42-second 1080p Apple-keynote-style launch film with voiceover & sound design

## AI Agent Plugin & Skills Support

Includes `plugin.json` (Antigravity), `.claude-plugin/plugin.json` (Claude Code), `AGENTS.md` (Codex CLI), `rules/AGENTS.md`, and 4 portable `SKILL.md` skills in `skills/` plus `scripts/install_skills.py`.

## Install

```bash
pip install -r requirements.txt
python app.py
```

Full documentation: [README.md](README.md).
