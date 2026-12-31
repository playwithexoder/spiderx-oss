<p align="center">
  <img src="assets/banner.png" alt="SpiderX OSS — Fast Local Web Crawler and Technical SEO Engine" width="100%">
</p>

<h1 align="center">SpiderX OSS</h1>

<p align="center">
  <strong>A fast, local-first web crawler and deterministic technical SEO engine.</strong><br>
  No subscriptions. No telemetry. No cloud lock-in. MIT licensed.
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-1.0.0-059669?style=flat-square">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-0F172A?style=flat-square">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-334155?style=flat-square">
  <img alt="Local First" src="https://img.shields.io/badge/privacy-local--first-047857?style=flat-square">
</p>

---

## Why SpiderX OSS?

Most site crawlers charge **\$259–\$279/year** per seat for everyday technical SEO checks—broken links, canonical bugs, redirect chains, missing titles, and XML sitemaps. **SpiderX OSS** runs completely on your own laptop with zero accounts, zero tracking, and zero external CDN requests.

Built with strict SSRF protection, formula-safe CSV/Excel exports, and a clean local Web UI + scriptable CLI.

## Preview

| Desktop Workspace (`1440px`) | Mobile View (`375px`) |
| :---: | :---: |
| <img src="assets/screenshot-desktop.png" alt="SpiderX OSS desktop workspace" width="100%"> | <img src="assets/screenshot-mobile.png" alt="SpiderX OSS mobile layout" width="240"> |

> **Product Demo:** Play [`assets/spiderx-oss-launch.mp4`](assets/spiderx-oss-launch.mp4) for the 42-second launch film with voiceover.

## What's Included

| Area | Deterministic Checks |
| :--- | :--- |
| **Site Crawler** | Concurrent polite BFS crawl, adaptive latency throttling, `robots.txt` (RFC-9309), `sitemap.xml` seeding, URL normalization, duplicate & trailing-slash checks |
| **On-Page & Head Hygiene** | Title & meta description pixel widths, H1 hierarchy, language/hreflang validation, stray body tags closing `<head>`, unresolved template URL junk |
| **AI Crawler Readiness** | `/llms.txt` & `/llms-full.txt` validation (rejects HTML SPA fallbacks), `robots.txt` AI bot access matrix, starter `/llms.txt` draft generator |
| **Rendering & Assets** | SSR vs CSR hydration-split checks, render-blocking scripts/styles, font checks, image `alt` and dimension audits |
| **Schema & Social** | JSON-LD Schema.org validation, Open Graph & X/Twitter card checks |
| **Mobile & Soft-404** | Viewport & touch-ergonomics checks, disguised HTTP 200 error/empty-page detection |
| **Ops Utilities** | Multi-hop redirect tracer, sitemap-vs-crawl orphan page radar, historical crawl diff, IndexNow dry-run payload builder |
| **Visual Link Graph** | Offline Canvas 2D force graph showing page status, depth, and internal links (`/graph`) |
| **Safe Exports** | Formula-injection-safe CSV & XLSX (`CWE-1236`), standards-compliant XML sitemap |

## Honest Comparison

| Feature | SpiderX OSS | Typical Paid Crawler (~\$259+/yr) |
| :--- | :---: | :---: |
| Price | **Free (MIT)** | Paid annual license |
| Crawl locally with zero cloud upload | **Yes** | Varies |
| `/llms.txt` & AI bot `robots.txt` audit | **Yes** | Limited / newer |
| SSR vs CSR raw HTML check | **Yes** | Often paid tier |
| Crawl Diff (JSON) & Orphan Radar | **Yes** | Yes |
| Safe CSV / XLSX / XML Sitemap export | **Yes** | Yes |
| Full headless JS rendering at 100k+ URLs | Planned (Pro) | Yes |
| Cloud scheduling, rank tracking & AI visibility | **SpiderX Pro** | Paid add-ons |

## Use as an AI Agent Plugin or Skill (Antigravity · Claude Code · Codex)

SpiderX OSS ships **4 ready-to-use `SKILL.md` skills** (`spiderx-site-audit`, `spiderx-page-check`, `spiderx-llms-check`, `spiderx-crawl-diff`), a root `AGENTS.md`, an Antigravity `plugin.json`, and a Claude Code `.claude-plugin/plugin.json`.

| Assistant | How to use |
| :--- | :--- |
| **Claude Code** | `claude --plugin-dir .` (or copy `skills/*` into `~/.claude/skills/`) |
| **Google Antigravity** | Place this repo folder inside `~/.gemini/config/plugins/spiderx-oss` (or run the skill installer below) |
| **OpenAI Codex CLI** | Open this repo directly (`AGENTS.md` is read automatically) or copy `skills/*` into `~/.agents/skills/` |

One-command skill installer (preview first, add `--apply` to copy):

```bash
python scripts/install_skills.py --target all
python scripts/install_skills.py --target all --apply
```

## Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/playwithexoder/spiderx-oss.git
cd spiderx-oss

# 2. Install minimal dependencies (5 packages total)
pip install -r requirements.txt

# 3. Launch the local Web UI (opens http://127.0.0.1:5007)
python app.py
```

On Windows, you can also double-click **`Start_SpiderX_OSS.bat`**.

## CLI Usage

```bash
# Run all technical SEO checks on a single page
python spiderx_oss.py audit https://example.com

# Crawl up to 40 pages and export an Excel report
python spiderx_oss.py crawl https://example.com --max-pages 40 -o report.xlsx

# Export a clean XML sitemap or CSV
python spiderx_oss.py crawl https://example.com -o sitemap.xml
python spiderx_oss.py crawl https://example.com -o pages.csv

# Check /llms.txt or Schema.org structured data directly
python spiderx_oss.py llms https://example.com
python spiderx_oss.py schema https://example.com

# Trace redirect hops and detect loops
python spiderx_oss.py redirects https://example.com/old-url

# Compare two saved JSON crawls
python spiderx_oss.py diff baseline.json latest.json
```

## Security Design

SpiderX OSS is hardened for local-first operation by default:

- **SSRF Protection:** Every outbound fetch validates scheme, DNS resolution, and private/reserved IP ranges (loopback, RFC1918, link-local metadata `169.254.169.254`), hop-by-hop across redirects.
- **Safe Bind & Auth:** Defaults to `127.0.0.1:5007`. Binding to a non-loopback address requires `SPIDERX_OSS_API_TOKEN` via `assert_safe_bind()`.
- **Strict Headers & CSRF:** Enforces CSP (`default-src 'self'`, zero inline scripts/styles), `Host` allowlisting, `Origin` / `Sec-Fetch-Site` checks, and `nosniff` / `X-Frame-Options: DENY`.
- **Safe File Handling:** Safe XML parsing, symlink `realpath`/`commonpath` guards on saved crawl delete/load, and formula-escaped CSV/XLSX exports (`CWE-1236`).
- **Low RAM Footprint:** Raw HTML bodies are discarded immediately after parsing.

## Roadmap

- **SpiderX OSS (this repo):** Core fast crawler, deterministic technical SEO checks, local UI, CLI, link graph, safe exports — free forever under MIT.
- **SpiderX Pro (coming later):** Optional cloud/team platform featuring scheduled monitoring, multi-city local rank tracking, AI search visibility audits, and automated fix workflows.

## Contributing & Verification

```bash
# Lint, leak guard, and unit tests
ruff check app.py spiderx_oss.py shared engine tests scripts --select E,F,W --ignore E501,W291,W293
python scripts/check_oss_leaks.py
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

## License

Released under the [MIT License](LICENSE). Built by the team behind **Digitol Solutions**.
