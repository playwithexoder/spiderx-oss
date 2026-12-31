#!/usr/bin/env python3
"""SpiderX OSS — Fast Local Web Crawler & Technical SEO CLI."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from engine.crawl_diff import CrawlDiffEngine
from engine.llms_auditor import LlmsTxtAuditor
from engine.net_client import SmartHttpClient, is_safe_url, normalize_url
from engine.redirect_flattener import RedirectFlattener
from engine.schema_validator import SchemaValidator
from shared.crawl_logic import (
    build_csv_bytes,
    build_sitemap_xml,
    build_xlsx_bytes,
    crawl_site,
    inspect_single_url,
)
from spiderx_version import SPIDERX_OSS_EDITION, SPIDERX_OSS_VERSION


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def cmd_audit(args: argparse.Namespace) -> int:
    res = inspect_single_url(
        args.url,
        allow_local=False,
        include_llms=True,
        include_redirects=True,
    )
    if args.json:
        _print_json(res)
        return 0 if res.get("ok") else 1
    if not res.get("ok"):
        print(f"Error: {res.get('error')}", file=sys.stderr)
        return 1
    p = res["page"]
    print(f"\nSpiderX OSS v{SPIDERX_OSS_VERSION} — Page Audit")
    print(f"URL:        {res['final_url']}")
    print(f"Status:     HTTP {p['status_code']} ({p['response_ms']} ms)")
    print(f"Title:      {p['title'] or '(missing)'} ({p['title_length']} chars)")
    print(f"H1:         {p['h1'] or '(missing)'} (count: {p['h1_count']})")
    print(f"Words:      {p['word_count']} | Missing Alt: {p['images_missing_alt']}/{p['images_count']}")
    llms = (res["checks"].get("llms") or {}).get("llms_txt") or {}
    print(f"/llms.txt:  {'Present' if llms.get('exists') else 'Missing'}")
    issues = p.get("issue_items") or []
    print(f"\nIssues ({len(issues)}):")
    for it in issues:
        print(f"  [{it['severity'].upper():6}] {it['message']}")
    return 0


def cmd_crawl(args: argparse.Namespace) -> int:
    res = crawl_site(
        args.url,
        max_pages=args.max_pages,
        respect_robots=not args.ignore_robots,
        use_sitemap=not args.no_sitemap,
        allow_local=False,
    )
    if not res.get("ok"):
        print(f"Error: {res.get('error')}", file=sys.stderr)
        return 1
    if args.output:
        out_low = args.output.lower()
        if out_low.endswith(".csv"):
            with open(args.output, "wb") as fh:
                fh.write(build_csv_bytes(res["pages"]))
        elif out_low.endswith(".xlsx"):
            with open(args.output, "wb") as fh:
                fh.write(build_xlsx_bytes(res["pages"], domain=res["domain"]))
        elif out_low.endswith(".xml"):
            with open(args.output, "wb") as fh:
                fh.write(build_sitemap_xml(res["pages"], domain=res["domain"]))
        else:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(res, fh, indent=2, ensure_ascii=False)
        msg_stream = sys.stderr if args.json else sys.stdout
        print(f"Saved crawl export to {args.output}", file=msg_stream)
    if args.json:
        _print_json(res["summary"])
        return 0
    s = res["summary"]
    print(f"\nSpiderX OSS v{SPIDERX_OSS_VERSION} — Crawl Complete ({res['domain']})")
    print(f"Pages: {s['pages_crawled']} | 200 OK: {s['ok_200']} | Errors: {s['errors']} | Avg: {s['avg_response_ms']} ms")
    print(f"Issues: {s['total_issues']} (High: {s['high_issues']}, Medium: {s['medium_issues']}, Low: {s['low_issues']})")
    return 0


def cmd_llms(args: argparse.Namespace) -> int:
    norm = normalize_url(args.url)
    if not norm:
        print("Error: Enter a valid http:// or https:// URL.", file=sys.stderr)
        return 1
    safe, reason = is_safe_url(norm, allow_local=False)
    if not safe:
        print(f"Error: Blocked for safety: {reason}", file=sys.stderr)
        return 1
    client = SmartHttpClient(allow_local=False, timeout=12)
    home = client.fetch(norm, follow_redirects=True)
    res = LlmsTxtAuditor(http_client=client, allow_local=False).audit(
        home.get("final_url") or norm, homepage_html=home.get("text") or ""
    )
    _print_json(res)
    return 0 if res.get("ok") else 1


def cmd_schema(args: argparse.Namespace) -> int:
    norm = normalize_url(args.url)
    if not norm:
        print("Error: Enter a valid http:// or https:// URL.", file=sys.stderr)
        return 1
    safe, reason = is_safe_url(norm, allow_local=False)
    if not safe:
        print(f"Error: Blocked for safety: {reason}", file=sys.stderr)
        return 1
    client = SmartHttpClient(allow_local=False, timeout=12)
    home = client.fetch(norm, follow_redirects=True)
    if not home.get("ok") and not home.get("status_code"):
        print(f"Error: Could not reach URL: {home.get('error')}", file=sys.stderr)
        return 1
    _print_json(SchemaValidator(home.get("text") or "", page_url=home.get("final_url") or norm).validate())
    return 0


def cmd_redirects(args: argparse.Namespace) -> int:
    res = RedirectFlattener(allow_local=False).trace_chain(args.url, max_hops=10)
    _print_json(res)
    return 1 if (res.get("error") and not res.get("hops")) else 0


def cmd_diff(args: argparse.Namespace) -> int:
    try:
        engine = CrawlDiffEngine.from_files(args.old_crawl, args.new_crawl)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error: Could not read crawl JSON: {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(engine.compute_diff())
    else:
        print(engine.render_markdown_report())
    return 0


def cmd_ui(_: argparse.Namespace) -> int:
    from app import main as run_web

    run_web()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="spiderx-oss",
        description=f"SpiderX OSS v{SPIDERX_OSS_VERSION} ({SPIDERX_OSS_EDITION}) — local technical SEO crawler.",
    )
    p.add_argument("--version", action="version", version=f"SpiderX OSS {SPIDERX_OSS_VERSION}")
    sub = p.add_subparsers(dest="command", required=True)

    pa = sub.add_parser("audit", help="Run all deterministic checks on one page")
    pa.add_argument("url")
    pa.add_argument("--json", action="store_true")
    pa.set_defaults(func=cmd_audit)

    pc = sub.add_parser("crawl", help="Crawl a site politely and report technical issues")
    pc.add_argument("url")
    pc.add_argument("--max-pages", type=int, default=40)
    pc.add_argument("--ignore-robots", action="store_true")
    pc.add_argument("--no-sitemap", action="store_true")
    pc.add_argument("--output", "-o", help="Export path (.json, .csv, .xlsx, .xml)")
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(func=cmd_crawl)

    pl = sub.add_parser("llms", help="Check /llms.txt and /llms-full.txt")
    pl.add_argument("url")
    pl.set_defaults(func=cmd_llms)

    ps = sub.add_parser("schema", help="Validate Schema.org JSON-LD blocks")
    ps.add_argument("url")
    ps.set_defaults(func=cmd_schema)

    pr = sub.add_parser("redirects", help="Trace redirect hops for a URL")
    pr.add_argument("url")
    pr.set_defaults(func=cmd_redirects)

    pd = sub.add_parser("diff", help="Compare two saved crawl JSON files")
    pd.add_argument("old_crawl")
    pd.add_argument("new_crawl")
    pd.add_argument("--json", action="store_true")
    pd.set_defaults(func=cmd_diff)

    pu = sub.add_parser("ui", help="Launch the local Web UI on http://127.0.0.1:5007")
    pu.set_defaults(func=cmd_ui)

    return p


def main() -> int:
    # Ensure Windows cp1252 terminals can print UTF-8 titles and diff reports cleanly
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
