"""Focused offline security, functionality, and IP-hygiene tests for SpiderX OSS."""

from __future__ import annotations

import io
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

from openpyxl import load_workbook

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as oss_app  # noqa: E402
from engine.crawl_diff import CrawlDiffEngine  # noqa: E402
from engine.net_client import is_safe_url  # noqa: E402
from scripts import check_oss_leaks  # noqa: E402
from shared.crawl_logic import (  # noqa: E402
    build_csv_bytes,
    build_sitemap_xml,
    build_xlsx_bytes,
    inspect_single_url,
    safe_sheet_cell,
)


class TestSpiderXOSS(unittest.TestCase):
    def setUp(self):
        oss_app.app.testing = True
        self.client = oss_app.app.test_client()

    def test_zero_ip_or_secret_leaks(self):
        hits = check_oss_leaks.scan_repo()
        self.assertEqual(hits, [], f"Leak check found issues: {hits}")

    def test_ssrf_blocks_loopback_and_metadata(self):
        for bad in (
            "http://127.0.0.1:5000/",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "file:///etc/passwd",
        ):
            safe, _ = is_safe_url(bad, allow_local=False)
            self.assertFalse(safe, f"Should block {bad}")
        resp = self.client.post("/api/crawl", json={"url": "http://169.254.169.254/latest/meta-data/"})
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(resp.get_json()["ok"])

    def test_health_and_security_headers(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["version"], "1.0.0")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))

    def test_host_and_csrf_guards(self):
        bad_host = self.client.get("/api/health", headers={"Host": "evil.example"})
        self.assertEqual(bad_host.status_code, 403)
        bad_csrf = self.client.post(
            "/api/crawl",
            json={"url": "https://example.com"},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(bad_csrf.status_code, 403)

    def test_templates_have_no_inline_script_or_cdn(self):
        for tpl in ("templates/index.html", "templates/graph.html"):
            html = (ROOT / tpl).read_text(encoding="utf-8")
            self.assertNotIn("onclick=", html.lower())
            self.assertNotIn("https://cdn", html.lower())
            self.assertNotIn("fonts.googleapis", html.lower())
        js = (ROOT / "static/oss.js").read_text(encoding="utf-8")
        self.assertNotIn(".innerHTML", js)

    def test_inspect_single_url_mocked(self):
        sample_html = (
            "<!doctype html><html lang='en'><head>"
            "<title>Example Site — Fast Documentation</title>"
            "<meta name='description' content='Clean documentation for developers building fast web apps.'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<link rel='canonical' href='https://example.com/'>"
            "<script type='application/ld+json'>{\"@context\":\"https://schema.org\",\"@type\":\"WebSite\",\"name\":\"Example\"}</script>"
            "</head><body><h1>Welcome to Example</h1><p>"
            + ("Clean technical content. " * 25)
            + "</p><a href='/docs'>Docs</a></body></html>"
        )

        def fake_fetch(self_client, url, **kwargs):
            if url.endswith("llms.txt"):
                return {"status_code": 200, "headers": {"content-type": "text/plain"}, "text": "# Example\n\n> Docs\n\n## Core\n- [Home](https://example.com/)\n"}
            if url.endswith("llms-full.txt"):
                return {"status_code": 404, "headers": {"content-type": "text/plain"}, "text": ""}
            return {"status_code": 200, "final_url": "https://example.com/", "headers": {"content-type": "text/html"}, "text": sample_html}

        with patch("engine.net_client.SmartHttpClient.fetch", new=fake_fetch), \
             patch("engine.net_client.is_safe_url", return_value=(True, "")), \
             patch("shared.crawl_logic.is_safe_url", return_value=(True, "")), \
             patch("engine.redirect_flattener.RedirectFlattener.trace_chain", return_value={"hops": [], "hop_count": 0}):
            res = inspect_single_url("https://example.com/", include_llms=True, include_redirects=True)
        self.assertTrue(res["ok"])
        self.assertEqual(res["page"]["status_code"], 200)
        self.assertTrue(res["checks"]["llms"]["llms_txt"]["exists"])
        self.assertGreaterEqual(len(res["checks"]["schema"].get("entities", [])), 1)

    def test_formula_injection_safe_exports_and_sitemap(self):
        self.assertEqual(safe_sheet_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(safe_sheet_cell("  +SUM(A1:A2)"), "'  +SUM(A1:A2)")
        pages = [
            {
                "url": "https://example.com/?a=1&b=2",
                "status_code": 200,
                "indexable": True,
                "response_ms": 42,
                "depth": 0,
                "title": "=HYPERLINK(\"http://evil\")",
                "title_length": 24,
                "meta_description": "@bad",
                "meta_description_length": 4,
                "h1": "Hello",
                "h1_count": 1,
                "word_count": 200,
                "canonical": "https://example.com/?a=1&b=2",
                "images_count": 0,
                "images_missing_alt": 0,
                "internal_links_count": 1,
                "external_links_count": 0,
                "issues": ["-dangerous"],
                "issue_items": [{"severity": "low", "message": "-dangerous"}],
            }
        ]
        csv_text = build_csv_bytes(pages).decode("utf-8-sig")
        self.assertIn("'=HYPERLINK", csv_text)
        self.assertIn("'@bad", csv_text)

        wb = load_workbook(io.BytesIO(build_xlsx_bytes(pages, domain="example.com")))
        self.assertEqual(wb["Crawled Pages"]["F2"].value, "'=HYPERLINK(\"http://evil\")")

        xml_text = build_sitemap_xml(pages).decode("utf-8")
        self.assertIn("https://example.com/?a=1&amp;b=2", xml_text)

    def test_crawl_diff_engine(self):
        base = {"name": "Run 1", "pages": [{"url": "https://example.com/", "status_code": 200, "issues": ["Missing H1"]}]}
        cmp = {"name": "Run 2", "pages": [{"url": "https://example.com/", "status_code": 200, "issues": []}]}
        diff = CrawlDiffEngine(base, cmp).compute_diff()
        self.assertEqual(diff["summary"]["fixed_issues_count"], 1)
        self.assertEqual(diff["summary"]["new_regressions_count"], 0)

    def test_crawl_save_load_delete_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_dir = oss_app._CRAWL_STORE_DIR
            oss_app._CRAWL_STORE_DIR = os.path.realpath(tmp)
            try:
                bad = self.client.post("/api/crawls/delete", json={"id": "../../etc/passwd"})
                self.assertEqual(bad.status_code, 404)

                saved = self.client.post(
                    "/api/crawls/save",
                    json={"crawl": {"domain": "example.com", "name": "Demo", "pages": [{"url": "https://example.com/", "status_code": 200, "issues": []}]}},
                )
                self.assertEqual(saved.status_code, 200)
                cid = saved.get_json()["id"]

                loaded = self.client.get(f"/api/crawls/load?id={cid}")
                self.assertEqual(loaded.status_code, 200)

                deleted = self.client.post("/api/crawls/delete", json={"id": cid})
                self.assertEqual(deleted.status_code, 200)
            finally:
                oss_app._CRAWL_STORE_DIR = old_dir

    def test_ui_routes_render(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/graph").status_code, 200)

    def test_logo_and_agent_plugin_manifests(self):
        import json

        asset_logo = (ROOT / "assets" / "logo.svg").read_bytes()
        static_logo = (ROOT / "static" / "logo.svg").read_bytes()
        self.assertEqual(asset_logo, static_logo, "Logo SVG copies must stay identical.")

        agy = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        allowed_keys = {
            "name", "displayName", "version", "description", "logo",
            "suggestedPrompts", "author", "homepage", "repository", "disabled",
        }
        self.assertTrue(set(agy.keys()).issubset(allowed_keys))
        self.assertTrue((ROOT / agy["logo"]).is_file())
        self.assertLessEqual(len(agy["suggestedPrompts"]), 3)

        cc = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertFalse(cc["name"].startswith("claude-"))
        self.assertTrue((ROOT / "AGENTS.md").is_file())
        self.assertTrue((ROOT / "rules" / "AGENTS.md").is_file())

        expected_skills = (
            "spiderx-site-audit",
            "spiderx-page-check",
            "spiderx-llms-check",
            "spiderx-crawl-diff",
        )
        for sname in expected_skills:
            md = (ROOT / "skills" / sname / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn(f"name: {sname}", md)
            self.assertIn("description:", md)

    def test_crawl_issues_respects_internal_link_urls(self):
        from engine.page_checks import crawl_issues
        from shared.crawl_logic import _parse_page_record

        html_linked = (
            "<!doctype html><html><head><title>Home Page Documentation</title>"
            "<meta name='description' content='Helpful docs page.'></head>"
            "<body><h1>Home</h1><a href='/docs'>Docs</a></body></html>"
        )
        rec_linked, _, _ = _parse_page_record(
            "https://example.com/", "https://example.com/", 200,
            {"content-type": "text/html"}, html_linked, 40, 0, "example.com", True,
        )
        html_dead = (
            "<!doctype html><html><head><title>Dead End Page Example</title></head>"
            "<body><h1>Dead End</h1><p>No links here.</p></body></html>"
        )
        rec_dead, _, _ = _parse_page_record(
            "https://example.com/dead", "https://example.com/dead", 200,
            {"content-type": "text/html"}, html_dead, 40, 1, "example.com", True,
        )
        site_issues = crawl_issues([rec_linked, rec_dead], domain="example.com")
        self.assertNotIn(
            "No internal outlinks (dead end for crawling and link equity)",
            site_issues.get("https://example.com/", []),
        )
        self.assertIn(
            "No internal outlinks (dead end for crawling and link equity)",
            site_issues.get("https://example.com/dead", []),
        )

    def test_rate_limiter_actually_returns_429(self):
        from engine.server_security import SlidingWindowRateLimiter

        orig = oss_app._RATE_LIMITER
        oss_app._RATE_LIMITER = SlidingWindowRateLimiter(max_requests=2, window_s=60.0)
        try:
            r1 = self.client.post("/api/redirects", json={})
            r2 = self.client.post("/api/redirects", json={})
            r3 = self.client.post("/api/redirects", json={})
            self.assertEqual(r1.status_code, 400)
            self.assertEqual(r2.status_code, 400)
            self.assertEqual(r3.status_code, 429)
        finally:
            oss_app._RATE_LIMITER = orig

    def test_ipv6_host_and_origin_guards(self):
        self.assertTrue(oss_app._allowed_local_host("[::1]:5007"))
        self.assertTrue(oss_app._allowed_local_host("[::1]"))
        self.assertFalse(oss_app._allowed_local_host("127.0.0.1:80@evil.com"))
        r_null = self.client.post("/api/crawl", json={"url": "https://example.com"}, headers={"Origin": "null"})
        self.assertEqual(r_null.status_code, 403)
        r_port = self.client.post("/api/crawl", json={"url": "https://example.com"}, headers={"Host": "localhost:5007", "Origin": "http://localhost:3000"})
        self.assertEqual(r_port.status_code, 403)

    def test_ssrf_parser_differential_and_normalize_url(self):
        from engine.net_client import normalize_url

        self.assertEqual(normalize_url("ftp://example.com/file"), "")
        self.assertEqual(normalize_url("http://[::1]:8080/a"), "http://[::1]:8080/a")
        self.assertEqual(normalize_url("http://[invalid"), "")
        for bad in (
            r"http://169.254.169.254\@example.com/latest/meta-data/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://127.1/",
            "http://metadata.google.internal./",
            "http://sub.localhost/",
        ):
            safe, _ = is_safe_url(bad, allow_local=False)
            self.assertFalse(safe, f"Should block SSRF variant: {bad}")

    def test_utf16_xxe_blocked_and_control_chars_safe(self):
        from engine.server_security import safe_parse_xml

        xxe_utf16 = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE x [<!ENTITY a "b">]><r>&a;</r>'.encode("utf-16")
        with self.assertRaises(ValueError):
            safe_parse_xml(xxe_utf16)

        self.assertEqual(safe_sheet_cell("\n=1+1"), "'\n=1+1")
        self.assertEqual(safe_sheet_cell("\u00a0+SUM(A1)"), "'\u00a0+SUM(A1)")
        self.assertEqual(safe_sheet_cell("|calc"), "'|calc")
        self.assertNotIn("\x00", safe_sheet_cell("bad\x00title"))
        pages = [{"url": "https://example.com/\x01bad", "status_code": "=1+1", "response_ms": "=CMD|x", "title": "a\x00b", "issues": [{"message": "dict issue"}]}]
        wb = load_workbook(io.BytesIO(build_xlsx_bytes(pages, domain="example.com")))
        self.assertEqual(wb["Crawled Pages"]["B2"].value, 0)
        self.assertEqual(wb["Crawled Pages"]["F2"].value, "ab")
        self.assertNotIn("\x01", build_sitemap_xml(pages, domain="example.com").decode("utf-8"))

    def test_redirects_ssrf_returns_400_and_orphans_none_on_empty(self):
        r = self.client.post("/api/redirects", json={"url": "http://169.254.169.254/latest/meta-data/"})
        self.assertEqual(r.status_code, 400)
        self.assertFalse(r.get_json()["ok"])

        with patch("app.run_orphan_scan", return_value={"ok": True}) as mock_orphan:
            self.client.post("/api/orphans", json={"url": "https://example.com", "crawled_urls": []})
            self.assertIsNone(mock_orphan.call_args.args[1])

    def test_robots_disallow_and_html_sitemap_do_not_crash(self):
        from shared.crawl_logic import crawl_site

        def fake_fetch(_self, url, **kwargs):
            if url.endswith("/robots.txt"):
                return {"ok": True, "status_code": 200, "headers": {"content-type": "text/plain"}, "text": "User-agent: *\nDisallow: /private/\nSitemap: https://example.com/sitemap.xml\n"}
            if url.endswith("/sitemap.xml"):
                return {"ok": True, "status_code": 200, "headers": {"content-type": "text/html"}, "text": "<!DOCTYPE html><html><body>SPA</body></html>"}
            if "/private/" in url:
                raise AssertionError("robots.txt Disallow must prevent fetching /private/")
            return {"ok": True, "status_code": 200, "final_url": url, "headers": {"content-type": "text/html"}, "text": "<html><head><title>Home Page Test Example</title></head><body><h1>Hi</h1><a href='/private/secret'>Secret</a></body></html>", "content_bytes": 120}

        with patch("engine.net_client.SmartHttpClient.fetch", new=fake_fetch), \
             patch("shared.crawl_logic.is_safe_url", return_value=(True, "")):
            res = crawl_site("https://example.com/", max_pages=5)
        self.assertTrue(res["ok"])
        priv = [p for p in res["pages"] if "/private/" in p["url"]]
        self.assertEqual(len(priv), 1)
        self.assertFalse(priv[0]["robots_allowed"])

    def test_diff_reads_message_key_and_status_zero(self):
        base = {"name": "A", "pages": [{"url": "https://example.com/", "status_code": 0, "issues": [{"message": "Broken"}]}]}
        cmp = {"name": "B", "pages": [{"url": "https://example.com/", "status_code": 200, "issues": []}]}
        diff = CrawlDiffEngine(base, cmp).compute_diff()
        self.assertEqual(diff["summary"]["fixed_issues_count"], 1)
        self.assertEqual(diff["status_shifts"][0]["old_status"], 0)
        self.assertEqual(diff["status_shifts"][0]["new_status"], 200)


if __name__ == "__main__":
    unittest.main()
