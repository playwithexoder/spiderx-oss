"""SpiderX OSS — Shared Crawler, Page Audit & Safe Export Logic.

All outbound requests enforce strict SSRF protection via ``engine.net_client``
(``allow_local=False``). Raw HTML bodies are discarded immediately after each
page is parsed so memory usage stays low across large crawls.
"""

from __future__ import annotations

import collections
import concurrent.futures
import csv
import io
import re
import time
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urldefrag, urljoin, urlparse
from xml.sax.saxutils import escape as xml_escape

from bs4 import BeautifulSoup
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

from engine.asset_auditor import AssetAuditor
from engine.crawl_throttle import LatencyThrottle
from engine.llms_auditor import LlmsTxtAuditor
from engine.mobile_audit import MobileAuditor
from engine.net_client import (
    DEFAULT_BROWSER_UA,
    RobotsPolicy,
    SmartHttpClient,
    bare_domain,
    extract_origin,
    is_safe_url,
    normalize_headers,
    normalize_url,
    url_comparison_key,
)
from engine.orphan_radar import OrphanRadar
from engine.page_checks import crawl_issues, extra_issues, url_shape_issues
from engine.redirect_flattener import RedirectFlattener
from engine.schema_validator import SchemaValidator
from engine.server_security import safe_parse_xml
from engine.social_audit import SocialAuditor
from engine.soft404_detector import Soft404Detector
from engine.ssr_split_detector import SSRSplitDetector
from shared.text_metrics import text_px

_FORMULA_PREFIXES = ("=", "+", "-", "@", "|", "\t", "\r", "\n")
_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_NON_HTML_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".avif",
    ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3", ".webm", ".wav",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".css", ".js", ".json", ".xml",
}
_HIGH_SEVERITY_TERMS = (
    "missing", "broken", "404", "5xx", "500", "502", "503", "504",
    "soft-404", "soft 404", "no h1", "empty title", "noindex", "blocked",
    "loop", "invalid", "error", "closes <head>", "outside <head>",
)
_LOW_SEVERITY_TERMS = (
    "long", "short", "trailing-slash", "depth", "missing alt",
    "recommended", "blockquote", "social", "og:", "twitter:", "width", "height",
)


def safe_sheet_cell(value: Any) -> Any:
    """Neutralize CSV/XLSX formula injection (CWE-1236) and strip illegal XML control chars."""
    if isinstance(value, str):
        cleaned = _XML_CTRL_RE.sub("", value)
        stripped = cleaned.lstrip()
        if cleaned.startswith(_FORMULA_PREFIXES) or (stripped and stripped[0] in _FORMULA_PREFIXES):
            return "'" + cleaned
        return cleaned
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return safe_sheet_cell(str(value))


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _issue_to_text(item: Any) -> str:
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict):
        return str(item.get("message") or item.get("issue") or item).strip()
    return str(item).strip()


def classify_severity(message: str) -> str:
    """Map an issue string into high / medium / low for consistent UI badges."""
    low = (message or "").lower()
    if any(t in low for t in _HIGH_SEVERITY_TERMS):
        return "high"
    if any(t in low for t in _LOW_SEVERITY_TERMS):
        return "low"
    return "medium"


def _same_site(url: str, root_domain: str) -> bool:
    d = bare_domain(url)
    return bool(d and (d == root_domain or d.endswith("." + root_domain)))


def _is_crawlable_link(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    path_low = (parsed.path or "").lower()
    for ext in _NON_HTML_EXTS:
        if path_low.endswith(ext):
            return False
    return True


def _extract_links(soup: BeautifulSoup, page_url: str, root_domain: str) -> Tuple[List[str], List[str]]:
    internal: List[str] = []
    external: List[str] = []
    seen_int: set[str] = set()
    seen_ext: set[str] = set()
    for a in soup.find_all("a", href=True):
        href = (a.get("href") or "").strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        joined, _ = urldefrag(urljoin(page_url, href))
        norm = normalize_url(joined)
        if not norm or not _is_crawlable_link(norm):
            continue
        if _same_site(norm, root_domain):
            if norm not in seen_int:
                seen_int.add(norm)
                internal.append(norm)
        else:
            if norm not in seen_ext:
                seen_ext.add(norm)
                external.append(norm)
    return internal, external


def _parse_page_record(
    url: str,
    final_url: str,
    status_code: int,
    headers: Dict[str, str],
    raw_html: str,
    elapsed_ms: int,
    depth: int,
    root_domain: str,
    robots_allowed: bool = True,
    content_bytes: Optional[int] = None,
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """Parse HTML into a slim, raw-HTML-free page record + discovered links."""
    headers_l = normalize_headers(headers)
    content_type = headers_l.get("content-type", "")
    ct_low = content_type.lower()
    is_html_doc = (not ct_low) or ("html" in ct_low) or ("xhtml" in ct_low)
    body_size = content_bytes if content_bytes is not None else len((raw_html or "").encode("utf-8", errors="ignore"))

    if not is_html_doc:
        rec_non_html: Dict[str, Any] = {
            "url": url,
            "final_url": final_url or url,
            "original_url": url if (final_url and final_url != url) else "",
            "status_code": status_code,
            "content_type": content_type,
            "response_ms": elapsed_ms,
            "size_bytes": body_size,
            "depth": depth,
            "title": "",
            "title_length": 0,
            "title_px": 0,
            "meta_description": "",
            "meta_description_length": 0,
            "meta_description_px": 0,
            "meta_robots": "",
            "x_robots_tag": headers_l.get("x-robots-tag", ""),
            "canonical": "",
            "canonical_kind": "",
            "h1": "",
            "h1_count": 0,
            "h2_count": 0,
            "word_count": 0,
            "lang": "",
            "images_count": 0,
            "images_missing_alt": 0,
            "images_all_data": [],
            "internal_links_count": 0,
            "internal_link_urls": [],
            "external_links_count": 0,
            "hreflang": [],
            "hreflangs": [],
            "security": {"is_https": (final_url or url).lower().startswith("https://")},
            "robots_allowed": robots_allowed,
            "indexable": False,
            "issues": [f"HTTP {status_code} error"] if status_code >= 400 else [],
            "issue_items": [{"message": f"HTTP {status_code} error", "severity": "high"}] if status_code >= 400 else [],
        }
        return rec_non_html, [], []

    soup = BeautifulSoup(raw_html or "", "html.parser")

    title_tag = soup.find("title")
    title = title_tag.get_text(" ", strip=True) if title_tag else ""
    meta_desc = ""
    meta_robots = ""
    for m in soup.find_all("meta"):
        name = (m.get("name") or "").lower().strip()
        if name == "description" and not meta_desc:
            meta_desc = (m.get("content") or "").strip()
        elif name == "robots" and not meta_robots:
            meta_robots = (m.get("content") or "").strip()

    canonical = ""
    for ln in soup.find_all("link"):
        rels = [r.lower() for r in (ln.get("rel") or [])]
        if "canonical" in rels and ln.get("href"):
            canonical = urljoin(final_url or url, (ln.get("href") or "").strip())
            break

    h1s = [h.get_text(" ", strip=True) for h in soup.find_all("h1")]
    h2s = [h.get_text(" ", strip=True) for h in soup.find_all("h2")]
    html_tag = soup.find("html")
    lang = (html_tag.get("lang") or "").strip() if html_tag else ""

    imgs = soup.find_all("img")
    missing_alt = sum(1 for i in imgs if i.get("alt") is None or not str(i.get("alt")).strip())
    images_all_data = [
        {"src": str(i.get("src") or "")[:200], "alt": str(i.get("alt") or "")[:240]}
        for i in imgs[:60]
    ]
    body = soup.find("body")
    body_text = body.get_text(" ", strip=True) if body else soup.get_text(" ", strip=True)
    word_count = len(body_text.split())

    effective_url = final_url or url
    canon_same = not canonical or (
        url_comparison_key(canonical) == url_comparison_key(effective_url)
    )
    canonical_kind = "canonicalised" if (canonical and not canon_same) else ("self" if canonical else "")

    internal_links, external_links = _extract_links(soup, effective_url, root_domain)

    hreflangs: List[Dict[str, str]] = []
    for ln in soup.find_all("link", rel=True):
        rels = [r.lower() for r in (ln.get("rel") or [])]
        if "alternate" in rels and ln.get("hreflang"):
            hreflangs.append({"lang": ln.get("hreflang", ""), "href": ln.get("href", "")})

    # Base record matching page_checks expectations (no raw_html stored)
    record: Dict[str, Any] = {
        "url": effective_url,
        "final_url": effective_url,
        "original_url": url if effective_url != url else "",
        "status_code": status_code,
        "content_type": content_type,
        "response_ms": elapsed_ms,
        "size_bytes": body_size,
        "depth": depth,
        "title": title,
        "title_length": len(title),
        "title_px": text_px(title, 20),
        "meta_description": meta_desc,
        "meta_description_length": len(meta_desc),
        "meta_description_px": text_px(meta_desc, 14),
        "meta_robots": meta_robots,
        "x_robots_tag": headers_l.get("x-robots-tag", ""),
        "canonical": canonical,
        "canonical_kind": canonical_kind,
        "h1": h1s[0] if h1s else "",
        "h1_count": len(h1s),
        "h2_count": len(h2s),
        "word_count": word_count,
        "body_text": body_text[:4000],
        "lang": lang,
        "images_count": len(imgs),
        "images_missing_alt": missing_alt,
        "images_all_data": images_all_data,
        "internal_links_count": len(internal_links),
        "internal_link_urls": internal_links[:120],
        "external_links_count": len(external_links),
        "hreflang": hreflangs,
        "hreflangs": hreflangs,
        "security": {"is_https": effective_url.lower().startswith("https://")},
        "robots_allowed": robots_allowed,
        "indexable": (
            status_code == 200
            and robots_allowed
            and "noindex" not in meta_robots.lower()
            and "noindex" not in headers_l.get("x-robots-tag", "").lower()
        ),
        "issues": [],
    }

    issues: List[str] = []
    if status_code >= 400:
        issues.append(f"HTTP {status_code} error")
    elif status_code == 0:
        issues.append("Request failed or timed out")
    if not robots_allowed:
        issues.append("Blocked by robots.txt")
    if status_code == 200:
        if not title:
            issues.append("Missing <title> tag")
        elif len(title) > 65:
            issues.append(f"Title too long ({len(title)} chars)")
        elif len(title) < 20:
            issues.append(f"Title too short ({len(title)} chars)")
        if not meta_desc:
            issues.append("Missing meta description")
        elif len(meta_desc) > 165:
            issues.append(f"Meta description too long ({len(meta_desc)} chars)")
        if len(h1s) == 0:
            issues.append("Missing <h1> heading")
        elif len(h1s) > 1:
            issues.append(f"Multiple <h1> headings ({len(h1s)})")
        if word_count < 150:
            issues.append(f"Thin content ({word_count} words)")

        content_checks = record["indexable"] and canon_same
        issues.extend(
            extra_issues(
                raw_html,
                soup,
                headers_l,
                record,
                effective_url,
                root_domain,
                content_checks=content_checks,
            )
        )
    issues.extend(url_shape_issues(effective_url))

    # Deduplicate preserving order; drop body_text excerpt after checks to keep payloads light
    record.pop("body_text", None)
    record.pop("images_all_data", None)
    seen_iss: set[str] = set()
    clean_issues: List[str] = []
    for item in issues:
        s = str(item).strip()
        if s and s not in seen_iss:
            seen_iss.add(s)
            clean_issues.append(s)
    record["issues"] = clean_issues
    record["issue_items"] = [
        {"message": msg, "severity": classify_severity(msg)} for msg in clean_issues
    ]
    return record, internal_links, external_links


def inspect_single_url(
    url: str,
    *,
    allow_local: bool = False,
    timeout: int = 12,
    include_llms: bool = True,
    include_redirects: bool = True,
) -> Dict[str, Any]:
    """Run all public deterministic technical SEO modules on a single URL."""
    norm = normalize_url(url)
    if not norm:
        return {"ok": False, "error": "Enter a valid http:// or https:// URL."}
    safe, reason = is_safe_url(norm, allow_local=allow_local)
    if not safe:
        return {
            "ok": False,
            "error": (
                f"Blocked for safety: {reason} "
                "Enter a public http:// or https:// website."
            ),
        }

    client = SmartHttpClient(allow_local=allow_local, timeout=timeout, user_agent=DEFAULT_BROWSER_UA)
    t0 = time.monotonic()
    res = client.fetch(norm, follow_redirects=True)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if res.get("error") and not res.get("status_code"):
        return {"ok": False, "error": f"Could not reach URL: {res['error']}"}

    final_url = res.get("final_url") or norm
    status_code = int(res.get("status_code") or 0)
    headers = normalize_headers(res.get("headers") or {})
    raw_html = res.get("text") or ""
    root_domain = bare_domain(final_url)

    page, internal_links, external_links = _parse_page_record(
        norm, final_url, status_code, headers, raw_html, elapsed_ms, 0, root_domain, True
    )

    schema_res = SchemaValidator(raw_html, page_url=final_url).validate()
    assets_res = AssetAuditor(raw_html, page_url=final_url, response_headers=headers).audit()
    social_res = SocialAuditor(raw_html, page_url=final_url).audit()
    soft404_res = Soft404Detector(raw_html, status_code=status_code, url=final_url).detect()
    ssr_res = SSRSplitDetector().analyze_raw_html(raw_html)
    mobile_res = MobileAuditor(raw_html, page_url=final_url).audit()

    llms_res: Optional[Dict[str, Any]] = None
    if include_llms:
        llms_res = LlmsTxtAuditor(http_client=client, allow_local=allow_local).audit(
            final_url,
            homepage_html=raw_html,
            extra_context={
                "brand_name": page.get("title") or root_domain,
                "meta_description": page.get("meta_description") or "",
            },
        )

    redirect_res: Optional[Dict[str, Any]] = None
    if include_redirects:
        redirect_res = RedirectFlattener(allow_local=allow_local).trace_chain(norm, max_hops=8)

    # Clear raw html reference promptly
    del raw_html

    return {
        "ok": True,
        "url": norm,
        "final_url": final_url,
        "page": page,
        "internal_links_sample": internal_links[:40],
        "external_links_sample": external_links[:25],
        "checks": {
            "schema": schema_res,
            "assets": assets_res,
            "social": social_res,
            "soft404": soft404_res,
            "ssr": ssr_res,
            "mobile": mobile_res,
            "llms": llms_res,
            "redirects": redirect_res,
        },
    }


def _fetch_robots(client: SmartHttpClient, origin: str) -> RobotsPolicy:
    res = client.fetch(f"{origin}/robots.txt", timeout=8)
    if res.get("status_code") == 200 and res.get("text"):
        return RobotsPolicy.parse(res["text"])
    return RobotsPolicy()


def _fetch_sitemap_seed(client: SmartHttpClient, sitemaps: List[str], origin: str, root_domain: str, cap: int = 200) -> List[str]:
    candidates = list(dict.fromkeys(sitemaps or [f"{origin}/sitemap.xml"]))[:3]
    out: List[str] = []
    seen: set[str] = set()
    for sm_url in candidates:
        if len(out) >= cap:
            break
        if bare_domain(sm_url) != root_domain:
            continue
        res = client.fetch(sm_url, timeout=8)
        if res.get("status_code") != 200 or not res.get("text"):
            continue
        raw_sm = res["text"].lstrip()
        low_head = raw_sm[:200].lower()
        if not raw_sm.startswith("<") or low_head.startswith("<!doctype html") or low_head.startswith("<html"):
            continue
        try:
            root = safe_parse_xml(raw_sm)
        except (ValueError, ET.ParseError):
            continue
        for loc in root.iter():
            if loc.tag.lower().endswith("loc") and loc.text:
                u = normalize_url(loc.text.strip())
                if u and _same_site(u, root_domain) and _is_crawlable_link(u) and u not in seen:
                    seen.add(u)
                    out.append(u)
                    if len(out) >= cap:
                        break
    return out


def crawl_site(
    start_url: str,
    *,
    max_pages: int = 50,
    max_workers: int = 4,
    allow_local: bool = False,
    respect_robots: bool = True,
    use_sitemap: bool = True,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Polite concurrent BFS crawl with SSRF guards and full technical SEO checks."""
    start = normalize_url(start_url)
    if not start:
        return {"ok": False, "error": "Enter a valid http:// or https:// URL."}
    safe, reason = is_safe_url(start, allow_local=allow_local)
    if not safe:
        return {
            "ok": False,
            "error": (
                f"Blocked for safety: {reason} "
                "Enter a public http:// or https:// website."
            ),
        }

    max_pages_val = 50 if max_pages is None else int(max_pages)
    max_workers_val = 4 if max_workers is None else int(max_workers)
    max_pages = max(1, min(max_pages_val, 250))
    max_workers = max(1, min(max_workers_val, 8))
    origin = extract_origin(start)
    root_domain = bare_domain(start)
    client = SmartHttpClient(allow_local=allow_local, timeout=12, user_agent=DEFAULT_BROWSER_UA)
    throttle = LatencyThrottle(enabled=True)

    started_mono = time.monotonic()
    robots = _fetch_robots(client, origin) if respect_robots else RobotsPolicy()
    ai_bots = robots.audit_ai_bots() if robots.raw_text else {}

    queue: collections.deque[Tuple[str, int]] = collections.deque([(start, 0)])
    queued: set[str] = {start}
    queued_keys: set[str] = {url_comparison_key(start)}
    if use_sitemap:
        for sm_u in _fetch_sitemap_seed(client, robots.sitemaps, origin, root_domain, cap=max_pages):
            sm_key = url_comparison_key(sm_u)
            if sm_u not in queued and sm_key not in queued_keys:
                queued.add(sm_u)
                queued_keys.add(sm_key)
                queue.append((sm_u, 1))

    pages: List[Dict[str, Any]] = []
    inlinks: Dict[str, List[Dict[str, str]]] = collections.defaultdict(list)
    edges: List[Dict[str, str]] = []
    edge_seen: set[Tuple[str, str]] = set()
    llms_result: Optional[Dict[str, Any]] = None
    homepage_extras: Dict[str, Any] = {}

    def _fetch_one(item: Tuple[str, int]):
        u, depth = item
        parsed_u = urlparse(u)
        path_q = f"{parsed_u.path or '/'}{('?' + parsed_u.query) if parsed_u.query else ''}"
        allowed = bool(robots.is_allowed(DEFAULT_BROWSER_UA, path_q).get("allowed", True)) if respect_robots else True
        if not allowed:
            return u, depth, False, {}, "", 0
        gap = throttle.gap(root_domain)
        if gap > 0:
            time.sleep(min(gap, 1.5))
        worker_client = SmartHttpClient(allow_local=allow_local, timeout=12, user_agent=DEFAULT_BROWSER_UA)
        t0 = time.monotonic()
        res = worker_client.fetch(u, follow_redirects=True)
        dt = time.monotonic() - t0
        if res.get("status_code", 0) > 0:
            throttle.record(root_domain, dt)
        return u, depth, True, res, res.get("text") or "", int(dt * 1000)

    while queue and len(pages) < max_pages:
        batch: List[Tuple[str, int]] = []
        remaining = max_pages - len(pages)
        while queue and len(batch) < min(max_workers, remaining):
            batch.append(queue.popleft())

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(batch)) as ex:
            for u, depth, allowed, res, raw_html, elapsed_ms in ex.map(_fetch_one, batch):
                if not allowed:
                    rec = {
                        "url": u,
                        "final_url": u,
                        "status_code": 0,
                        "content_type": "",
                        "response_ms": 0,
                        "size_bytes": 0,
                        "depth": depth,
                        "title": "",
                        "title_length": 0,
                        "meta_description": "",
                        "meta_description_length": 0,
                        "h1": "",
                        "h1_count": 0,
                        "word_count": 0,
                        "images_count": 0,
                        "images_missing_alt": 0,
                        "internal_links_count": 0,
                        "external_links_count": 0,
                        "robots_allowed": False,
                        "indexable": False,
                        "issues": ["Blocked by robots.txt"],
                        "issue_items": [{"message": "Blocked by robots.txt", "severity": "high"}],
                    }
                    pages.append(rec)
                    continue

                status_code = int(res.get("status_code") or 0)
                final_url = res.get("final_url") or u
                headers = normalize_headers(res.get("headers") or {})
                queued.add(final_url)
                queued_keys.add(url_comparison_key(final_url))
                rec, internal_links, _ = _parse_page_record(
                    u, final_url, status_code, headers, raw_html, elapsed_ms, depth, root_domain, True,
                    content_bytes=res.get("content_bytes"),
                )
                pages.append(rec)

                # Capture deep technical checks once for the start URL (depth == 0)
                if depth == 0 and not homepage_extras and status_code == 200 and raw_html:
                    homepage_extras = {
                        "schema": SchemaValidator(raw_html, page_url=final_url).validate(),
                        "assets": AssetAuditor(raw_html, page_url=final_url, response_headers=headers).audit(),
                        "social": SocialAuditor(raw_html, page_url=final_url).audit(),
                        "soft404": Soft404Detector(raw_html, status_code=status_code, url=final_url).detect(),
                        "ssr": SSRSplitDetector().analyze_raw_html(raw_html),
                        "mobile": MobileAuditor(raw_html, page_url=final_url).audit(),
                    }
                    llms_result = LlmsTxtAuditor(http_client=client, allow_local=allow_local).audit(
                        final_url,
                        homepage_html=raw_html,
                        extra_context={
                            "brand_name": rec.get("title") or root_domain,
                            "meta_description": rec.get("meta_description") or "",
                        },
                    )

                # Record link graph edges and enqueue new URLs
                for target in internal_links[:80]:
                    inlinks[target].append({"source": rec["url"]})
                    ek = (rec["url"], target)
                    if ek not in edge_seen and len(edges) < 1200:
                        edge_seen.add(ek)
                        edges.append({"source": rec["url"], "target": target})
                    tk = url_comparison_key(target)
                    if target not in queued and tk not in queued_keys and len(queued) < max_pages * 3:
                        queued.add(target)
                        queued_keys.add(tk)
                        queue.append((target, depth + 1))

                if progress_cb:
                    progress_cb({"crawled": len(pages), "queued": len(queue), "url": u})

    # Site-wide duplicate / orphan / trailing-slash issues
    site_issues_map = crawl_issues(pages, inlinks=inlinks, domain=root_domain)
    for rec in pages:
        extra = site_issues_map.get(rec["url"]) or []
        seen_iss = set(rec["issues"])
        for msg in extra:
            if msg not in seen_iss:
                seen_iss.add(msg)
                rec["issues"].append(msg)
                rec["issue_items"].append({"message": msg, "severity": classify_severity(msg)})

    # Build clean graph payload restricted to crawled nodes
    crawled_set = {p["url"] for p in pages}
    nodes = [
        {
            "id": p["url"],
            "label": urlparse(p["url"]).path or "/",
            "status_code": p["status_code"],
            "issues_count": len(p["issues"]),
            "inlinks": len(inlinks.get(p["url"], [])),
            "depth": p.get("depth", 0),
        }
        for p in pages
    ]
    graph_edges = [e for e in edges if e["source"] in crawled_set and e["target"] in crawled_set]

    # Summary KPIs (exact counts, zero fabricated scores)
    total_issues = sum(len(p["issues"]) for p in pages)
    high_issues = sum(1 for p in pages for it in p["issue_items"] if it["severity"] == "high")
    med_issues = sum(1 for p in pages for it in p["issue_items"] if it["severity"] == "medium")
    low_issues = sum(1 for p in pages for it in p["issue_items"] if it["severity"] == "low")
    ok_200 = sum(1 for p in pages if p["status_code"] == 200)
    err_4xx_5xx = sum(1 for p in pages if p["status_code"] >= 400 or p["status_code"] == 0)
    avg_ms = int(sum(p["response_ms"] for p in pages) / len(pages)) if pages else 0

    return {
        "ok": True,
        "name": f"{root_domain} ({time.strftime('%Y-%m-%d %H:%M')})",
        "start_url": start,
        "domain": root_domain,
        "saved_at": int(time.time()),
        "duration_ms": max(0, int((time.monotonic() - started_mono) * 1000)),
        "summary": {
            "pages_crawled": len(pages),
            "ok_200": ok_200,
            "errors": err_4xx_5xx,
            "total_issues": total_issues,
            "high_issues": high_issues,
            "medium_issues": med_issues,
            "low_issues": low_issues,
            "avg_response_ms": avg_ms,
            "robots_found": bool(robots.raw_text),
            "sitemaps_found": len(robots.sitemaps),
        },
        "robots": {
            "found": bool(robots.raw_text),
            "sitemaps": robots.sitemaps,
            "ai_bots": ai_bots,
        },
        "homepage_checks": homepage_extras,
        "llms": llms_result,
        "pages": pages,
        "results": pages,
        "graph": {"nodes": nodes, "edges": graph_edges},
    }


def run_orphan_scan(target_url: str, crawled_urls: List[str], *, allow_local: bool = False) -> Dict[str, Any]:
    norm = normalize_url(target_url)
    if not norm:
        return {"ok": False, "error": "Enter a valid public http:// or https:// URL."}
    safe, reason = is_safe_url(norm, allow_local=allow_local)
    if not safe:
        return {"ok": False, "error": f"Blocked for safety: {reason}"}
    radar = OrphanRadar(norm, crawled_urls=crawled_urls, allow_local=allow_local)
    res = radar.scan()
    return {"ok": True, **res} if isinstance(res, dict) and "ok" not in res else res


def build_csv_bytes(pages: List[Dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    cols = [
        "url", "status_code", "indexable", "response_ms", "depth",
        "title", "title_length", "meta_description", "meta_description_length",
        "h1", "h1_count", "word_count", "canonical", "images_count",
        "images_missing_alt", "internal_links_count", "external_links_count", "issues",
    ]
    writer.writerow(cols)
    for p in pages:
        if not isinstance(p, dict):
            continue
        issues_txt = " | ".join(_issue_to_text(x) for x in (p.get("issues") or []))
        row = [
            safe_sheet_cell(p.get("url", "")),
            _safe_int(p.get("status_code", 0)),
            bool(p.get("indexable", False)),
            _safe_int(p.get("response_ms", 0)),
            _safe_int(p.get("depth", 0)),
            safe_sheet_cell(p.get("title", "")),
            _safe_int(p.get("title_length", 0)),
            safe_sheet_cell(p.get("meta_description", "")),
            _safe_int(p.get("meta_description_length", 0)),
            safe_sheet_cell(p.get("h1", "")),
            _safe_int(p.get("h1_count", 0)),
            _safe_int(p.get("word_count", 0)),
            safe_sheet_cell(p.get("canonical", "")),
            _safe_int(p.get("images_count", 0)),
            _safe_int(p.get("images_missing_alt", 0)),
            _safe_int(p.get("internal_links_count", 0)),
            _safe_int(p.get("external_links_count", 0)),
            safe_sheet_cell(issues_txt),
        ]
        writer.writerow(row)
    return buf.getvalue().encode("utf-8-sig")


def build_xlsx_bytes(pages: List[Dict[str, Any]], domain: str = "") -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Crawled Pages"
    headers = [
        "URL", "Status", "Indexable", "Response (ms)", "Depth",
        "Title", "Title Len", "Meta Description", "Desc Len",
        "H1", "H1 Count", "Words", "Canonical", "Images", "Missing Alt",
        "Internal Links", "External Links", "Issues Count", "Issues",
    ]
    ws.append(headers)
    hdr_fill = PatternFill(start_color="090D11", end_color="090D11", fill_type="solid")
    hdr_font = Font(color="FFFFFF", bold=True)
    for col_idx in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = hdr_fill
        cell.font = hdr_font

    for p in pages:
        if not isinstance(p, dict):
            continue
        issues_list = [_issue_to_text(x) for x in (p.get("issues") or [])]
        ws.append([
            safe_sheet_cell(p.get("url", "")),
            _safe_int(p.get("status_code", 0)),
            "Yes" if p.get("indexable") else "No",
            _safe_int(p.get("response_ms", 0)),
            _safe_int(p.get("depth", 0)),
            safe_sheet_cell(p.get("title", "")),
            _safe_int(p.get("title_length", 0)),
            safe_sheet_cell(p.get("meta_description", "")),
            _safe_int(p.get("meta_description_length", 0)),
            safe_sheet_cell(p.get("h1", "")),
            _safe_int(p.get("h1_count", 0)),
            _safe_int(p.get("word_count", 0)),
            safe_sheet_cell(p.get("canonical", "")),
            _safe_int(p.get("images_count", 0)),
            _safe_int(p.get("images_missing_alt", 0)),
            _safe_int(p.get("internal_links_count", 0)),
            _safe_int(p.get("external_links_count", 0)),
            len(issues_list),
            safe_sheet_cell(" | ".join(issues_list)),
        ])

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    widths = [44, 9, 11, 14, 7, 36, 10, 44, 10, 32, 9, 9, 36, 9, 12, 14, 14, 13, 54]
    for idx, w in enumerate(widths, start=1):
        col_letter = ws.cell(row=1, column=idx).column_letter
        ws.column_dimensions[col_letter].width = w

    ws_iss = wb.create_sheet(title="Issues")
    ws_iss.append(["Severity", "URL", "Issue"])
    for col_idx in range(1, 4):
        c = ws_iss.cell(row=1, column=col_idx)
        c.fill = hdr_fill
        c.font = hdr_font
    for p in pages:
        if not isinstance(p, dict):
            continue
        raw_items = p.get("issue_items") or [
            {"severity": classify_severity(_issue_to_text(m)), "message": _issue_to_text(m)}
            for m in (p.get("issues") or [])
        ]
        for it in raw_items:
            if not isinstance(it, dict):
                it = {"severity": classify_severity(str(it)), "message": str(it)}
            ws_iss.append([
                safe_sheet_cell(str(it.get("severity", "medium")).upper()),
                safe_sheet_cell(p.get("url", "")),
                safe_sheet_cell(_issue_to_text(it.get("message", ""))),
            ])
    ws_iss.freeze_panes = "A2"
    ws_iss.column_dimensions["A"].width = 12
    ws_iss.column_dimensions["B"].width = 48
    ws_iss.column_dimensions["C"].width = 68

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def build_sitemap_xml(pages: List[Dict[str, Any]], domain: str = "") -> bytes:
    """Build a standards-compliant XML sitemap using escaped URLs only."""
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    today = time.strftime("%Y-%m-%d")
    target_bare = bare_domain(domain) if domain else ""
    seen: set[str] = set()
    for p in pages:
        if not isinstance(p, dict):
            continue
        if _safe_int(p.get("status_code"), 0) != 200 or not p.get("indexable", True):
            continue
        u = str(p.get("canonical") or p.get("url") or "").strip()
        if not u or re.search(r"[\x00-\x1f\x7f]", u):
            continue
        try:
            parsed = urlparse(u)
        except ValueError:
            continue
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            continue
        if target_bare and bare_domain(u) != target_bare:
            continue
        if u in seen:
            continue
        seen.add(u)
        lines.append("  <url>")
        lines.append(f"    <loc>{xml_escape(u)}</loc>")
        lines.append(f"    <lastmod>{today}</lastmod>")
        lines.append("  </url>")
    lines.append("</urlset>")
    return "\n".join(lines).encode("utf-8")


_FILENAME_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_download_name(domain: str, ext: str) -> str:
    clean = _FILENAME_SAFE_RE.sub("-", (domain or "site").lower()).strip("-.") or "site"
    return f"spiderx-oss-{clean[:48]}.{ext}"
