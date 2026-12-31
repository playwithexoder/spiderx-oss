"""
SpiderX OSS — Orphan Page Radar & Sitemap Cross-Checker.

Fixes v1 bugs:
  - Recursive sitemap-index traversal without truncating at `[:5]`
  - Visited-set cycle guard preventing infinite sitemap index loops
  - Reads `Sitemap:` lines from robots.txt AND preserves `.xml` extension in fallback probes
  - Canonical normalization strips http/https, default ports, optional www., and trailing slashes consistently
  - Supports standalone offline check even when caller didn't pass pre-crawled URLs (runs quick BFS seed!)
"""

from __future__ import annotations

from collections import deque
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup
from engine.net_client import RobotsPolicy, SmartHttpClient, bare_domain, extract_origin


class OrphanRadar:
    """Cross-correlates XML Sitemaps, robots.txt Sitemaps & internal link crawl to spot Orphan & Zombie URLs."""

    def __init__(self, target_url: str, crawled_urls: Optional[List[str]] = None, allow_local: bool = False):
        self.target_url = target_url
        self.origin = extract_origin(target_url)
        self.bare_host = bare_domain(target_url)
        self.crawled_urls = set(crawled_urls) if crawled_urls is not None else None
        self.client = SmartHttpClient(allow_local=allow_local)

    @staticmethod
    def _normalize_url(url: str) -> str:
        raw = (url or "").strip()
        if not raw:
            return ""
        try:
            p = urlparse(raw)
        except ValueError:
            return ""
        host = (p.hostname or "").lower()
        if not host:
            return ""
        if host.startswith("www."):
            host = host[4:]
        path = (p.path or "/").rstrip("/") or "/"
        return urlunparse(("https", host, path, "", p.query, ""))

    def _quick_bfs_crawl(self, limit: int = 60) -> Set[str]:
        """Fallback lightweight BFS crawl when caller invokes OrphanRadar without pre-crawled URLs."""
        if not self.origin:
            return set()
        non_html = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".pdf", ".zip", ".mp4", ".mp3", ".css", ".js", ".xml")
        visited: Set[str] = set()
        queue = deque([self.target_url])
        while queue and len(visited) < limit:
            cur = queue.popleft()
            norm = self._normalize_url(cur)
            if not norm or norm in visited:
                continue
            res = self.client.fetch(cur, timeout=10)
            visited.add(norm)
            if not res.get("ok") or not res.get("text"):
                continue
            ctype = (res.get("headers") or {}).get("content-type", "").lower()
            if ctype and "html" not in ctype and "xhtml" not in ctype:
                continue
            soup = BeautifulSoup(res["text"], "html.parser")
            for a in soup.find_all("a", href=True):
                href = urljoin(res["final_url"], a["href"]).split("#")[0]
                if not href.startswith(("http://", "https://")):
                    continue
                try:
                    if bare_domain(href) != self.bare_host:
                        continue
                    if urlparse(href).path.lower().endswith(non_html):
                        continue
                except ValueError:
                    continue
                hn = self._normalize_url(href)
                if hn and hn not in visited:
                    queue.append(href)
        return visited

    def fetch_sitemap_urls(self) -> Dict[str, Any]:
        if not self.origin:
            return {"sitemaps_checked": [], "sitemap_urls": [], "errors": ["Invalid target URL."]}
        candidates: List[str] = []

        # Inspect robots.txt for explicit Sitemap declarations (same site only)
        rob = self.client.fetch(f"{self.origin}/robots.txt", timeout=6)
        if rob.get("ok") and rob.get("status_code") == 200:
            policy = RobotsPolicy.parse(rob.get("text") or "")
            for sm in policy.sitemaps:
                if sm not in candidates and bare_domain(sm) == self.bare_host:
                    candidates.append(sm)

        primary = f"{self.origin}/sitemap.xml"
        if primary not in candidates:
            candidates.append(primary)
        fallbacks = [f"{self.origin}/sitemap_index.xml", f"{self.origin}/wp-sitemap.xml"]

        queue: deque = deque(candidates)
        tried_fallbacks = False
        visited_sitemaps: Set[str] = set()
        discovered_urls: List[str] = []
        active_sitemaps: List[str] = []
        errors: List[str] = []

        while (queue or (not active_sitemaps and not tried_fallbacks)) and len(visited_sitemaps) < 40:
            if not queue:
                tried_fallbacks = True
                queue.extend([f for f in fallbacks if f not in visited_sitemaps])
                if not queue:
                    break
            sm_url = queue.popleft()
            if sm_url in visited_sitemaps:
                continue
            visited_sitemaps.add(sm_url)

            res = self.client.fetch(sm_url, timeout=8)
            if not res.get("ok") or res.get("status_code") != 200:
                continue
            text = (res.get("text") or "").lstrip()
            low_head = text[:200].lower()
            if not text.startswith("<") or low_head.startswith("<!doctype html") or low_head.startswith("<html"):
                continue
            try:
                from engine.server_security import safe_parse_xml
                root = safe_parse_xml(text.encode("utf-8"))
            except Exception as exc:
                errors.append(f"Failed XML parse for {sm_url}: {exc}")
                continue

            active_sitemaps.append(sm_url)
            tag = root.tag.lower()
            if "sitemapindex" in tag:
                for sm_node in root.findall(".//{*}sitemap/{*}loc"):
                    loc = (sm_node.text or "").strip()
                    if loc and loc not in visited_sitemaps and bare_domain(loc) == self.bare_host:
                        queue.append(loc)
            else:
                for u_node in root.findall(".//{*}url/{*}loc"):
                    if u_node.text and u_node.text.strip():
                        discovered_urls.append(u_node.text.strip())

        return {
            "sitemaps_checked": active_sitemaps,
            "sitemap_urls": list(dict.fromkeys(discovered_urls)),
            "errors": errors,
        }

    def scan(self) -> Dict[str, Any]:
        if not self.origin:
            return {"ok": False, "error": "Enter a valid public http:// or https:// URL."}
        sm_data = self.fetch_sitemap_urls()
        raw_sm_urls = sm_data["sitemap_urls"]

        crawled_set = self.crawled_urls if self.crawled_urls is not None else self._quick_bfs_crawl(limit=60)
        crawled_norm = {self._normalize_url(u): u for u in crawled_set}
        sitemap_norm = {self._normalize_url(u): u for u in raw_sm_urls}

        orphan_pages = [
            orig for norm, orig in sitemap_norm.items() if norm not in crawled_norm
        ]
        uncovered_indexable = [
            orig for norm, orig in crawled_norm.items() if norm not in sitemap_norm
        ]

        return {
            "ok": True,
            "origin": self.origin,
            "sitemaps_found": sm_data["sitemaps_checked"],
            "sitemap_total": len(sitemap_norm),
            "crawled_total": len(crawled_norm),
            "orphan_pages_count": len(orphan_pages),
            "orphan_pages": orphan_pages[:50],
            "not_in_sitemap_count": len(uncovered_indexable),
            "not_in_sitemap": uncovered_indexable[:50],
            "errors": sm_data["errors"],
        }
