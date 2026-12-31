"""
SpiderX OSS — Instant Multi-Engine Search Discovery (IndexNow Protocol).

Zero-API Setup:
  - Auto-discovers hosted keys from `<meta name="indexnow-key">` on homepage,
    env `INDEXNOW_KEY`.
  - Verifies `<key_location>` returns HTTP 200 with exact key match before
    submitting so broken deployments fail loudly with actionable instructions.
  - Broadcasts to api.indexnow.org AND www.bing.com/indexnow.
"""

from __future__ import annotations

import os
import re
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup
from engine.net_client import SmartHttpClient, bare_domain, is_safe_url, normalize_url

ENDPOINTS = {
    "IndexNow Global": "https://api.indexnow.org/indexnow",
    "Microsoft Bing": "https://www.bing.com/indexnow",
}

_HEX_KEY_RE = re.compile(r"^[a-fA-F0-9-]{8,128}$")
_OSS_UA = "Mozilla/5.0 (compatible; SpiderX-OSS/1.0.0)"


class IndexNowClient:
    """IndexNow client supporting explicit/hosted keys and pre-flight verification."""

    def __init__(
        self,
        host: str,
        key: Optional[str] = None,
        key_location: Optional[str] = None,
        discover_key: bool = True,
    ):
        norm_host = normalize_url(host or "")
        parsed_host = urlparse(norm_host) if norm_host else None
        self.host = (parsed_host.netloc.lower() if parsed_host else "")
        self.bare_host = bare_domain(norm_host) if norm_host else ""
        explicit_key = (key or os.environ.get("INDEXNOW_KEY", "")).strip()
        if explicit_key and not _HEX_KEY_RE.match(explicit_key):
            explicit_key = ""
        self.key = explicit_key or None
        self.key_location = key_location if (key_location and normalize_url(key_location)) else None
        self.key_source = "explicit" if self.key else "pending"
        self._client = SmartHttpClient(allow_local=False, timeout=10, user_agent=_OSS_UA)

        if discover_key and not self.key and self.host:
            discovered = self.discover_hosted_key()
            if discovered:
                self.key = discovered["key"]
                self.key_location = self.key_location or discovered["key_location"]
                self.key_source = discovered["source"]

        if not self.key:
            self.key = uuid.uuid4().hex
            self.key_source = "ephemeral_generated"

        if not self.key_location and self.host:
            self.key_location = f"https://{self.host}/{self.key}.txt"

    def discover_hosted_key(self) -> Optional[Dict[str, str]]:
        """Auto-discover live IndexNow key from homepage <meta name='indexnow-key'>."""
        if not self.host:
            return None
        home_url = normalize_url(f"https://{self.host}/")
        if not home_url:
            return None
        res = self._client.fetch(home_url, follow_redirects=False, max_bytes=200_000, user_agent=_OSS_UA)
        if res.get("ok") and res.get("status_code") == 200 and res.get("text"):
            soup = BeautifulSoup(res["text"][:100_000], "html.parser")
            meta = soup.find("meta", attrs={"name": re.compile(r"^indexnow-key$", re.I)})
            if meta:
                val = (meta.get("content") or "").strip()
                if _HEX_KEY_RE.match(val):
                    raw_loc = (meta.get("data-location") or f"https://{self.host}/{val}.txt").strip()
                    loc = normalize_url(raw_loc)
                    loc_safe, _lerr = is_safe_url(loc, allow_local=False) if loc else (False, "")
                    if not loc_safe or bare_domain(loc) != self.bare_host:
                        loc = f"https://{self.host}/{val}.txt"
                    return {"key": val, "key_location": loc, "source": "homepage_meta"}
        return None

    def verify_key_file(self) -> Dict[str, Any]:
        """Confirm that key_location is publicly reachable with HTTP 200 and exact key body."""
        if not self.key_location:
            return {"ok": False, "error": "No key_location URL available."}
        loc = normalize_url(self.key_location)
        if not loc:
            return {"ok": False, "error": "Invalid key_location URL.", "key_location": self.key_location}
        safe, err = is_safe_url(loc, allow_local=False)
        if not safe:
            return {"ok": False, "error": err, "key_location": loc}
        res = self._client.fetch(loc, follow_redirects=False, max_bytes=64_000, user_agent=_OSS_UA)
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error") or "Fetch failed.", "key_location": loc}
        body = (res.get("text") or "").strip()
        ctype = (res.get("headers") or {}).get("content-type", "").lower()
        is_html = body.lower().startswith("<!doctype") or "<html" in body[:120].lower()
        matched = res.get("status_code") == 200 and body == self.key and not is_html
        return {
            "ok": matched,
            "status_code": res.get("status_code", 0),
            "content_type": ctype,
            "key_matched": body == self.key,
            "is_html_fallback": is_html,
            "key_location": loc,
        }

    def submit_urls(self, urls: List[str], dry_run: bool = False, verify_first: bool = True) -> Dict[str, Any]:
        """Push up to 10,000 URLs matching self.host via IndexNow JSON API."""
        if not urls:
            return {"ok": False, "error": "No URLs provided to submit."}
        if not self.host:
            return {"ok": False, "error": "Host cannot be empty."}

        valid_urls: List[str] = []
        for u in urls:
            if not isinstance(u, str):
                continue
            norm = normalize_url(u)
            if not norm:
                continue
            try:
                p = urlparse(norm)
            except ValueError:
                continue
            if p.scheme.lower() in ("http", "https") and p.netloc.lower() == self.host:
                valid_urls.append(norm)
        if not valid_urls:
            return {"ok": False, "error": f"None of the provided URLs belong to host: {self.host}"}

        payload = {
            "host": self.host,
            "key": self.key,
            "keyLocation": self.key_location,
            "urlList": valid_urls[:10000],
        }

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "host": self.host,
                "key": self.key,
                "key_source": self.key_source,
                "key_location": self.key_location,
                "urls_submitted": len(valid_urls),
                "payload": payload,
                "message": "Dry run passed. Host your IndexNow key file before live broadcast.",
            }

        key_check = self.verify_key_file() if verify_first else None
        if verify_first and key_check and not key_check.get("ok"):
            return {
                "ok": False,
                "host": self.host,
                "key": self.key,
                "key_source": self.key_source,
                "key_location": self.key_location,
                "key_verification": key_check,
                "urls_submitted": 0,
                "error": "IndexNow key file verification failed; aborted live broadcast.",
            }

        results = {}
        any_ok = False
        for engine_name, endpoint in ENDPOINTS.items():
            try:
                resp = requests.post(
                    endpoint,
                    json=payload,
                    headers={"Content-Type": "application/json; charset=utf-8"},
                    timeout=15,
                    allow_redirects=False,
                )
                status = resp.status_code
                ok = status in (200, 202)
                if ok:
                    any_ok = True
                results[engine_name] = {
                    "ok": ok,
                    "status_code": status,
                    "detail": (
                        "Accepted"
                        if status == 200
                        else (
                            "Received (Validation Pending)"
                            if status == 202
                            else resp.text[:200]
                        )
                    ),
                }
            except Exception as exc:
                results[engine_name] = {"ok": False, "status_code": 0, "detail": str(exc)}

        return {
            "ok": any_ok,
            "host": self.host,
            "key": self.key,
            "key_source": self.key_source,
            "key_location": self.key_location,
            "key_verification": key_check,
            "urls_submitted": len(valid_urls),
            "engines": results,
        }
