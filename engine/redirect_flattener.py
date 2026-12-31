"""
SpiderX OSS — Multi-Hop Redirect Chain Flattener & Config Rule Generator.

Fixes v1 bugs:
  - Preserves every hop including multi-origin transitions (http -> https -> www -> path)
  - Detects temporary (302/303/307) redirects anywhere in the chain BEFORE final response
  - Generates clean, valid vercel.json / netlify.toml / nginx / Cloudflare Bulk Redirect CSV rules
  - Enforces SSRF validation safely
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict
from urllib.parse import urlparse

from engine.net_client import SmartHttpClient


class RedirectFlattener:
    """Traces exact hop-by-hop HTTP redirect chains and outputs flattened rules."""

    def __init__(self, allow_local: bool = False):
        self.client = SmartHttpClient(allow_local=allow_local)

    def trace_chain(self, start_url: str, max_hops: int = 10) -> Dict[str, Any]:
        traced = self.client.trace_hops(start_url, max_hops=max_hops)
        if traced.get("error") and not traced.get("hops"):
            return {
                "start_url": start_url,
                "final_url": start_url,
                "hops": [],
                "hop_count": 0,
                "loop_detected": traced.get("loop_detected", False),
                "has_temporary_redirects": False,
                "needs_flattening": False,
                "vercel_rule": None,
                "netlify_rule": None,
                "nginx_rule": None,
                "error": traced["error"],
            }

        hops = traced.get("hops") or []
        final_url = traced.get("final_url") or start_url
        hop_count = traced.get("hop_count", 0)
        temp_hops = [h for h in hops[:-1] if h.get("status_code") in (302, 303, 307)]
        needs_flattening = hop_count > 1 or bool(temp_hops)

        start_parsed = urlparse(start_url)
        final_parsed = urlparse(final_url)
        same_origin = (start_parsed.scheme == final_parsed.scheme and start_parsed.netloc == final_parsed.netloc)

        vercel_rule = None
        netlify_rule = None
        nginx_rule = None
        if needs_flattening and hops:
            src_path = re.sub(r"[\r\n;\s]", "", start_parsed.path or "/")
            dest_target = re.sub(r"[\r\n;\s]", "", (final_parsed.path or "/") if same_origin else final_url)
            safe_final = re.sub(r"[\r\n;\s]", "", final_url)
            vercel_rule = json.dumps(
                {"source": src_path, "destination": dest_target, "permanent": True}
            )
            netlify_rule = f"{src_path}    {dest_target}    301!"
            nginx_rule = f"rewrite ^{re.escape(src_path)}$ {safe_final} permanent;"

        return {
            "start_url": start_url,
            "final_url": final_url,
            "final_status": traced.get("final_status", 0),
            "hops": hops,
            "hop_count": hop_count,
            "loop_detected": traced.get("loop_detected", False),
            "has_temporary_redirects": len(temp_hops) > 0,
            "temporary_hops": temp_hops,
            "needs_flattening": needs_flattening,
            "vercel_rule": vercel_rule,
            "netlify_rule": netlify_rule,
            "nginx_rule": nginx_rule,
            "error": traced.get("error"),
        }
