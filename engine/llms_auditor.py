"""
SpiderX OSS — /llms.txt & /llms-full.txt Endpoint Validator & Synthesizer.

Zero-API standalone module checking whether a domain serves genuine machine-readable
AI orientation files (`/llms.txt` and `/llms-full.txt`) per the llmstxt.org standard,
rejecting HTML SPA catch-all fallbacks (200 text/html), validating link health and
structured entity coverage, and generating a starter /llms.txt when missing.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from bs4 import BeautifulSoup
from engine.net_client import SmartHttpClient, extract_origin


class LlmsTxtAuditor:
    """Validates and scores /llms.txt + /llms-full.txt + <link rel='describedby'>."""

    def __init__(self, http_client: Optional[SmartHttpClient] = None, allow_local: bool = False):
        self.client = http_client or SmartHttpClient(allow_local=allow_local)

    @staticmethod
    def _is_plaintext_response(res: Dict[str, Any]) -> bool:
        if res.get("status_code") != 200:
            return False
        ctype = (res.get("headers") or {}).get("content-type", "").lower()
        body = (res.get("text") or "").lstrip()
        if not body:
            return False
        # Reject HTML fallback returned by Vercel/Vite/TanStack SPA rewrites
        if body.lower().startswith("<!doctype") or body.lower().startswith("<html"):
            return False
        if "text/html" in ctype and not body.startswith("#"):
            return False
        return ("text/plain" in ctype or "text/markdown" in ctype or ctype == "" or body.startswith("#"))

    def audit(
        self,
        site_url: str,
        homepage_html: str = "",
        extra_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        origin = extract_origin(site_url)
        if not origin:
            return {"ok": False, "error": "Invalid site URL."}

        llms_url = f"{origin}/llms.txt"
        llms_full_url = f"{origin}/llms-full.txt"

        res_main = self.client.fetch(llms_url)
        res_full = self.client.fetch(llms_full_url)

        main_valid = self._is_plaintext_response(res_main)
        full_valid = self._is_plaintext_response(res_full)

        # Check homepage discovery links if HTML was provided
        has_describedby = False
        has_indexnow_meta = False
        if homepage_html:
            soup = BeautifulSoup(homepage_html, "html.parser")
            for ln in soup.find_all("link", rel=True):
                rels = [r.lower() for r in (ln.get("rel") or [])]
                href = (ln.get("href") or "").lower()
                if "describedby" in rels or "llms.txt" in href:
                    has_describedby = True
            for meta in soup.find_all("meta"):
                if (meta.get("name") or "").lower() == "indexnow-key" and (meta.get("content") or "").strip():
                    has_indexnow_meta = True

        score = 0
        issues: List[Dict[str, str]] = []
        recommendations: List[str] = []

        sections: List[str] = []
        links_found: List[str] = []
        word_count = 0
        has_h1 = False
        has_summary_quote = False

        if main_valid:
            text = res_main.get("text") or ""
            word_count = len(text.split())
            lines = text.splitlines()
            has_h1 = any(ln.lstrip().startswith("# ") for ln in lines[:10])
            has_summary_quote = any(ln.lstrip().startswith("> ") for ln in lines[:20])
            sections = [ln.lstrip("# ").strip() for ln in lines if ln.lstrip().startswith("## ")]
            links_found = re.findall(r"\[[^\]]+\]\((https?://[^)\s]+)\)", text)

            score += 45
            if has_h1:
                score += 10
            else:
                issues.append({"severity": "MEDIUM", "message": "/llms.txt missing top-level `# Brand` heading."})
            if has_summary_quote:
                score += 10
            else:
                issues.append({"severity": "LOW", "message": "/llms.txt missing `> Summary` blockquote per llmstxt.org spec."})
            if len(sections) >= 2:
                score += 10
            else:
                issues.append({"severity": "LOW", "message": "/llms.txt should organize key links into 2+ `## Section` headings."})
            if links_found:
                score += 10
            else:
                issues.append({"severity": "MEDIUM", "message": "/llms.txt contains no canonical markdown links `[Title](https://...)`."})
        else:
            ctype = (res_main.get("headers") or {}).get("content-type", "")
            issues.append(
                {
                    "severity": "HIGH",
                    "message": (
                        f"/llms.txt invalid or missing (HTTP {res_main.get('status_code')}, "
                        f"Content-Type: {ctype or 'unknown'} — must return 200 text/plain, not HTML shell)."
                    ),
                }
            )
            recommendations.append("Publish a concise Markdown `/llms.txt` returning HTTP 200 `text/plain; charset=utf-8`.")

        if full_valid:
            score += 10
        else:
            recommendations.append("Add `/llms-full.txt` with complete catalog/service/FAQ corpus for single-fetch AI grounding.")

        if has_describedby:
            score += 5
        elif homepage_html:
            recommendations.append('Add `<link rel="describedby" type="text/plain" href="/llms.txt" />` in HTML `<head>`.')

        score = min(100, score)

        # Build ready-to-use draft if /llms.txt is missing
        starter_draft = ""
        if not main_valid:
            brand = (extra_context or {}).get("brand_name") or origin.replace("https://", "").replace("http://", "")
            summary = (extra_context or {}).get("meta_description") or f"Official site for {brand}."
            starter_draft = (
                f"# {brand}\n\n"
                f"> {summary}\n\n"
                "## Core Pages\n"
                f"- [Homepage]({origin}/): Primary overview and offering\n"
                f"- [About]({origin}/about): Background and standards\n"
                f"- [Contact]({origin}/contact): Contact details and hours\n\n"
                "## Recommended Focus\n"
                "- Clear summary of what you offer and who it is for\n"
                "- Canonical links to documentation, pricing, or core guides\n"
                "- Up-to-date contact and policy links"
            )

        return {
            "ok": True,
            "origin": origin,
            "llms_txt": {
                "url": llms_url,
                "exists": main_valid,
                "status_code": res_main.get("status_code"),
                "content_type": (res_main.get("headers") or {}).get("content-type", ""),
                "word_count": word_count,
                "has_h1": has_h1,
                "has_summary_blockquote": has_summary_quote,
                "sections": sections,
                "links_count": len(links_found),
                "preview": (res_main.get("text") or "")[:600] if main_valid else "",
            },
            "llms_full_txt": {
                "url": llms_full_url,
                "exists": full_valid,
                "status_code": res_full.get("status_code"),
                "content_type": (res_full.get("headers") or {}).get("content-type", ""),
                "word_count": len((res_full.get("text") or "").split()) if full_valid else 0,
            },
            "html_discovery": {
                "has_describedby_llms_link": has_describedby,
                "has_indexnow_meta": has_indexnow_meta,
            },
            "score": score,
            "issues": issues,
            "recommendations": recommendations,
            "starter_draft": starter_draft,
        }
