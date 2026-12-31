"""
SpiderX OSS — SSR / CSR Hydration Split Detector.

Fixes v1 bugs:
  - Strips <script>, <style>, <noscript>, <template> cleanly before counting raw SSR words!
  - Recognizes modern SSR/streaming markers: Next.js App Router (`__next_f`),
    Next Pages (`__NEXT_DATA__`), TanStack Start (`__TSR` / `$TSR`), Nuxt (`__NUXT__`),
    Remix (`__remixContext`), Astro (`astro-island`).
  - Supports comparing raw HTML vs real headless Chrome CDP rendered snapshot.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from bs4 import BeautifulSoup


class SSRSplitDetector:
    """Detects CSR hydration traps by auditing raw server HTML vs rendered DOM."""

    CSR_MARKERS = [
        '<div id="root"></div>',
        '<div id="root"> </div>',
        '<div id="app"></div>',
        '<div id="__next"></div>',
        "you need to enable javascript to run this app",
        "loading application...",
        "please enable javascript",
    ]

    MODERN_SSR_PAYLOAD_MARKERS = (
        ("Next.js App Router (RSC)", "__next_f.push"),
        ("Next.js Pages Router SSR", "__NEXT_DATA__"),
        ("TanStack Start / Router SSR", "__TSR"),
        ("TanStack Router Stream", "$TSR"),
        ("Nuxt SSR", "__NUXT__"),
        ("Remix SSR", "__remixContext"),
        ("Astro Islands", "astro-island"),
    )

    def analyze_raw_html(self, raw_html: str, rendered_telemetry: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Score SSR completeness cleanly (plus optional hydrated CDP diff)."""
        html_low = (raw_html or "").lower()
        soup = BeautifulSoup(raw_html or "", "html.parser")

        has_empty_shell = any(m in html_low for m in self.CSR_MARKERS)
        detected_frameworks = [
            name for name, sig in self.MODERN_SSR_PAYLOAD_MARKERS if sig.lower() in html_low or sig in (raw_html or "")
        ]

        h1_tags = soup.find_all("h1")
        meta_desc = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
        canonical = soup.find("link", attrs={"rel": re.compile(r"^canonical$", re.I)})
        title_tag = soup.find("title")
        json_ld = soup.find_all("script", type="application/ld+json")
        details_blocks = len(soup.find_all("details"))

        # Strip inert tags before counting server-rendered visible words!
        visible_soup = BeautifulSoup(raw_html or "", "html.parser")
        for inert in visible_soup(["script", "style", "noscript", "template", "svg"]):
            inert.decompose()
        visible_text = visible_soup.get_text(" ", strip=True)
        raw_word_count = len(re.findall(r"\b\w+\b", visible_text))

        # Links count in SSR HTML (excluding scripts)
        links = visible_soup.find_all("a", href=True)

        ssr_issues: List[Dict[str, str]] = []
        ssr_score = 100

        if has_empty_shell and raw_word_count < 60:
            ssr_issues.append(
                {
                    "type": "CSR_EMPTY_SHELL",
                    "severity": "CRITICAL",
                    "message": "Raw server HTML returned an empty mount shell (`<div id='root'></div>` or similar).",
                    "impact": "Search & AI bots that do not execute JS see an empty page.",
                }
            )
            ssr_score -= 60
        elif raw_word_count < 80:
            ssr_issues.append(
                {
                    "type": "LOW_SSR_CONTENT",
                    "severity": "HIGH",
                    "message": f"Raw server HTML has only {raw_word_count} visible words after stripping scripts/styles.",
                    "impact": "Core copy may depend on client-side API fetches.",
                }
            )
            ssr_score -= 25

        if not h1_tags:
            ssr_issues.append(
                {
                    "type": "SSR_MISSING_H1",
                    "severity": "HIGH",
                    "message": "No `<h1>` exists in raw SSR HTML.",
                    "impact": "Primary heading absent prior to JS execution.",
                }
            )
            ssr_score -= 15

        if not title_tag or not title_tag.get_text(strip=True):
            ssr_issues.append(
                {
                    "type": "SSR_MISSING_TITLE",
                    "severity": "HIGH",
                    "message": "No `<title>` in raw SSR HTML.",
                    "impact": "Metadata relies on CSR injection.",
                }
            )
            ssr_score -= 15

        if not meta_desc or not (meta_desc.get("content") or "").strip():
            ssr_issues.append(
                {
                    "type": "SSR_MISSING_META",
                    "severity": "MEDIUM",
                    "message": "No `<meta name='description'>` in raw SSR HTML.",
                    "impact": "Missing snippet control for crawlers.",
                }
            )
            ssr_score -= 10

        if not canonical or not (canonical.get("href") or "").strip():
            ssr_issues.append(
                {
                    "type": "SSR_MISSING_CANONICAL",
                    "severity": "MEDIUM",
                    "message": "No `<link rel='canonical'>` in raw SSR HTML.",
                    "impact": "Delayed canonical consolidation on URL parameters.",
                }
            )
            ssr_score -= 10

        # Real-browser hydrated parity comparison if CDP data supplied
        hydration_diff = None
        if rendered_telemetry and rendered_telemetry.get("wordCount") is not None:
            ren_words = int(rendered_telemetry.get("wordCount") or 0)
            ratio = round((ren_words - raw_word_count) / max(ren_words, 1), 2) if ren_words > 0 else 0.0
            missing_in_ssr = []
            if not h1_tags and rendered_telemetry.get("h1"):
                missing_in_ssr.append("h1")
            if not json_ld and (rendered_telemetry.get("jsonLdCount") or 0) > 0:
                missing_in_ssr.append("json_ld")
            hydration_diff = {
                "ssr_words": raw_word_count,
                "hydrated_words": ren_words,
                "client_only_delta_ratio": ratio,
                "client_only_elements": missing_in_ssr,
            }
            if ratio > 0.45 and raw_word_count < 150:
                ssr_issues.append(
                    {
                        "type": "CSR_CONTENT_GAP",
                        "severity": "HIGH",
                        "message": f"Hydrated DOM adds {ren_words - raw_word_count} words not present in SSR HTML.",
                        "impact": "Non-JS AI crawlers miss major page copy.",
                    }
                )
                ssr_score -= 20

        verdict = (
            "Pure SSR / Static Healthy"
            if ssr_score >= 85
            else ("Partial Hydration Risk" if ssr_score >= 55 else "Pure CSR Blindness Risk")
        )

        return {
            "ssr_score": max(0, ssr_score),
            "verdict": verdict,
            "detected_ssr_frameworks": detected_frameworks,
            "has_empty_shell": has_empty_shell,
            "raw_word_count": raw_word_count,
            "raw_links_count": len(links),
            "details_accordions_count": details_blocks,
            "raw_elements_present": {
                "title": bool(title_tag and title_tag.get_text(strip=True)),
                "meta_description": bool(meta_desc and (meta_desc.get("content") or "").strip()),
                "h1": len(h1_tags) > 0,
                "canonical": bool(canonical and (canonical.get("href") or "").strip()),
                "json_ld_blocks": len(json_ld),
            },
            "hydration_diff": hydration_diff,
            "issues": ssr_issues,
        }
