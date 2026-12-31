"""
SpiderX OSS — Soft-404 & Thin Empty-State Detector.

Fixes v1 bugs:
  - Always returns unified full dictionary shape even for non-200 HTTP codes (preventing KeyErrors)
  - Avoids false positives on rich high-word-count articles merely mentioning "404" in prose
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from bs4 import BeautifulSoup


class Soft404Detector:
    """Detects HTTP 200 responses that serve Not-Found, Out-of-Stock, or empty template states."""

    SOFT_404_PATTERNS = [
        r"\b404\s*(?:error|not\s+found|page)\b",
        r"\bpage\s+not\s+found\b",
        r"\bno\s+(?:results|posts|items|products)\s+found\b",
        r"\bdoesn'?t\s+exist\b",
        r"\bthis\s+page\s+(?:could\s+not|cannot)\s+be\s+found\b",
        r"\bunder\s+construction\b",
        r"\bcoming\s+soon\b",
    ]

    def __init__(self, html: str, status_code: int = 200, url: str = ""):
        self.html = html or ""
        self.status_code = status_code
        self.url = url
        self.soup = BeautifulSoup(self.html, "html.parser")

    def detect(self) -> Dict[str, Any]:
        clone = BeautifulSoup(self.html, "html.parser")
        for el in clone(["script", "style", "noscript", "svg"]):
            el.decompose()
        visible_text = clone.get_text(" ", strip=True)
        word_count = len(re.findall(r"\b\w+\b", visible_text))

        if self.status_code != 200:
            return {
                "url": self.url,
                "status_code": self.status_code,
                "is_soft_404": False,
                "confidence": 0.0,
                "severity": "NONE",
                "word_count": word_count,
                "signals_triggered": [],
                "recommendation": f"HTTP {self.status_code} is handled as explicit non-200 status.",
            }

        title_text = self.soup.title.get_text(" ", strip=True) if self.soup.title else ""
        h1_text = " ".join(h.get_text(" ", strip=True) for h in self.soup.find_all("h1"))
        head_area = f"{title_text} {h1_text}".lower()

        signals: List[str] = []
        confidence = 0.0

        # Title / H1 explicit not-found pattern (very strong signal)
        for pat in self.SOFT_404_PATTERNS:
            if re.search(pat, head_area, re.I):
                signals.append(f"Heading/Title matched `{pat}`")
                confidence += 0.6
                break

        # Body pattern only counted when page isn't a rich long-form tutorial about 404 errors
        if word_count < 350:
            for pat in self.SOFT_404_PATTERNS:
                if re.search(pat, visible_text[:2500], re.I):
                    signals.append(f"Thin body (<350 words) matched `{pat}`")
                    confidence += 0.35
                    break

        if word_count < 40:
            signals.append(f"Critically thin visible body ({word_count} words)")
            confidence += 0.3

        confidence = min(1.0, round(confidence, 2))
        is_soft = confidence >= 0.55

        severity = "HIGH" if confidence >= 0.8 else ("MEDIUM" if is_soft else "LOW" if signals else "NONE")
        return {
            "url": self.url,
            "status_code": self.status_code,
            "is_soft_404": is_soft,
            "confidence": confidence,
            "severity": severity,
            "word_count": word_count,
            "signals_triggered": signals,
            "recommendation": (
                "Return HTTP 404/410 status or inject `<meta name='robots' content='noindex'>` for genuine empty/missing pages."
                if is_soft
                else "Healthy 200 status page."
            ),
        }
