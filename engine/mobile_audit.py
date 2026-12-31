"""
SpiderX OSS — Mobile Viewport & Touch Ergonomics Auditor.

Fixes v1 bugs:
  - Handles BeautifulSoup multi-value class lists properly (never checks `"w-" in class_list`)
  - Expands compact button heuristics (`h-7..h-10`, `p-1`) AND merges real Chrome CDP
    390x844 rendered bounding boxes & overflow measurements when supplied!
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from bs4 import BeautifulSoup


class MobileAuditor:
    """Audits Mobile UX Readiness, Viewport Meta, Touch Targets, Horizontal Overflow & Typography."""

    def __init__(self, html: str, page_url: str = "", cdp_mobile_telemetry: Optional[Dict[str, Any]] = None):
        self.html = html or ""
        self.page_url = page_url
        self.cdp = cdp_mobile_telemetry or {}
        self.soup = BeautifulSoup(self.html, "html.parser")

    def audit(self) -> Dict[str, Any]:
        issues: List[Dict[str, str]] = []
        checks: Dict[str, Any] = {}

        # 1. Viewport Meta Check
        vp = self.soup.find("meta", attrs={"name": re.compile(r"^viewport$", re.I)})
        vp_content = (vp.get("content") or "") if vp else ""
        if not vp_content:
            issues.append(
                {
                    "type": "MISSING_VIEWPORT_META",
                    "severity": "CRITICAL",
                    "message": "Missing `<meta name='viewport'>` tag — Google Smartphone rendering falls back to zoomed-out 980px layout.",
                }
            )
            checks["viewport"] = "Missing"
        elif "width=device-width" not in vp_content.lower():
            issues.append(
                {
                    "type": "INVALID_VIEWPORT_WIDTH",
                    "severity": "HIGH",
                    "message": f"Viewport `{vp_content}` lacks `width=device-width`.",
                }
            )
            checks["viewport"] = "Misconfigured"
        elif "user-scalable=no" in vp_content.lower() or "maximum-scale=1" in vp_content.lower():
            issues.append(
                {
                    "type": "ZOOM_DISABLED_ACCESSIBILITY",
                    "severity": "MEDIUM",
                    "message": "Viewport restricts pinch-to-zoom (`user-scalable=no` / `maximum-scale=1`), violating WCAG accessibility.",
                }
            )
            checks["viewport"] = "Zoom Restricted"
        else:
            checks["viewport"] = "Valid"

        # 2. Real CDP Mobile Telemetry (if available — ZERO-API real Chromium measurement!)
        if self.cdp:
            overflow_px = int(self.cdp.get("horizontalOverflowPx") or 0)
            small_cnt = int(self.cdp.get("smallTouchTargetCount") or 0)
            sticky_bar = int(self.cdp.get("stickyBottomBarPx") or 0)
            checks["cdp_rendered_390x844"] = {
                "horizontal_overflow_px": overflow_px,
                "small_touch_targets": small_cnt,
                "sticky_bottom_bar_px": sticky_bar,
                "header_height_px": self.cdp.get("headerHeightPx", 0),
            }
            if overflow_px > 2:
                issues.append(
                    {
                        "type": "CDP_HORIZONTAL_OVERFLOW",
                        "severity": "HIGH",
                        "message": f"Real Chrome mobile render overflows viewport by +{overflow_px}px: {', '.join(self.cdp.get('overflowElements', [])[:3])}.",
                    }
                )
            if small_cnt > 0:
                issues.append(
                    {
                        "type": "CDP_SMALL_TOUCH_TARGETS",
                        "severity": "MEDIUM",
                        "message": f"{small_cnt} interactive control(s) measure <40px on mobile (WCAG 2.5.5 recommends >=44x44px).",
                    }
                )

        # 3. Static Responsive Heuristic Checks (proper token parsing, never `"w-" in list`)
        oversized_imgs = 0
        for img in self.soup.find_all("img"):
            cls_tokens = [c.lower() for c in (img.get("class") or [])]
            has_fluid_class = any(
                c in ("w-full", "max-w-full") or c.startswith(("w-[", "max-w-"))
                for c in cls_tokens
            )
            w_attr = img.get("width")
            if w_attr and w_attr.isdigit() and int(w_attr) > 420 and not has_fluid_class:
                oversized_imgs += 1

        cdp_overflow = (
            int(self.cdp.get("horizontalOverflowPx") or 0)
            if isinstance(self.cdp, dict) and "horizontalOverflowPx" in self.cdp
            else None
        )
        if oversized_imgs > 0 and (cdp_overflow is None or cdp_overflow > 2):
            issues.append(
                {
                    "type": "FIXED_WIDTH_IMAGE_OVERFLOW",
                    "severity": "MEDIUM",
                    "message": f"{oversized_imgs} image(s) use fixed `width>420` without responsive `max-w-full`/`w-full` CSS classes.",
                }
            )

        compact_buttons = 0
        for el in self.soup.find_all(["a", "button"]):
            cls_str = " ".join(el.get("class") or [])
            if re.search(r"\b(?:h-(?:[1-9]|10)|p-1)\b", cls_str) and not re.search(r"\b(?:min-h-\[44px\]|h-11|h-12|py-3)\b", cls_str):
                compact_buttons += 1
        checks["compact_button_hints"] = compact_buttons

        high = sum(1 for i in issues if i["severity"] in ("CRITICAL", "HIGH"))
        med = sum(1 for i in issues if i["severity"] == "MEDIUM")
        score = max(10, 100 - high * 22 - med * 8)

        return {
            "score": score,
            "mobile_grade": "A" if score >= 90 else ("B" if score >= 75 else "Needs Optimization"),
            "checks": checks,
            "issues": issues,
        }
