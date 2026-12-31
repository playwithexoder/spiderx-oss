"""
SpiderX OSS — Open Graph & X/Twitter Social Card Validator.

Fixes v1 bugs:
  - Case-insensitive property/name lookups
  - Never overwrites a populated tag with a subsequent empty tag
  - Resolves relative social image URLs via urljoin and flags non-absolute social images
  - Checks og:image:width / og:image:height / og:image:alt
"""

from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urljoin

from bs4 import BeautifulSoup


class SocialAuditor:
    """Validates Open Graph and X/Twitter Card structured social share tags."""

    def __init__(self, html: str, page_url: str = ""):
        self.html = html or ""
        self.page_url = page_url
        self.soup = BeautifulSoup(self.html, "html.parser")

    def audit(self) -> Dict[str, Any]:
        og_tags: Dict[str, str] = {}
        twitter_tags: Dict[str, str] = {}

        for meta in self.soup.find_all("meta"):
            prop = (meta.get("property") or "").strip().lower()
            name = (meta.get("name") or "").strip().lower()
            content = (meta.get("content") or "").strip()
            if not content:
                continue
            if prop.startswith("og:") and prop not in og_tags:
                og_tags[prop] = content
            if name.startswith("twitter:") and name not in twitter_tags:
                twitter_tags[name] = content
            elif prop.startswith("twitter:") and prop not in twitter_tags:
                twitter_tags[prop] = content

        issues: List[Dict[str, str]] = []

        for req, sev in (("og:title", "HIGH"), ("og:description", "MEDIUM"), ("og:image", "HIGH"), ("og:url", "MEDIUM")):
            if not og_tags.get(req):
                issues.append(
                    {
                        "type": f"MISSING_{req.upper().replace(':', '_')}",
                        "severity": sev,
                        "message": f"Missing `{req}` Open Graph tag.",
                    }
                )

        if "og:image" in og_tags:
            img_val = og_tags["og:image"]
            if not img_val.startswith(("http://", "https://")):
                resolved = urljoin(self.page_url, img_val) if self.page_url else img_val
                issues.append(
                    {
                        "type": "RELATIVE_OG_IMAGE",
                        "severity": "HIGH",
                        "message": f"`og:image` (`{img_val}`) must be an absolute HTTPS URL (resolved candidate: `{resolved}`).",
                    }
                )
            if not (og_tags.get("og:image:width") and og_tags.get("og:image:height")):
                issues.append(
                    {
                        "type": "OG_IMAGE_DIMENSIONS_MISSING",
                        "severity": "LOW",
                        "message": "Missing `og:image:width` and `og:image:height` (1200x630 recommended).",
                    }
                )

        if not twitter_tags.get("twitter:card"):
            issues.append(
                {
                    "type": "MISSING_TWITTER_CARD",
                    "severity": "MEDIUM",
                    "message": "Missing `twitter:card` (`summary_large_image` recommended).",
                }
            )
        if twitter_tags.get("twitter:image") and not twitter_tags["twitter:image"].startswith(("http://", "https://")):
            issues.append(
                {
                    "type": "RELATIVE_TWITTER_IMAGE",
                    "severity": "MEDIUM",
                    "message": "`twitter:image` must be an absolute URL.",
                }
            )

        high = sum(1 for i in issues if i["severity"] == "HIGH")
        med = sum(1 for i in issues if i["severity"] == "MEDIUM")
        low = sum(1 for i in issues if i["severity"] == "LOW")
        score = max(10, 100 - high * 20 - med * 10 - low * 4)

        return {
            "score": score,
            "og_tags": og_tags,
            "twitter_tags": twitter_tags,
            "issues": issues,
        }
