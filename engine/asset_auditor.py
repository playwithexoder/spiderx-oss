"""
SpiderX OSS — Technical Asset, Web Font, Render-Blocking, Image,
Iframe & Edge Cache Auditor.

Fixes v1 bugs:
  - Case-insensitive HTTP header inspection (`Content-Encoding`, `Cache-Control`, etc.)
  - Inspects inline <style> @font-face / @import + local .woff2 preloads + font-display
  - Recognizes <picture><source type="image/webp|image/avif"> without false-penalizing <img> fallbacks
  - Checks eager vs lazy-loaded offscreen map/video iframes
  - Uniform dict structure even when <head> is absent
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from bs4 import BeautifulSoup
from engine.net_client import normalize_headers


class AssetAuditor:
    """Comprehensive technical audit for Fonts, Scripts, Styles, Images, Iframes & Cache."""

    def __init__(self, html: str, page_url: str = "", response_headers: Optional[Dict[str, str]] = None):
        self.html = html or ""
        self.page_url = page_url
        self.headers = normalize_headers(response_headers)
        self.soup = BeautifulSoup(self.html, "html.parser")

    def audit(self) -> Dict[str, Any]:
        font_issues = self._audit_fonts()
        render_issues = self._audit_render_blocking()
        image_issues = self._audit_image_seo()
        iframe_issues = self._audit_iframes()
        caching_issues = self._audit_caching_and_compression()

        all_issues = (
            font_issues["issues"]
            + render_issues["issues"]
            + image_issues["issues"]
            + iframe_issues["issues"]
            + caching_issues["issues"]
        )

        high = sum(1 for i in all_issues if i.get("severity") == "HIGH")
        med = sum(1 for i in all_issues if i.get("severity") == "MEDIUM")
        low = sum(1 for i in all_issues if i.get("severity") == "LOW")
        penalty = high * 14 + med * 7 + low * 3
        score = max(10, 100 - penalty)

        return {
            "score": score,
            "fonts": font_issues,
            "render_blocking": render_issues,
            "images": image_issues,
            "iframes": iframe_issues,
            "caching": caching_issues,
            "issues_summary": all_issues,
        }

    def _audit_fonts(self) -> Dict[str, Any]:
        issues: List[Dict[str, str]] = []
        links = self.soup.find_all("link")
        styles = self.soup.find_all("style")

        google_fonts: List[str] = []
        font_preloads: List[str] = []
        icon_fonts: List[str] = []
        font_display_missing = False

        for ln in links:
            href = (ln.get("href") or "").strip()
            rel = [r.lower() for r in (ln.get("rel") or [])]
            as_attr = (ln.get("as") or "").lower()

            if "fonts.googleapis.com" in href:
                google_fonts.append(href)
                if "display=swap" not in href and "display=optional" not in href:
                    font_display_missing = True
            if "preload" in rel and (as_attr == "font" or href.lower().endswith((".woff2", ".woff", ".ttf"))):
                font_preloads.append(href)
            if "font-awesome" in href.lower() or "fontawesome" in href.lower() or "material-icons" in href.lower():
                icon_fonts.append(href)

        for st in styles:
            css = st.string or ""
            if "fonts.googleapis.com" in css and "@import" in css:
                google_fonts.append("@import fonts.googleapis.com")
                issues.append(
                    {
                        "type": "FONT_CSS_IMPORT",
                        "severity": "HIGH",
                        "message": "Render-blocking CSS `@import` used for Google Fonts inside `<style>`.",
                        "fix": "Self-host WOFF2 fonts with `<link rel='preload' as='font' type='font/woff2' crossorigin>`.",
                    }
                )
            if "@font-face" in css and "font-display" not in css.lower():
                font_display_missing = True

        if len(google_fonts) > 2:
            issues.append(
                {
                    "type": "FONT_BLOAT",
                    "severity": "MEDIUM",
                    "message": f"{len(google_fonts)} Google Font requests add extra third-party TLS/DNS latency.",
                    "fix": "Self-host WOFF2 font subsets locally or consolidate font families.",
                }
            )
        if font_display_missing:
            issues.append(
                {
                    "type": "FONT_CLS_RISK",
                    "severity": "MEDIUM",
                    "message": "Web font declaration lacks `font-display: swap` or `optional` (FOIT/CLS risk).",
                    "fix": "Add `font-display: swap;` inside @font-face or `?display=swap`.",
                }
            )
        if icon_fonts:
            issues.append(
                {
                    "type": "HEAVY_ICON_FONT",
                    "severity": "LOW",
                    "message": "Legacy monolithic icon font detected (`" + icon_fonts[0][:60] + "`).",
                    "fix": "Replace with inline SVG / Lucide tree-shaken SVGs to trim blocking CSS.",
                }
            )

        return {
            "google_fonts_count": len(google_fonts),
            "font_preloads_count": len(font_preloads),
            "icon_fonts": icon_fonts,
            "issues": issues,
        }

    def _audit_render_blocking(self) -> Dict[str, Any]:
        issues: List[Dict[str, str]] = []
        head = self.soup.find("head")
        if not head:
            return {
                "blocking_scripts": [],
                "blocking_stylesheets": 0,
                "issues": [{"type": "MISSING_HEAD", "severity": "MEDIUM", "message": "Document missing explicit `<head>` element.", "fix": "Ensure HTML includes a valid `<head>`."}],
            }

        blocking_scripts: List[str] = []
        for s in head.find_all("script", src=True):
            if s.get("defer") is None and s.get("async") is None and (s.get("type") or "").lower() != "module":
                blocking_scripts.append(s["src"])

        blocking_styles = [
            ln.get("href", "")
            for ln in head.find_all("link", rel="stylesheet")
            if ln.get("media") in (None, "all", "screen")
        ]

        if blocking_scripts:
            issues.append(
                {
                    "type": "RENDER_BLOCKING_JS",
                    "severity": "HIGH",
                    "message": f"{len(blocking_scripts)} synchronous `<script>` tag(s) in `<head>` block HTML parsing & LCP.",
                    "fix": f"Add `defer` or `async` (e.g., {blocking_scripts[0][:70]}).",
                }
            )
        if len(blocking_styles) > 4:
            issues.append(
                {
                    "type": "CSS_CHAINING_BLOAT",
                    "severity": "MEDIUM",
                    "message": f"{len(blocking_styles)} external render-blocking CSS stylesheets in `<head>`.",
                    "fix": "Bundle stylesheets or inline critical above-the-fold CSS.",
                }
            )

        return {
            "blocking_scripts": blocking_scripts[:10],
            "blocking_stylesheets": len(blocking_styles),
            "issues": issues,
        }

    def _audit_image_seo(self) -> Dict[str, Any]:
        issues: List[Dict[str, str]] = []
        imgs = self.soup.find_all("img")
        missing_alt = 0
        empty_filename_alt = 0
        missing_dims = 0
        legacy_unwrapped = 0
        modern_covered = 0

        for img in imgs:
            alt = img.get("alt")
            if alt is None:
                missing_alt += 1
            elif alt.strip():
                if re.match(r"^(IMG|DSC|Screenshot|image)[-_]?\d+|^https?://|\.(jpg|png|webp)$", alt.strip(), re.I):
                    empty_filename_alt += 1

            # Exempt decorative or zero-CLS full-bleed responsive wrappers only if explicit dims missing globally
            if not (img.get("width") and img.get("height")):
                missing_dims += 1

            src = (img.get("src") or img.get("data-src") or "").split("?")[0].lower()
            if src.endswith((".webp", ".avif", ".svg")):
                modern_covered += 1
            else:
                parent_pic = img.find_parent("picture")
                has_modern_source = False
                if parent_pic:
                    for source in parent_pic.find_all("source"):
                        stype = (source.get("type") or "").lower()
                        sset = (source.get("srcset") or "").lower()
                        if "webp" in stype or "avif" in stype or ".webp" in sset or ".avif" in sset:
                            has_modern_source = True
                            break
                if has_modern_source:
                    modern_covered += 1
                elif src.endswith((".jpg", ".jpeg", ".png", ".bmp", ".gif")):
                    legacy_unwrapped += 1

        total_imgs = len(imgs)
        modern_pct = round((modern_covered / total_imgs) * 100, 1) if total_imgs else 100.0

        if missing_alt > 0:
            issues.append(
                {
                    "type": "MISSING_IMAGE_ALT",
                    "severity": "HIGH",
                    "message": f"{missing_alt} of {total_imgs} image(s) lack an `alt` attribute.",
                    "fix": "Add descriptive `alt` text to content images (or `alt=''` if purely decorative).",
                }
            )
        if empty_filename_alt > 0:
            issues.append(
                {
                    "type": "RAW_FILENAME_ALT",
                    "severity": "MEDIUM",
                    "message": f"{empty_filename_alt} image(s) use raw filenames/URLs inside `alt` text.",
                    "fix": "Replace camera/file names with descriptive natural-language alt copy.",
                }
            )
        if missing_dims > 2:
            issues.append(
                {
                    "type": "IMG_CLS_RISK",
                    "severity": "MEDIUM",
                    "message": f"{missing_dims} image(s) missing explicit `width` and `height` HTML attributes.",
                    "fix": "Include intrinsic `width`/`height` (or CSS `aspect-ratio`) to prevent CLS.",
                }
            )
        if legacy_unwrapped > 0:
            issues.append(
                {
                    "type": "LEGACY_IMAGE_FORMAT",
                    "severity": "MEDIUM",
                    "message": f"{legacy_unwrapped} image(s) serve raw JPG/PNG without `<picture>` WebP/AVIF `<source>`.",
                    "fix": "Convert to WebP/AVIF or wrap inside `<picture><source type='image/webp' ...></picture>`.",
                }
            )

        return {
            "total_images": total_imgs,
            "missing_alt": missing_alt,
            "missing_dimensions": missing_dims,
            "legacy_unwrapped_count": legacy_unwrapped,
            "modern_format_coverage_pct": modern_pct,
            "issues": issues,
        }

    def _audit_iframes(self) -> Dict[str, Any]:
        issues: List[Dict[str, str]] = []
        iframes = self.soup.find_all("iframe")
        eager_maps_or_embeds = []
        for idx, iframe in enumerate(iframes):
            src = (iframe.get("src") or "").strip()
            loading = (iframe.get("loading") or "").lower()
            is_third_party = any(k in src.lower() for k in ("google.com/maps", "youtube.com", "vimeo.com"))
            if loading != "lazy" and (is_third_party or idx > 0):
                eager_maps_or_embeds.append(src[:90])

        if eager_maps_or_embeds:
            issues.append(
                {
                    "type": "EAGER_IFRAME_EMBED",
                    "severity": "MEDIUM",
                    "message": f"{len(eager_maps_or_embeds)} heavy iframe embed(s) lack `loading=\"lazy\"` (`{eager_maps_or_embeds[0]}`).",
                    "fix": "Add `loading=\"lazy\"` (or click-to-load facade) so maps/embeds don't burn initial TBT & bandwidth.",
                }
            )
        return {"total_iframes": len(iframes), "eager_embeds": eager_maps_or_embeds, "issues": issues}

    def _audit_caching_and_compression(self) -> Dict[str, Any]:
        issues: List[Dict[str, str]] = []
        encoding = self.headers.get("content-encoding", "").lower()
        cache = self.headers.get("cache-control", "").lower()

        if self.headers and not any(alg in encoding for alg in ("br", "gzip", "zstd")):
            issues.append(
                {
                    "type": "NO_COMPRESSION",
                    "severity": "HIGH",
                    "message": "Server returned HTML without Brotli (`br`) or GZIP compression.",
                    "fix": "Enable Brotli/GZIP compression at Cloudflare/Vercel/origin.",
                }
            )
        if self.headers and not cache:
            issues.append(
                {
                    "type": "MISSING_CACHE_HEADER",
                    "severity": "LOW",
                    "message": "Response omitted explicit `Cache-Control` policy.",
                    "fix": "Specify explicit browser/CDN revalidation or cache directives.",
                }
            )

        return {
            "compression": encoding or "none",
            "cache_control": cache or "none",
            "cf_cache_status": self.headers.get("cf-cache-status", ""),
            "issues": issues,
        }
