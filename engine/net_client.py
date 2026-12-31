"""
SpiderX OSS — Shared Network, SSRF Guard, HTTP Hop Tracer & RFC-9309 Robots Policy.

Zero external dependencies beyond stdlib + requests. Designed cleanly so every
audit module shares identical SSL, SSRF, header-normalization, multi-hop redirect
tracking, and RFC-9309 robots.txt parsing semantics.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

import requests


def _install_ipv4_first_dual_stack() -> None:
    """Sort AF_INET (IPv4) ahead of AF_INET6 in urllib3 dual-stack connects.

    Prevents Windows/ISP dual-stack IPv6 blackholes from stalling each TLS
    connection for several seconds while still falling back to IPv6 cleanly.
    """
    if os.environ.get("SPIDERX_IPV4_FIRST", "1") == "0":
        return
    try:
        import urllib3.util.connection as _u3_conn

        if getattr(_u3_conn, "_spiderx_ipv4_first_patched", False):
            return
        _orig_create = _u3_conn.create_connection
        _orig_gai_family = _u3_conn.allowed_gai_family

        def _ipv4_first_create_connection(
            address,
            timeout=_u3_conn._DEFAULT_TIMEOUT,
            source_address=None,
            socket_options=None,
        ):
            host, port = address
            host_clean = host.strip("[]") if host.startswith("[") else host
            try:
                host_clean.encode("idna")
            except Exception:
                return _orig_create(
                    address,
                    timeout=timeout,
                    source_address=source_address,
                    socket_options=socket_options,
                )
            family = _orig_gai_family()
            infos = socket.getaddrinfo(host_clean, port, family, socket.SOCK_STREAM)
            ordered = sorted(infos, key=lambda r: 0 if r[0] == socket.AF_INET else 1)
            err = None
            for af, socktype, proto, _canonname, sa in ordered:
                sock = None
                try:
                    sock = socket.socket(af, socktype, proto)
                    _u3_conn._set_socket_options(sock, socket_options)
                    if timeout is not _u3_conn._DEFAULT_TIMEOUT:
                        sock.settimeout(timeout)
                    if source_address:
                        sock.bind(source_address)
                    sock.connect(sa)
                    err = None
                    return sock
                except OSError as exc:
                    err = exc
                    if sock is not None:
                        sock.close()
            if err is not None:
                try:
                    raise err
                finally:
                    err = None
            raise OSError("getaddrinfo returns an empty list")

        _u3_conn.create_connection = _ipv4_first_create_connection
        _u3_conn._spiderx_ipv4_first_patched = True
    except Exception:
        pass


_install_ipv4_first_dual_stack()

DEFAULT_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"
)

BOT_USER_AGENTS: Dict[str, str] = {
    "Chrome": DEFAULT_BROWSER_UA,
    "Googlebot": (
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    ),
    "Googlebot-Mobile": (
        "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Mobile Safari/537.36 "
        "(compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    ),
    "Google-Extended": "Google-Extended",
    "Bingbot": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
        "bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/135.0.0.0 Safari/537.36"
    ),
    "GPTBot": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); "
        "compatible; GPTBot/1.2; +https://openai.com/gptbot"
    ),
    "OAI-SearchBot": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); "
        "compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot"
    ),
    "ChatGPT-User": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); "
        "compatible; ChatGPT-User/1.0; +https://openai.com/bot"
    ),
    "ClaudeBot": "ClaudeBot/1.0; +claudebot@anthropic.com",
    "Claude-User": "Claude-User/1.0; +https://support.anthropic.com",
    "PerplexityBot": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
        "PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)"
    ),
    "Applebot-Extended": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; "
        "+http://www.apple.com/go/applebot)"
    ),
    "CCBot": "CCBot/2.0 (https://commoncrawl.org/faq/)",
    "Bytespider": "Bytespider; spider-feedback@bytedance.com",
}

METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "metadata.azure.internal",
    "100.100.100.200",
}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def is_safe_url(url: str, allow_local: bool = False) -> Tuple[bool, str]:
    """
    Validate target URL against SSRF (OWASP A10 / CWE-918).

    Unconditionally blocks cloud metadata endpoints, link-local ranges,
    multicast, reserved IPs, parser-differential authority tricks, and
    non-HTTP(S) schemes. Loopback / RFC1918 private hosts are permitted only
    when ``allow_local=True``.
    """
    if not url or not isinstance(url, str):
        return False, "Target URL is required."

    candidate = url.strip()
    if any(ch in candidate for ch in ("\x00", "\r", "\n")):
        return False, "Malformed URL: control characters are forbidden."

    try:
        parsed = urlparse(candidate)
    except Exception as exc:
        return False, f"Malformed URL: {exc}"

    if parsed.scheme.lower() not in ("http", "https"):
        return False, "Protocol must be HTTP or HTTPS."

    # Reject userinfo or backslashes in authority to prevent urlparse vs urllib3 differentials
    if parsed.username is not None or parsed.password is not None or "\\" in (parsed.netloc or ""):
        return False, "Security Restriction: Userinfo or backslashes in URL authority are forbidden."

    try:
        from urllib3.util import parse_url as _u3_parse_url

        u3 = _u3_parse_url(candidate)
        u3_host = (u3.host or "").strip("[]").rstrip(".").lower()
    except Exception:
        return False, "Malformed URL authority."

    host = (parsed.hostname or "").strip("[]").rstrip(".").lower()
    if not host or (u3_host and u3_host != host):
        return False, "Security Restriction: Ambiguous or empty hostname."

    if (
        host in METADATA_HOSTS
        or host.endswith(".metadata.google.internal")
        or host == "169.254.169.254"
        or host.endswith(".internal")
    ):
        return False, "Security Restriction: Cloud metadata / internal endpoints are forbidden."

    if not allow_local and (
        host in ("localhost", "localhost.localdomain")
        or host.endswith(".localhost")
        or host.endswith(".local")
    ):
        return False, "Security Restriction: Localhost / local hostname requires --allow-local."

    # Reject non-canonical integer/hex/octal/shorthand IPv4 literals (e.g. 2130706433, 0x7f000001, 127.1)
    if re.match(r"^(?:0x[0-9a-f]+|\d+)$", host) or re.match(r"^\d+(?:\.\d+){1,2}$", host):
        return False, "Security Restriction: Non-canonical numeric host literals are forbidden."

    # Reject raw IP literals immediately when unsafe
    ip_candidates: List[ipaddress._BaseAddress] = []
    try:
        ip_candidates.append(ipaddress.ip_address(host))
    except ValueError:
        # Resolve DNS records to guard against private/metadata aliases (fail closed on DNS error)
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr = info[4][0].split("%")[0]
                try:
                    ip_candidates.append(ipaddress.ip_address(addr))
                except ValueError:
                    continue
        except socket.gaierror:
            return False, "DNS resolution failed for target host."

    for raw_ip in ip_candidates:
        ip = getattr(raw_ip, "ipv4_mapped", None) or raw_ip
        if ip.is_link_local or str(ip) in ("169.254.169.254", "100.100.100.200"):
            return False, "Security Restriction: Link-local / metadata IP is forbidden."
        if ip.is_multicast or ip.is_unspecified:
            return False, "Security Restriction: Reserved/multicast IP is forbidden."
        if ip.is_reserved and not ip.is_loopback:
            return False, "Security Restriction: Reserved/multicast IP is forbidden."
        if not allow_local and (ip.is_loopback or ip.is_private or (ip.version == 4 and ip in _CGNAT_NET)):
            return False, "Security Restriction: Private/loopback/CGNAT address requires --allow-local."

    return True, ""


def normalize_headers(headers: Optional[Any]) -> Dict[str, str]:
    """Return a plain dict with lowercased string keys for consistent lookups."""
    if not headers:
        return {}
    out: Dict[str, str] = {}
    for k, v in dict(headers).items():
        if k is not None:
            out[str(k).strip().lower()] = "" if v is None else str(v).strip()
    return out


def normalize_url(url: str, strip_trailing_slash: bool = False) -> str:
    """Normalize scheme/host case, default ports, IPv6 brackets, and optional trailing slash."""
    if not url or not isinstance(url, str):
        return ""
    raw = url.strip()
    if not raw or any(ch in raw for ch in ("\x00", "\r", "\n")):
        return ""
    # Reject any explicit scheme other than http/https (prevents ftp:// -> https://ftp//...)
    scheme_m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", raw)
    if scheme_m and scheme_m.group(1).lower() not in ("http", "https"):
        return ""
    if not re.match(r"^https?://", raw, re.I):
        if scheme_m:
            return ""
        raw = "https://" + raw.lstrip("/")
    try:
        p = urlparse(raw)
        port = p.port
    except ValueError:
        return ""
    scheme = (p.scheme or "https").lower()
    host = (p.hostname or "").lower()
    if not host:
        return ""
    if ":" in host and not host.startswith("["):
        host_fmt = f"[{host}]"
    else:
        host_fmt = host
    netloc = host_fmt
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host_fmt}:{port}"
    path = p.path or "/"
    if strip_trailing_slash and len(path) > 1:
        path = path.rstrip("/")
    return urlunparse((scheme, netloc, path, "", p.query, ""))


def url_comparison_key(url: str, ignore_www: bool = False) -> str:
    """Normalized key for deduplication / equality checks across www & slash twins."""
    norm = normalize_url(url, strip_trailing_slash=True)
    if not norm:
        return ""
    p = urlparse(norm)
    netloc = p.netloc
    if ignore_www and netloc.startswith("www."):
        netloc = netloc[4:]
    return urlunparse((p.scheme, netloc, p.path or "/", "", p.query, ""))


def extract_origin(url: str) -> str:
    """Return scheme://host[:port] origin without trailing slash."""
    norm = normalize_url(url)
    if not norm:
        return ""
    p = urlparse(norm)
    if p.scheme.lower() not in ("http", "https") or not p.netloc:
        return ""
    return f"{p.scheme}://{p.netloc}"


def bare_domain(host_or_url: str) -> str:
    """Strip scheme/path and a leading ``www.`` safely without stripping prefixes wrongly."""
    raw = (host_or_url or "").strip()
    if "://" in raw:
        raw = urlparse(raw).hostname or ""
    raw = raw.split(":")[0].lower()
    if raw.startswith("www."):
        return raw[4:]
    return raw


@dataclass
class RobotsGroup:
    agents: List[str] = field(default_factory=list)
    allow: List[str] = field(default_factory=list)
    disallow: List[str] = field(default_factory=list)
    crawl_delay: Optional[float] = None


class RobotsPolicy:
    """
    RFC 9309 compliant robots.txt parser supporting stacked User-agent lines,
    Allow/Disallow specificity matching, Sitemap lines, and Content-Signal tags.
    """

    def __init__(
        self,
        groups: Optional[List[RobotsGroup]] = None,
        sitemaps: Optional[List[str]] = None,
        content_signals: Optional[Dict[str, str]] = None,
        raw_text: str = "",
    ):
        self.groups: List[RobotsGroup] = groups or []
        self.sitemaps: List[str] = sitemaps or []
        self.content_signals: Dict[str, str] = content_signals or {}
        self.raw_text = raw_text

    @classmethod
    def parse(cls, text: str) -> "RobotsPolicy":
        groups: List[RobotsGroup] = []
        sitemaps: List[str] = []
        signals: Dict[str, str] = {}
        current: Optional[RobotsGroup] = None
        seen_non_ua_in_group = False

        for raw_line in (text or "").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or ":" not in line:
                if not raw_line.strip():
                    current = None
                    seen_non_ua_in_group = False
                continue
            key, val = line.split(":", 1)
            directive = key.strip().lower()
            value = val.strip()

            if directive == "sitemap":
                if value and value not in sitemaps:
                    sitemaps.append(value)
                continue

            if directive == "content-signal":
                for part in re.split(r"[,;]", value):
                    if "=" in part:
                        sk, sv = part.split("=", 1)
                        signals[sk.strip().lower()] = sv.strip().lower()
                continue

            if directive == "user-agent":
                if current is None or seen_non_ua_in_group:
                    current = RobotsGroup(agents=[value.lower()])
                    groups.append(current)
                    seen_non_ua_in_group = False
                else:
                    if value:
                        current.agents.append(value.lower())
                continue

            if current is None:
                continue

            seen_non_ua_in_group = True
            if directive == "allow":
                current.allow.append(value)
            elif directive == "disallow":
                current.disallow.append(value)
            elif directive == "crawl-delay":
                try:
                    current.crawl_delay = float(value)
                except ValueError:
                    pass

        return cls(groups=groups, sitemaps=sitemaps, content_signals=signals, raw_text=text or "")

    @staticmethod
    def _compile_rule(pattern: str) -> re.Pattern:
        escaped = []
        anchor_end = pattern.endswith("$")
        core = pattern[:-1] if anchor_end else pattern
        for ch in core:
            if ch == "*":
                escaped.append(".*")
            else:
                escaped.append(re.escape(ch))
        expr = "^" + "".join(escaped) + ("$" if anchor_end else "")
        return re.compile(expr)

    def _select_groups(self, user_agent: str) -> Tuple[List[RobotsGroup], str]:
        ua_token = (user_agent or "*").lower().split("/")[0].strip()
        best_len = -1
        matched: List[RobotsGroup] = []
        matched_name = "*"

        # Check specific product tokens first; match substring against full UA too
        ua_full = (user_agent or "*").lower()
        for grp in self.groups:
            for ag in grp.agents:
                if ag == "*":
                    score = 0
                    hit = True
                else:
                    hit = ag in ua_full or ag == ua_token
                    score = len(ag)
                if not hit:
                    continue
                if score > best_len:
                    best_len = score
                    matched = [grp]
                    matched_name = ag
                elif score == best_len:
                    matched.append(grp)
        return matched, matched_name

    def is_allowed(self, user_agent: str, path: str = "/") -> Dict[str, Any]:
        target_path = path if path.startswith("/") else "/" + path
        matched_groups, matched_agent = self._select_groups(user_agent)
        if not matched_groups:
            return {
                "allowed": True,
                "matched_agent": None,
                "matched_rule": None,
                "content_signals": dict(self.content_signals),
            }

        best_allow: Tuple[int, Optional[str]] = (-1, None)
        best_disallow: Tuple[int, Optional[str]] = (-1, None)

        for grp in matched_groups:
            for pat in grp.allow:
                if not pat:
                    continue
                if self._compile_rule(pat).match(target_path):
                    if len(pat) > best_allow[0]:
                        best_allow = (len(pat), f"Allow: {pat}")
            for pat in grp.disallow:
                if not pat:
                    # Empty Disallow: means allow all per RFC 9309
                    continue
                if self._compile_rule(pat).match(target_path):
                    if len(pat) > best_disallow[0]:
                        best_disallow = (len(pat), f"Disallow: {pat}")

        # Longest match wins; RFC 9309 says Allow wins ties
        if best_disallow[0] > best_allow[0]:
            return {
                "allowed": False,
                "matched_agent": matched_agent,
                "matched_rule": best_disallow[1],
                "content_signals": dict(self.content_signals),
            }

        return {
            "allowed": True,
            "matched_agent": matched_agent,
            "matched_rule": best_allow[1],
            "content_signals": dict(self.content_signals),
        }

    def audit_ai_bots(self, bots: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
        target_bots = bots or [
            "Googlebot",
            "Google-Extended",
            "Bingbot",
            "GPTBot",
            "OAI-SearchBot",
            "ChatGPT-User",
            "ClaudeBot",
            "Claude-User",
            "PerplexityBot",
            "Applebot-Extended",
            "CCBot",
            "Bytespider",
        ]
        report: Dict[str, Dict[str, Any]] = {}
        for bot in target_bots:
            res = self.is_allowed(bot, "/")
            report[bot] = {
                "status": "Allowed" if res["allowed"] else "Blocked",
                "allowed": res["allowed"],
                "matched_agent": res["matched_agent"],
                "matched_rule": res["matched_rule"],
            }
        return report


try:
    import brotli as _brotli  # type: ignore
    _HAS_BROTLI = True
except ImportError:
    try:
        import brotlicffi as _brotli  # type: ignore  # noqa: F401
        _HAS_BROTLI = True
    except ImportError:
        _HAS_BROTLI = False


class SmartHttpClient:
    """
    Unified HTTP client enforcing SSRF validation, lowercased headers,
    proper UTF-8 decoding, and transparent hop-by-hop redirect tracing.
    """

    def __init__(self, allow_local: bool = False, timeout: int = 15, user_agent: str = DEFAULT_BROWSER_UA):
        self.allow_local = allow_local
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Accept-Encoding": "gzip, deflate, br" if _HAS_BROTLI else "gzip, deflate",
            }
        )

    def _validate(self, url: str) -> None:
        safe, err = is_safe_url(url, allow_local=self.allow_local)
        if not safe:
            raise ValueError(err)

    def fetch(
        self,
        url: str,
        user_agent: Optional[str] = None,
        timeout: Optional[int] = None,
        follow_redirects: bool = True,
        headers_extra: Optional[Dict[str, str]] = None,
        max_redirects: int = 10,
        max_bytes: int = 12_000_000,
    ) -> Dict[str, Any]:
        start = time.time()
        target = normalize_url(url)
        try:
            if not target:
                raise ValueError("Invalid or unsupported URL.")
            self._validate(target)

            req_headers = dict(self.session.headers)
            if user_agent:
                req_headers["User-Agent"] = user_agent
            if headers_extra:
                req_headers.update(headers_extra)

            req_timeout = timeout or self.timeout
            if isinstance(req_timeout, (int, float)):
                req_timeout = (min(4.0, float(req_timeout)), float(req_timeout))

            # Hop-by-hop redirect tracing with allow_redirects=False so every intermediate
            # Location target is SSRF-validated BEFORE any socket connects.
            current = target
            seen: set[str] = set()
            hops: List[Dict[str, Any]] = []
            resp = None
            for _hop_idx in range(max_redirects + 1):
                self._validate(current)
                if current in seen:
                    raise ValueError(f"Redirect loop detected at {current}")
                seen.add(current)
                resp = self.session.get(
                    current,
                    headers=req_headers,
                    timeout=req_timeout,
                    allow_redirects=False,
                    stream=True,
                )
                location = resp.headers.get("Location", "")
                hops.append(
                    {
                        "url": resp.url,
                        "status_code": resp.status_code,
                        "location": location,
                        "headers": normalize_headers(resp.headers),
                    }
                )
                if follow_redirects and resp.status_code in (301, 302, 303, 307, 308) and location:
                    next_url = normalize_url(urljoin(resp.url or current, location))
                    resp.close()
                    current = next_url
                    continue
                break

            if resp is None:
                raise RuntimeError("No response received.")
            if follow_redirects and len(hops) > max_redirects and hops[-1]["status_code"] in (301, 302, 303, 307, 308):
                resp.close()
                raise ValueError(f"Exceeded max redirects ({max_redirects}).")

            chunks: List[bytes] = []
            total = 0
            truncated = False
            try:
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        keep = max(0, max_bytes - (total - len(chunk)))
                        if keep:
                            chunks.append(chunk[:keep])
                        truncated = True
                        break
                    chunks.append(chunk)
            finally:
                resp.close()

            raw_bytes = b"".join(chunks)
            elapsed = round(time.time() - start, 3)

            # Decode using explicit charset header when present, otherwise UTF-8
            ctype_hdr = normalize_headers(resp.headers).get("content-type", "")
            charset_m = re.search(r"charset=([^\s;\"']+)", ctype_hdr, re.I)
            enc = charset_m.group(1).strip() if charset_m else "utf-8"
            try:
                text = raw_bytes.decode(enc, errors="replace")
            except LookupError:
                text = raw_bytes.decode("utf-8", errors="replace")

            return {
                "ok": True,
                "url": target,
                "final_url": resp.url or current,
                "status_code": resp.status_code,
                "headers": normalize_headers(resp.headers),
                "raw_headers": dict(resp.headers),
                "text": text,
                "content_bytes": len(raw_bytes),
                "truncated": truncated,
                "response_time": elapsed,
                "hops": hops,
                "error": None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "url": target,
                "final_url": target,
                "status_code": 0,
                "headers": {},
                "raw_headers": {},
                "text": "",
                "content_bytes": 0,
                "response_time": round(time.time() - start, 3),
                "hops": [],
                "error": str(exc),
            }

    def trace_hops(
        self,
        start_url: str,
        max_hops: int = 10,
        user_agent: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Trace every HTTP redirect hop explicitly using allow_redirects=False."""
        current = normalize_url(start_url)
        hops: List[Dict[str, Any]] = []
        seen = set()
        req_headers = dict(self.session.headers)
        if user_agent:
            req_headers["User-Agent"] = user_agent

        for hop_index in range(max_hops + 1):
            try:
                self._validate(current)
            except ValueError as exc:
                return {
                    "start_url": start_url,
                    "final_url": current,
                    "hops": hops,
                    "hop_count": max(0, len(hops) - 1),
                    "final_status": 0,
                    "loop_detected": False,
                    "error": str(exc),
                }

            if current in seen:
                return {
                    "start_url": start_url,
                    "final_url": current,
                    "hops": hops,
                    "hop_count": len(hops),
                    "final_status": hops[-1]["status_code"] if hops else 0,
                    "loop_detected": True,
                    "error": f"Redirect loop detected at {current}",
                }
            seen.add(current)

            t0 = time.time()
            try:
                hop_timeout = timeout or self.timeout
                if isinstance(hop_timeout, (int, float)):
                    hop_timeout = (min(4.0, float(hop_timeout)), float(hop_timeout))
                resp = self.session.get(
                    current,
                    headers=req_headers,
                    timeout=hop_timeout,
                    allow_redirects=False,
                    stream=True,
                )
                elapsed = round(time.time() - t0, 3)
                headers_lower = normalize_headers(resp.headers)
                location = resp.headers.get("Location", "")
                status = resp.status_code
                resp.close()
            except Exception as exc:
                return {
                    "start_url": start_url,
                    "final_url": current,
                    "hops": hops,
                    "hop_count": max(0, len(hops) - 1),
                    "final_status": 0,
                    "loop_detected": False,
                    "error": str(exc),
                }

            hops.append(
                {
                    "hop": hop_index,
                    "url": current,
                    "status_code": status,
                    "location": location,
                    "server": headers_lower.get("server", ""),
                    "cf_ray": headers_lower.get("cf-ray", ""),
                    "cf_cache_status": headers_lower.get("cf-cache-status", ""),
                    "x_vercel_id": headers_lower.get("x-vercel-id", ""),
                    "elapsed_s": elapsed,
                }
            )

            if status in (301, 302, 303, 307, 308) and location:
                next_hop = normalize_url(urljoin(current, location))
                if not next_hop:
                    return {
                        "start_url": start_url,
                        "final_url": current,
                        "hops": hops,
                        "hop_count": max(0, len(hops) - 1),
                        "final_status": status,
                        "loop_detected": False,
                        "error": f"Invalid redirect target: {location}",
                    }
                current = next_hop
                continue
            break

        return {
            "start_url": start_url,
            "final_url": hops[-1]["url"] if hops else start_url,
            "hops": hops,
            "hop_count": max(0, len(hops) - 1),
            "final_status": hops[-1]["status_code"] if hops else 0,
            "loop_detected": len(hops) > max_hops,
            "error": None if len(hops) <= max_hops else f"Exceeded {max_hops} hops",
        }
