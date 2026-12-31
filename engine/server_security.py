"""
SpiderX OSS — Non-Loopback Server Security Guard (Auth + Rate Limiting).

Activates automatically when `SPIDERX_OSS_API_TOKEN` is configured or when binding beyond loopback.
Keeps local `127.0.0.1` desktop experience friction-free.
"""

from __future__ import annotations

import hmac
import os
import threading
import time
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from collections import defaultdict, deque
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple


def is_loopback_host(host: str) -> bool:
    h = (host or "127.0.0.1").strip().lower().strip("[]")
    return h in ("127.0.0.1", "localhost", "::1")


def assert_safe_bind(host: str, api_token: str) -> None:
    """Refuse to bind a non-loopback interface unless SPIDERX_OSS_API_TOKEN is set."""
    if not is_loopback_host(host) and not (api_token or "").strip():
        raise SystemExit("Refusing to bind non-loopback host without SPIDERX_OSS_API_TOKEN set!")


_SENSITIVE_BASENAMES = frozenset(
    {
        ".env",
            "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials.json",
        "client_secret.json",
    }
)
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore")
_FORBIDDEN_ROOT_SUBSTRINGS = (
    "\\windows\\",
    "/etc/",
    "/proc/",
    "/sys/",
    "/.ssh",
    "\\.ssh",
    "/.aws",
    "\\.aws",
    "/.gemini/config",
    "\\.gemini\\config",
)


def is_sensitive_secret_path(path: str) -> bool:
    """Block reading/writing secrets, private keys, .env*, or .git internals."""
    norm = os.path.normpath(path or "").replace("\\", "/")
    parts = [p.lower() for p in norm.split("/") if p]
    if ".git" in parts:
        return True
    base = parts[-1] if parts else ""
    if base in _SENSITIVE_BASENAMES or base.startswith(".env."):
        return True
    if base.endswith(_SENSITIVE_SUFFIXES) or base.startswith("id_rsa.") or base.startswith("id_ed25519."):
        return True
    return False


def _parse_env_roots(env_name: str) -> List[str]:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        return []
    out: List[str] = []
    for item in raw.split(os.pathsep if os.pathsep in raw else ","):
        cleaned = item.strip()
        if cleaned:
            out.append(os.path.abspath(os.path.realpath(cleaned)))
    return out


def validate_repo_path(
    repo_path: str,
    *,
    is_loopback_client: bool = True,
    is_mcp: bool = False,
    app_root: Optional[str] = None,
) -> Tuple[bool, str, str]:
    """Constrain caller-supplied repo_path to approved workspace roots (CWE-22/RCE guard)."""
    if not repo_path or not isinstance(repo_path, str):
        return False, "", "Repository path is required."
    if "\x00" in repo_path:
        return False, "", "Invalid repository path."
    resolved = os.path.abspath(os.path.realpath(repo_path))
    if not os.path.isdir(resolved):
        return False, "", "Repository directory does not exist."

    low_norm = (resolved + os.sep).lower()
    for bad in _FORBIDDEN_ROOT_SUBSTRINGS:
        if bad in low_norm or bad.replace("/", "\\") in low_norm:
            return False, "", "Security Restriction: System or credential directory cannot be used as repo_path."

    explicit_roots = _parse_env_roots("SPIDERX_ALLOWED_REPO_ROOTS")
    if explicit_roots:
        allowed_roots = explicit_roots
    else:
        base_root = os.path.abspath(os.path.realpath(app_root or os.getcwd()))
        # Fail closed on non-loopback HTTP requests and MCP calls unless explicitly expanded.
        if is_mcp or not is_loopback_client:
            allowed_roots = [base_root]
        else:
            parent_root = os.path.dirname(base_root)
            # Only widen to parent directory when parent isn't a filesystem root (e.g. your workspace folder).
            allowed_roots = [parent_root] if (parent_root and parent_root != os.path.dirname(parent_root)) else [base_root]

    for root in allowed_roots:
        try:
            if os.path.commonpath([root, resolved]) == root:
                return True, resolved, ""
        except ValueError:
            continue
    return (
        False,
        "",
        "Security Restriction: repo_path is outside approved workspace roots (set SPIDERX_ALLOWED_REPO_ROOTS to allow).",
    )


def validate_output_path(
    target_path: str,
    allowed_roots: Iterable[str],
    *,
    allowed_suffixes: Tuple[str, ...] = (),
) -> Tuple[bool, str, str]:
    """Validate a caller-supplied output file/dir resides inside allowed_roots."""
    if not target_path or not isinstance(target_path, str) or "\x00" in target_path:
        return False, "", "Output path is required."
    resolved = os.path.abspath(os.path.realpath(target_path))
    if allowed_suffixes and not resolved.lower().endswith(tuple(s.lower() for s in allowed_suffixes)):
        return False, "", f"Output path must end with one of: {', '.join(allowed_suffixes)}."
    if is_sensitive_secret_path(resolved):
        return False, "", "Security Restriction: Refusing to write to sensitive path."
    for root in allowed_roots:
        real_root = os.path.abspath(os.path.realpath(root))
        try:
            if os.path.commonpath([real_root, resolved]) == real_root:
                return True, resolved, ""
        except ValueError:
            continue
    return False, "", "Security Restriction: Output path is outside the permitted export directory."


def default_export_dir() -> str:
    return os.path.join(os.path.expanduser("~"), ".site-crawler-crawls", "exports")


def server_allows_local_targets(
    client_flag: bool = False,
    *,
    is_mcp: bool = False,
    is_loopback_client: bool = False,
) -> bool:
    """Server-authoritative gate for SSRF allow_local (never trust remote JSON alone)."""
    if not client_flag:
        return False
    env_var = "SPIDERX_MCP_ALLOW_LOCAL" if is_mcp else "SPIDERX_ALLOW_LOCAL_TARGETS"
    if os.environ.get(env_var, "").strip() == "1":
        return True
    # Preserve local developer experience when a loopback caller explicitly opts in
    # and the server itself is NOT explicitly forbidding local targets.
    if not is_mcp and is_loopback_client and os.environ.get("SPIDERX_ALLOW_LOCAL_TARGETS", "").strip() != "0":
        return True
    return False


def safe_parse_xml(raw_data: Any, *, max_bytes: int = 5_000_000) -> ET.Element:
    """Parse XML safely without external deps: caps size and blocks DTD/ENTITY via expat."""
    if isinstance(raw_data, str):
        data = raw_data.encode("utf-8", errors="replace")
    elif isinstance(raw_data, (bytes, bytearray)):
        data = bytes(raw_data)
    else:
        raise ValueError("Unsupported XML payload type.")
    if len(data) > max_bytes:
        raise ValueError(f"XML payload exceeds safety limit ({max_bytes} bytes).")

    # Use expat handlers so UTF-16/UTF-16BE DTD and entity-expansion payloads cannot bypass checks
    guard = expat.ParserCreate()

    def _forbid(*_args: Any) -> None:
        raise ValueError("XML DTD/ENTITY declarations are forbidden (XXE/entity-expansion guard).")

    guard.StartDoctypeDeclHandler = _forbid
    guard.EntityDeclHandler = _forbid
    guard.UnparsedEntityDeclHandler = _forbid
    guard.NotationDeclHandler = _forbid
    guard.Parse(data, True)
    return ET.fromstring(data)  # noqa: S314 — DTD/ENTITY blocked across encodings above


def check_request_auth(headers: Dict[str, Any], required_token: str) -> Tuple[bool, str]:
    """Constant-time bearer / X-API-Key token verification."""
    req = (required_token or "").strip()
    if not req:
        return True, ""
    low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    auth_hdr = low.get("authorization", "").strip()
    provided = ""
    if auth_hdr.lower().startswith("bearer "):
        provided = auth_hdr[7:].strip()
    elif low.get("x-api-key"):
        provided = low["x-api-key"].strip()
    if not provided:
        return False, "Missing Authorization: Bearer <token> or X-API-Key header."
    if not hmac.compare_digest(provided.encode("utf-8"), req.encode("utf-8")):
        return False, "Invalid API token."
    return True, ""


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-IP sliding window rate limiter (zero external Redis needed)."""

    def __init__(self, max_requests: int = 120, window_s: float = 60.0) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_s = max(1.0, float(window_s))
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client_key: str, *, now: float | None = None) -> Tuple[bool, int]:
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self.window_s
        with self._lock:
            # Opportunistically prune expired client keys so memory stays bounded
            if len(self._hits) > 256:
                stale = [k for k, q in self._hits.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    del self._hits[k]
            dq = self._hits[client_key or "anon"]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                return False, 0
            dq.append(ts)
            return True, self.max_requests - len(dq)
