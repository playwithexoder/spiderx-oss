"""SpiderX OSS — Hardened Local Web UI & API Server.

Default bind: ``127.0.0.1:5007`` (override via ``SPIDERX_OSS_HOST`` /
``SPIDERX_OSS_PORT``). Binding to a non-loopback address requires
``SPIDERX_OSS_API_TOKEN`` via ``assert_safe_bind()``.
"""

from __future__ import annotations

import io
import json
import os
import re
import secrets
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, urlsplit

from flask import Flask, Response, jsonify, render_template, request, send_file

from engine.crawl_diff import CrawlDiffEngine
from engine.indexnow import IndexNowClient
from engine.redirect_flattener import RedirectFlattener
from engine.server_security import (
    SlidingWindowRateLimiter,
    assert_safe_bind,
    check_request_auth,
    is_loopback_host,
)
from shared.crawl_logic import (
    build_csv_bytes,
    build_sitemap_xml,
    build_xlsx_bytes,
    crawl_site,
    inspect_single_url,
    run_orphan_scan,
    safe_download_name,
)
from spiderx_version import (
    SPIDERX_OSS_DEFAULT_PORT,
    SPIDERX_OSS_EDITION,
    SPIDERX_OSS_VERSION,
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024  # 8 MB cap

_CRAWL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CRAWL_STORE_DIR = os.path.realpath(
    os.environ.get("SPIDERX_OSS_DATA_DIR") or os.path.join(os.path.expanduser("~"), ".spiderx-oss", "crawls")
)
_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=60, window_s=60.0)


def _ensure_store_dir() -> str:
    os.makedirs(_CRAWL_STORE_DIR, exist_ok=True)
    return _CRAWL_STORE_DIR


def _resolve_crawl_path(crawl_id: str) -> Optional[str]:
    if not crawl_id or not _CRAWL_ID_RE.match(crawl_id):
        return None
    root = os.path.realpath(_ensure_store_dir())
    candidate = os.path.realpath(os.path.join(root, f"{crawl_id}.json"))
    try:
        if os.path.commonpath([root, candidate]) != root:
            return None
    except ValueError:
        return None
    return candidate


def _parse_host_header(host_header: str) -> Optional[tuple[str, Optional[int]]]:
    raw = (host_header or "").strip()
    if not raw or any(ch in raw for ch in ("@", "\\", " ", "\t", "\r", "\n")):
        return None
    try:
        sp = urlsplit(f"//{raw}")
        port = sp.port
    except ValueError:
        return None
    host = (sp.hostname or "").strip("[]").lower()
    if not host:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return host, port


def _allowed_local_host(host_header: str) -> bool:
    parsed = _parse_host_header(host_header)
    if not parsed:
        return False
    host, _port = parsed
    if host in ("127.0.0.1", "localhost", "::1", "testclient"):
        return True
    extra = (os.environ.get("SPIDERX_OSS_ALLOWED_HOST") or "").strip().lower()
    return bool(extra and host == extra)


@app.before_request
def _security_gate():
    if not _allowed_local_host(request.host):
        return jsonify({"ok": False, "error": "Invalid Host header."}), 403

    # Block cross-site state-changing browser requests (CSRF defense)
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        sfs = (request.headers.get("Sec-Fetch-Site") or "").lower()
        if sfs == "cross-site":
            return jsonify({"ok": False, "error": "Cross-site requests are blocked."}), 403
        origin = request.headers.get("Origin")
        if origin is not None:
            o_raw = origin.strip()
            if o_raw.lower() == "null":
                return jsonify({"ok": False, "error": "Null origin requests are blocked."}), 403
            try:
                op = urlparse(o_raw)
                o_port = op.port
            except ValueError:
                return jsonify({"ok": False, "error": "Invalid Origin header."}), 403
            req_hp = _parse_host_header(request.host)
            o_host = (op.hostname or "").strip("[]").lower()
            if not o_host or not req_hp:
                return jsonify({"ok": False, "error": "Origin mismatch."}), 403
            r_host, r_port = req_hp
            eff_o_port = o_port if o_port is not None else (443 if op.scheme.lower() == "https" else 80)
            eff_r_port = r_port if r_port is not None else (443 if request.scheme.lower() == "https" else 80)
            if o_host != r_host or eff_o_port != eff_r_port:
                return jsonify({"ok": False, "error": "Origin mismatch."}), 403

        allowed, _remaining = _RATE_LIMITER.allow(request.remote_addr or "local")
        if not allowed:
            return jsonify({"ok": False, "error": "Rate limit reached. Wait a moment and retry."}), 429

    # Constant-time API token check when configured (e.g. non-loopback bind)
    token = (os.environ.get("SPIDERX_OSS_API_TOKEN") or "").strip()
    if token and request.path.startswith("/api/") and request.path != "/api/health":
        ok_auth, err_auth = check_request_auth(dict(request.headers), token)
        if not ok_auth:
            return jsonify({"ok": False, "error": err_auth}), 401
    return None


@app.after_request
def _security_headers(resp: Response) -> Response:
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    return resp


def _json_body() -> Dict[str, Any]:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


@app.route("/")
def index():
    return render_template("index.html", version=SPIDERX_OSS_VERSION, edition=SPIDERX_OSS_EDITION)


@app.route("/graph")
def graph_view():
    return render_template("graph.html", version=SPIDERX_OSS_VERSION, edition=SPIDERX_OSS_EDITION)


@app.route("/api/health")
def api_health():
    return jsonify(
        {
            "ok": True,
            "product": "SpiderX OSS",
            "version": SPIDERX_OSS_VERSION,
            "edition": SPIDERX_OSS_EDITION,
        }
    )


@app.route("/api/crawl", methods=["POST"])
def api_crawl():
    body = _json_body()
    url = str(body.get("url") or "").strip()
    max_pages = body.get("max_pages", 40)
    respect_robots = bool(body.get("respect_robots", True))
    use_sitemap = bool(body.get("use_sitemap", True))
    try:
        max_pages_i = int(max_pages)
    except (TypeError, ValueError, OverflowError):
        max_pages_i = 40
    res = crawl_site(
        url,
        max_pages=max_pages_i,
        respect_robots=respect_robots,
        use_sitemap=use_sitemap,
        allow_local=False,
    )
    return jsonify(res), (200 if res.get("ok") else 400)


@app.route("/api/check-url", methods=["POST"])
def api_check_url():
    body = _json_body()
    url = str(body.get("url") or "").strip()
    res = inspect_single_url(url, allow_local=False, include_llms=True, include_redirects=True)
    return jsonify(res), (200 if res.get("ok") else 400)


@app.route("/api/redirects", methods=["POST"])
def api_redirects():
    body = _json_body()
    url = str(body.get("url") or "").strip()
    if not url:
        return jsonify({"ok": False, "error": "Enter a URL to trace redirects."}), 400
    res = RedirectFlattener(allow_local=False).trace_chain(url, max_hops=10)
    if res.get("error") and not res.get("hops"):
        return jsonify({"ok": False, **res}), 400
    return jsonify({"ok": True, **res})


@app.route("/api/orphans", methods=["POST"])
def api_orphans():
    body = _json_body()
    url = str(body.get("url") or "").strip()
    raw_crawled = body.get("crawled_urls")
    crawled_urls: Optional[List[str]]
    if isinstance(raw_crawled, list) and len(raw_crawled) > 0:
        crawled_urls = [str(u) for u in raw_crawled[:500]]
    else:
        # None enables OrphanRadar's standalone quick BFS crawl
        crawled_urls = None
    res = run_orphan_scan(url, crawled_urls, allow_local=False)
    return jsonify(res), (200 if res.get("ok") else 400)


@app.route("/api/diff", methods=["POST"])
def api_diff():
    body = _json_body()
    base_data = body.get("base")
    compare_data = body.get("compare")
    if not isinstance(base_data, dict) or not isinstance(compare_data, dict):
        base_id = str(body.get("base_id") or "").strip()
        compare_id = str(body.get("compare_id") or "").strip()
        bp = _resolve_crawl_path(base_id)
        cp = _resolve_crawl_path(compare_id)
        if not bp or not cp or not os.path.isfile(bp) or not os.path.isfile(cp):
            return jsonify({"ok": False, "error": "Select two saved crawls or supply base and compare payloads."}), 400
        try:
            with open(bp, "r", encoding="utf-8") as fh:
                base_data = json.load(fh)
            with open(cp, "r", encoding="utf-8") as fh:
                compare_data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            return jsonify({"ok": False, "error": "Could not read saved crawl JSON."}), 400
        if not isinstance(base_data, dict) or not isinstance(compare_data, dict):
            return jsonify({"ok": False, "error": "Saved crawl files must contain JSON objects."}), 400
    diff = CrawlDiffEngine(base_data, compare_data).compute_diff()
    return jsonify({"ok": True, "diff": diff})


@app.route("/api/indexnow", methods=["POST"])
def api_indexnow():
    body = _json_body()
    host = str(body.get("host") or "").strip()
    urls = body.get("urls") or []
    key = str(body.get("key") or "").strip() or None
    dry_run = bool(body.get("dry_run", True))
    if not host or not isinstance(urls, list) or not urls:
        return jsonify({"ok": False, "error": "Provide a host and at least one URL."}), 400
    # Avoid outbound homepage fetch when generating a dry-run preview
    client = IndexNowClient(host=host, key=key, discover_key=not dry_run)
    res = client.submit_urls([str(u) for u in urls[:100]], dry_run=dry_run, verify_first=True)
    return jsonify(res), (200 if res.get("ok") else 400)


@app.route("/api/crawls")
def api_crawls_list():
    root = _ensure_store_dir()
    items: List[Dict[str, Any]] = []
    for fn in sorted(os.listdir(root), reverse=True):
        if not fn.endswith(".json"):
            continue
        cid = fn[:-5]
        fp = _resolve_crawl_path(cid)
        if not fp or not os.path.isfile(fp):
            continue
        try:
            with open(fp, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            items.append(
                {
                    "id": cid,
                    "name": data.get("name") or cid,
                    "domain": data.get("domain") or "",
                    "saved_at": data.get("saved_at") or int(os.path.getmtime(fp)),
                    "pages_crawled": (data.get("summary") or {}).get("pages_crawled", len(data.get("pages") or [])),
                    "total_issues": (data.get("summary") or {}).get("total_issues", 0),
                }
            )
        except Exception:
            continue
    return jsonify({"ok": True, "crawls": items[:100]})


@app.route("/api/crawls/save", methods=["POST"])
def api_crawls_save():
    body = _json_body()
    crawl = body.get("crawl")
    if not isinstance(crawl, dict) or not crawl.get("pages"):
        return jsonify({"ok": False, "error": "Nothing to save yet. Run a crawl first."}), 400
    root = _ensure_store_dir()
    existing = [f for f in os.listdir(root) if f.endswith(".json")]
    if len(existing) >= 100:
        return jsonify({"ok": False, "error": "Saved crawl limit (100) reached. Delete older crawls first."}), 400
    dom = re.sub(r"[^A-Za-z0-9]+", "-", str(crawl.get("domain") or "site").lower()).strip("-")[:24] or "site"
    cid = f"{dom}-{int(time.time())}-{secrets.token_hex(3)}"
    fp = _resolve_crawl_path(cid)
    if not fp:
        return jsonify({"ok": False, "error": "Could not build a safe filename."}), 400
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(fp, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(crawl, fh, ensure_ascii=False)
    return jsonify({"ok": True, "id": cid, "name": crawl.get("name") or cid})


@app.route("/api/crawls/load")
def api_crawls_load():
    cid = str(request.args.get("id") or "").strip()
    fp = _resolve_crawl_path(cid)
    if not fp or not os.path.isfile(fp):
        return jsonify({"ok": False, "error": "Saved crawl not found."}), 404
    try:
        with open(fp, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return jsonify({"ok": False, "error": "Saved crawl file is unreadable or corrupt."}), 400
    if not isinstance(data, dict):
        return jsonify({"ok": False, "error": "Invalid saved crawl format."}), 400
    return jsonify({"ok": True, "id": cid, "crawl": data})


@app.route("/api/crawls/delete", methods=["POST"])
def api_crawls_delete():
    body = _json_body()
    cid = str(body.get("id") or "").strip()
    if not cid or not _CRAWL_ID_RE.match(cid):
        return jsonify({"ok": False, "error": "Saved crawl not found."}), 404
    raw_candidate = os.path.join(_ensure_store_dir(), f"{cid}.json")
    try:
        st = os.lstat(raw_candidate)
    except FileNotFoundError:
        return jsonify({"ok": False, "error": "Saved crawl not found."}), 404
    import stat as _stat
    if _stat.S_ISLNK(st.st_mode):
        return jsonify({"ok": False, "error": "Refusing to delete symlinked file."}), 400
    os.remove(raw_candidate)
    return jsonify({"ok": True, "deleted": cid})


@app.route("/api/export/csv", methods=["POST"])
def api_export_csv():
    body = _json_body()
    pages = body.get("pages") or []
    domain = str(body.get("domain") or "site")
    if not isinstance(pages, list) or not pages:
        return jsonify({"ok": False, "error": "No pages available to export."}), 400
    payload = build_csv_bytes(pages)
    return send_file(
        io.BytesIO(payload),
        mimetype="text/csv; charset=utf-8",
        as_attachment=True,
        download_name=safe_download_name(domain, "csv"),
    )


@app.route("/api/export/xlsx", methods=["POST"])
def api_export_xlsx():
    body = _json_body()
    pages = body.get("pages") or []
    domain = str(body.get("domain") or "site")
    if not isinstance(pages, list) or not pages:
        return jsonify({"ok": False, "error": "No pages available to export."}), 400
    payload = build_xlsx_bytes(pages, domain=domain)
    return send_file(
        io.BytesIO(payload),
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        as_attachment=True,
        download_name=safe_download_name(domain, "xlsx"),
    )


@app.route("/api/export/sitemap", methods=["POST"])
def api_export_sitemap():
    body = _json_body()
    pages = body.get("pages") or []
    domain = str(body.get("domain") or "site")
    if not isinstance(pages, list) or not pages:
        return jsonify({"ok": False, "error": "No pages available to export."}), 400
    payload = build_sitemap_xml(pages, domain=domain)
    return send_file(
        io.BytesIO(payload),
        mimetype="application/xml; charset=utf-8",
        as_attachment=True,
        download_name=safe_download_name(domain, "xml"),
    )


def main() -> None:
    host = os.environ.get("SPIDERX_OSS_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("SPIDERX_OSS_PORT", str(SPIDERX_OSS_DEFAULT_PORT)))
    token = os.environ.get("SPIDERX_OSS_API_TOKEN", "").strip()
    assert_safe_bind(host, token)
    if not is_loopback_host(host):
        print(f"[SpiderX OSS] Non-loopback bind {host}:{port} protected by API token.")
    print(f"SpiderX OSS v{SPIDERX_OSS_VERSION} ({SPIDERX_OSS_EDITION}) running at http://{host}:{port}")
    app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
