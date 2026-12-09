"""
Local Library Productivity Server (Stdlib ThreadingHTTPServer)
Provides:
- Static serving for the Library Management System & Mobile Scanner (/scan)
- Wireless Scanner SSE + Polling Bridge (/api/scan/push, /api/scan/stream, /api/scan/poll)
- Smart ID Parser API (/api/parse-id)
- Optional ISBN lookup proxy (/api/isbn)
"""

from __future__ import annotations

import argparse
import datetime
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, unquote, urlparse

from .db import LibraryDB
from .name_parser import extract_text_from_image_base64, is_ocr_available, parse_id_text

ROOT_DIR = Path(__file__).resolve().parent.parent

PUBLIC_ENV_ALLOWLIST = (
    "APP_NAME",
    "APP_ENV",
    "API_BASE_URL",
    "STORAGE_MODE",
    "LOAN_PERIOD_DAYS",
    "OVERDUE_FINE_RATE",
    "MAX_CONCURRENT_LOANS",
    "FACULTY_LOAN_DAYS",
    "SCANNER_BRIDGE_URL",
    "PYTHON_API_URL",
    "OPEN_LIBRARY_API_URL",
    "API_TIMEOUT_MS",
    "AUTH_REQUIRED",
    "SCANNER_AUTH_REQUIRED",
    "START_CLEAN_SLATE",
    "SUPABASE_URL",
    "SUPABASE_ANON_KEY",
)

_BAD_PCT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_APPS_SCRIPT_PATH_RE = re.compile(r"^/macros/s/[A-Za-z0-9_-]+/exec$")


class _AppsScriptRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() not in (
            "script.google.com",
            "script.googleusercontent.com",
        ):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _is_apps_script_web_app_url(raw_url: str) -> bool:
    try:
        parsed = urlparse(str(raw_url or "").strip())
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and (parsed.hostname or "").lower() == "script.google.com"
        and parsed.netloc.lower() == "script.google.com"
        and bool(_APPS_SCRIPT_PATH_RE.fullmatch(parsed.path))
        and not parsed.query
        and not parsed.fragment
    )


def _render_qr_png(data: str) -> bytes:
    import qrcode

    image = qrcode.make(data)
    output = io.BytesIO()
    image.save(output, format="PNG")
    return output.getvalue()


def load_dotenv(env_path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not env_path.exists():
        return values
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        val = v.strip().strip('"').strip("'")
        if key and val:
            values[key] = val
    return values


def _is_malformed_url(raw_path: str) -> bool:
    if not raw_path or "\x00" in raw_path:
        return True
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        return True
    if _BAD_PCT_RE.search(raw_path):
        return True
    parsed = urlparse(raw_path)
    decoded = unquote(parsed.path).replace("\\", "/")
    if "\x00" in decoded:
        return True
    if any(seg == ".." for seg in decoded.split("/")):
        return True
    return False


def _is_forbidden_path(raw_path: str, root_dir: Path) -> bool:
    parsed = urlparse(raw_path)
    decoded = unquote(parsed.path).replace("\\", "/")
    norm = decoded.lstrip("/")
    if not norm:
        return False
    segments = [seg for seg in norm.split("/") if seg]
    if any(seg.startswith(".") for seg in segments):
        return True
    lower_norm = norm.lower()
    if lower_norm == "config/env.local.js":
        return True
    first = segments[0].lower() if segments else ""
    if first in ("python", "tests"):
        return True
    if first == "db" and lower_norm not in ("db/seed.js", "db/client.js"):
        return True
    try:
        resolved_root = root_dir.resolve()
        resolved_target = (resolved_root / norm).resolve()
        if resolved_target != resolved_root and resolved_root not in resolved_target.parents:
            return True
    except (OSError, ValueError):
        return True
    return False


class ScanBroker:
    """Thread-safe in-memory scan event queue with condition variable for SSE."""

    def __init__(self, max_events: int = 100) -> None:
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._seq = 0
        self._events: List[Dict[str, Any]] = []
        self._max_events = max_events

    def push(
        self,
        code: str,
        target: str = "auto",
        source: str = "phone",
        cover_url: str = "",
    ) -> Dict[str, Any]:
        with self._cond:
            self._seq += 1
            event = {
                "seq": self._seq,
                "code": str(code).strip(),
                "target": str(target or "auto").strip() or "auto",
                "source": str(source or "phone").strip() or "phone",
                "coverUrl": str(cover_url or "").strip(),
                "ts": time.time(),
            }
            self._events.append(event)
            if len(self._events) > self._max_events:
                self._events = self._events[-self._max_events :]
            self._cond.notify_all()
            return event

    def since(self, seq: int) -> Dict[str, Any]:
        with self._lock:
            events = [e for e in self._events if e["seq"] > seq]
            return {"seq": self._seq, "events": events}

    def wait_for_next(self, last_seq: int, timeout: float = 15.0) -> List[Dict[str, Any]]:
        with self._cond:
            events = [e for e in self._events if e["seq"] > last_seq]
            if events:
                return events
            self._cond.wait(timeout=timeout)
            return [e for e in self._events if e["seq"] > last_seq]


def create_handler(
    root_dir: Path,
    broker: ScanBroker,
    open_library_url: str,
    env_vals: Optional[Dict[str, str]] = None,
    cors_origin: str = "*",
    db: Optional[LibraryDB] = None,
    lan_scan_only: bool = False,
    https_enabled: bool = False,
):
    public_env: Dict[str, str] = {}
    source_env = env_vals or {}
    gmail_apps_script_url = (
        os.environ.get("GMAIL_APPS_SCRIPT_URL") or source_env.get("GMAIL_APPS_SCRIPT_URL", "")
    ).strip()
    gmail_test_allowed_email = (
        os.environ.get("GMAIL_TEST_ALLOWED_EMAIL") or source_env.get("GMAIL_TEST_ALLOWED_EMAIL", "")
    ).strip().lower()
    for key in PUBLIC_ENV_ALLOWLIST:
        val = os.environ.get(key)
        if val is None:
            val = source_env.get(key, "")
        if val:
            public_env[key] = val

    def _is_truthy(val: Optional[str]) -> bool:
        return str(val or "").strip().lower() in ("true", "1", "yes", "on")

    auth_required = _is_truthy(public_env.get("AUTH_REQUIRED")) or _is_truthy(
        public_env.get("SCANNER_AUTH_REQUIRED")
    )
    effective_lan_scan_only = lan_scan_only or _is_truthy(
        os.environ.get("LAN_SCAN_ONLY") or source_env.get("LAN_SCAN_ONLY")
    )
    supabase_url = (public_env.get("SUPABASE_URL") or "").strip().rstrip("/")
    supabase_anon_key = (public_env.get("SUPABASE_ANON_KEY") or "").strip()
    use_supabase_auth = bool(supabase_url and supabase_anon_key)

    supabase_cache_lock = threading.Lock()
    supabase_token_cache: Dict[str, tuple[float, Dict[str, Any]]] = {}
    supabase_cache_ttl = 60.0

    def _evict_supabase_token(token: str) -> None:
        if not token:
            return
        with supabase_cache_lock:
            supabase_token_cache.pop(token, None)

    last_supa_sync = [0.0]

    def _hydrate_from_supabase(token: str) -> bool:
        if not (use_supabase_auth and db and token):
            return False
        headers = {
            "apikey": supabase_anon_key,
            "Authorization": f"Bearer {token}",
        }
        try:
            b_req = urllib.request.Request(f"{supabase_url}/rest/v1/books?select=*", headers=headers, method="GET")
            l_req = urllib.request.Request(f"{supabase_url}/rest/v1/loans?returned_at=is.null&select=*", headers=headers, method="GET")
            with urllib.request.urlopen(b_req, timeout=4.0) as b_resp:
                supa_books = json.loads(b_resp.read().decode("utf-8")) if b_resp.status == 200 else []
            with urllib.request.urlopen(l_req, timeout=4.0) as l_resp:
                supa_loans = json.loads(l_resp.read().decode("utf-8")) if l_resp.status == 200 else []
            if isinstance(supa_books, list) or isinstance(supa_loans, list):
                db.hydrate_from_supabase(
                    supa_books if isinstance(supa_books, list) else [],
                    supa_loans if isinstance(supa_loans, list) else [],
                )
                last_supa_sync[0] = time.monotonic()
                return True
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError):
            return False
        return False

    def _verify_supabase_token(token: str) -> Optional[Dict[str, Any]]:
        if not token or not use_supabase_auth:
            return None
        now = time.monotonic()
        with supabase_cache_lock:
            cached = supabase_token_cache.get(token)
            if cached is not None:
                exp, sess = cached
                if now < exp:
                    return sess
                supabase_token_cache.pop(token, None)

        req = urllib.request.Request(
            f"{supabase_url}/auth/v1/user",
            headers={
                "apikey": supabase_anon_key,
                "Authorization": f"Bearer {token}",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                if resp.status != 200:
                    return None
                user_data = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError):
            return None

        if not isinstance(user_data, dict) or not (user_data.get("id") or user_data.get("email")):
            return None

        sess = {
            "token": token,
            "admin": {
                "id": user_data.get("id", ""),
                "email": user_data.get("email", ""),
                "role": user_data.get("role", "authenticated"),
            },
        }
        with supabase_cache_lock:
            supabase_token_cache[token] = (time.monotonic() + supabase_cache_ttl, sess)
        return sess

    class LibraryRequestHandler(SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(root_dir), **kwargs)

        def _is_loopback_client(self) -> bool:
            ip = (self.client_address[0] if self.client_address else "") or ""
            return ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

        def _is_lan_allowed(self, path: str) -> bool:
            if not effective_lan_scan_only or self._is_loopback_client():
                return True
            if path in (
                "/scan",
                "/scan/return",
                "/scanner.html",
                "/env.js",
                "/aclc-logo.png",
                "/api/health",
                "/api/books",
                "/api/parse-id",
            ):
                return True
            if path in ("/api/scan/push", "/api/scan/lookup", "/api/scan/register-book", "/api/scan/update-book", "/api/scan/link-copy", "/api/scan/borrow", "/api/scan/return", "/api/scan/delete-book"):
                return True
            if (
                path.startswith("/css/")
                or path.startswith("/api/auth/")
                or path.startswith("/api/members/")
                or path.startswith("/api/integrations/")
                or path == "/api/qr"
            ):
                return True
            return False

        def _extract_auth_token(self) -> str:
            auth_hdr = self.headers.get("Authorization") or ""
            if auth_hdr.lower().startswith("bearer "):
                return auth_hdr[7:].strip()
            qs = parse_qs(urlparse(self.path).query)
            q_tok = (qs.get("token") or [""])[0].strip()
            if q_tok:
                return q_tok
            cookie_hdr = self.headers.get("Cookie") or ""
            for part in cookie_hdr.split(";"):
                part = part.strip()
                if part.startswith("aclc_session="):
                    return part.split("=", 1)[1].strip()
            return ""

        def _current_session(self) -> Optional[Dict[str, Any]]:
            token = self._extract_auth_token()
            if not token:
                return None
            if use_supabase_auth:
                return _verify_supabase_token(token)
            if not db:
                return None
            return db.get_session(token)

        def _require_auth(self) -> bool:
            if not auth_required:
                return True
            if self._current_session():
                return True
            self._send_json({"ok": False, "error": "Unauthorized. Admin sign-in required."}, status=401)
            return False

        def handle(self):
            try:
                super().handle()
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                pass

        def log_message(self, format, *args):
            # Keep test output clean
            pass

        def _send_json(
            self,
            payload: Dict[str, Any],
            status: int = 200,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", cors_origin)
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(body)

        def _send_png(self, content: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Access-Control-Allow-Origin", cors_origin)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            if length > 10 * 1024 * 1024:
                raise ValueError("Payload too large")
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_OPTIONS(self) -> None:
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Access-Control-Allow-Origin", cors_origin)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.end_headers()

        def end_headers(self) -> None:
            if getattr(self, "_set_bridge_cookie", False):
                secure_suffix = "; Secure" if https_enabled else ""
                self.send_header("Set-Cookie", f"aclc_bridge=1; Path=/; SameSite=Lax{secure_suffix}")
                self._set_bridge_cookie = False
            super().end_headers()

        def do_GET(self) -> None:
            if _is_malformed_url(self.path):
                return self._send_json({"ok": False, "error": "Bad request"}, status=400)
            if _is_forbidden_path(self.path, root_dir):
                return self._send_json({"ok": False, "error": "Forbidden"}, status=403)

            parsed = urlparse(self.path)
            path = parsed.path
            if not self._is_lan_allowed(path):
                return self._send_json({"ok": False, "error": "Forbidden"}, status=403)

            normalized_path = unquote(path).replace("\\", "/").rstrip("/")
            if normalized_path.rsplit("/", 1)[-1].lower() == (
                "aclc_college_ormoc_city_library_management_system.html"
            ):
                return self._send_json({"ok": False, "error": "Frontend page not found."}, status=404)

            if path == "/env.js":
                payload = f"window.__ENV__ = Object.assign({{}}, window.__ENV__ || {{}}, {json.dumps(public_env)});\n"
                body = payload.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Access-Control-Allow-Origin", cors_origin)
                self.end_headers()
                self.wfile.write(body)
                return

            frontend_pages = {
                "/": "aclc_college_student_portal.html",
                "/aclc_college_student_portal.html": "aclc_college_student_portal.html",
                "/ama_aclc_learning_commons_dashboard.html": "ama_aclc_learning_commons_dashboard.html",
            }
            if path in frontend_pages:
                page_name = frontend_pages[path]
                html_file = root_dir / page_name
                if html_file.exists():
                    html_text = html_file.read_text(encoding="utf-8")
                    html_text = html_text.replace(
                        '<script src="config/env.js" onerror="void 0"></script>',
                        '<script src="/env.js"></script>\n  <script src="config/env.js" onerror="void 0"></script>',
                    )
                    html_text = html_text.replace(
                        '<script src="config/env.local.js" onerror="void 0"></script>',
                        "",
                    )
                    body = html_text.encode("utf-8")
                    self._set_bridge_cookie = True
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                return self._send_json({"ok": False, "error": "Frontend page not found."}, status=404)

            if path in ("/scan", "/scan/return", "/scanner.html"):
                scan_file = root_dir / "scanner.html"
                if scan_file.exists():
                    scan_text = scan_file.read_text(encoding="utf-8")
                    scan_text = scan_text.replace(
                        '<script defer src="./config/env.local.js"></script>',
                        '<script defer src="/env.js"></script>',
                    )
                    body = scan_text.encode("utf-8")
                    self._set_bridge_cookie = True
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._set_bridge_cookie = True
                self.path = "/scanner.html"
                return super().do_GET()

            if path == "/api/health":
                return self._send_json(
                    {
                        "ok": True,
                        "ocr_available": is_ocr_available(),
                        "auth_required": auth_required,
                        "db_ready": db is not None,
                    }
                )

            if path == "/api/auth/me":
                sess = self._current_session()
                if auth_required and not sess:
                    return self._send_json({"ok": False, "authenticated": False, "auth_required": True}, status=401)
                return self._send_json(
                    {
                        "ok": True,
                        "authenticated": bool(sess),
                        "auth_required": auth_required,
                        "admin": sess["admin"] if sess else None,
                    }
                )

            if path == "/api/integrations/gmail/status":
                session = self._current_session()
                session_email = str((session.get("admin") or {}).get("email") or "").strip().lower() if session else ""
                return self._send_json(
                    {
                        "ok": True,
                        "authorized": bool(
                            gmail_test_allowed_email and session_email == gmail_test_allowed_email
                        ),
                    }
                )

            if path == "/api/scan/lookup":
                if not self._require_auth():
                    return
                qs = parse_qs(parsed.query)
                code = str(qs.get("code", [""])[0]).strip()
                if not db:
                    return self._send_json({"ok": True, "status": "new", "code": code})
                fine_rate = float(public_env.get("OVERDUE_FINE_RATE") or 10)
                result = db.lookup_barcode(code, fine_rate=fine_rate)
                if use_supabase_auth and (result.get("status") == "new" or (time.monotonic() - last_supa_sync[0]) > 10.0):
                    if _hydrate_from_supabase(self._extract_auth_token()):
                        result = db.lookup_barcode(code, fine_rate=fine_rate)
                return self._send_json({"ok": True, **result})

            if path == "/api/books":
                if not self._require_auth():
                    return
                books_list = db.list_books() if db else []
                if use_supabase_auth and db and len(books_list) == 0:
                    if _hydrate_from_supabase(self._extract_auth_token()):
                        books_list = db.list_books()
                return self._send_json({"ok": True, "books": books_list})

            if path == "/api/state/sync":
                if not self._require_auth():
                    return
                snap = db.get_sync_snapshot() if db else {"books": [], "members": [], "loans": []}
                return self._send_json({"ok": True, **snap})

            if path == "/api/members/clearance":
                if not self._require_auth():
                    return
                qs = parse_qs(parsed.query)
                q = str(qs.get("query", [""])[0]).strip()
                parsed_id = parse_id_text(q) if q else {}
                lookup_key = (parsed_id.get("student_id") or parsed_id.get("full_name") or q) if parsed_id.get("ok") else q
                fine_rate = float(public_env.get("OVERDUE_FINE_RATE") or 10)
                res = db.check_member_clearance(lookup_key, fine_rate=fine_rate) if db else {"cleared": True, "overdue_loans": [], "unpaid_fines": [], "total_due": 0}
                return self._send_json({"ok": True, "parsed": parsed_id, **res})

            if path == "/api/scan/poll":
                if not self._require_auth():
                    return
                qs = parse_qs(parsed.query)
                try:
                    since = int(qs.get("since", ["0"])[0])
                except ValueError:
                    since = 0
                return self._send_json(broker.since(since))

            if path == "/api/scan/stream":
                if not self._require_auth():
                    return
                qs = parse_qs(parsed.query)
                try:
                    last_seq = int(qs.get("since", ["0"])[0])
                except ValueError:
                    last_seq = 0

                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("Access-Control-Allow-Origin", cors_origin)
                self.end_headers()

                try:
                    self.wfile.write(b": connected\n\n")
                    self.wfile.flush()
                    while True:
                        events = broker.wait_for_next(last_seq, timeout=12.0)
                        if events:
                            for ev in events:
                                last_seq = ev["seq"]
                                data = json.dumps(ev).encode("utf-8")
                                self.wfile.write(b"event: scan\ndata: " + data + b"\n\n")
                            self.wfile.flush()
                        else:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

            if path == "/api/isbn":
                qs = parse_qs(parsed.query)
                code = "".join(ch for ch in (qs.get("code", [""])[0]) if ch.isalnum())
                if not code:
                    return self._send_json({"ok": False, "error": "ISBN is required."}, status=400)
                try:
                    api_url = f"{open_library_url}?bibkeys=ISBN:{code}&format=json&jscmd=data"
                    req = urllib.request.Request(api_url, headers={"User-Agent": "ACLCLibrary/1.0"})
                    with urllib.request.urlopen(req, timeout=4.0) as resp:
                        raw = json.loads(resp.read().decode("utf-8"))
                    entry = raw.get(f"ISBN:{code}")
                    if not entry:
                        return self._send_json({"ok": False, "error": "ISBN not found on Open Library."}, status=404)
                    authors = ", ".join(a.get("name", "") for a in entry.get("authors", []) if a.get("name"))
                    subjects = [s.get("name", "") for s in entry.get("subjects", []) if s.get("name")]
                    cover = entry.get("cover", {}).get("medium") or entry.get("cover", {}).get("small") or ""
                    return self._send_json({
                        "ok": True,
                        "data": {
                            "isbn": code,
                            "title": entry.get("title", ""),
                            "author": authors,
                            "category": subjects[0] if subjects else "General",
                            "coverUrl": cover,
                            "source": "openlibrary",
                        },
                    })
                except (urllib.error.URLError, TimeoutError, ValueError) as exc:
                    return self._send_json({"ok": False, "error": f"Lookup unavailable: {exc}"}, status=502)

            return super().do_GET()

        def do_POST(self) -> None:
            if _is_malformed_url(self.path):
                return self._send_json({"ok": False, "error": "Bad request"}, status=400)
            if _is_forbidden_path(self.path, root_dir):
                return self._send_json({"ok": False, "error": "Forbidden"}, status=403)

            parsed = urlparse(self.path)
            path = parsed.path
            if not self._is_lan_allowed(path):
                return self._send_json({"ok": False, "error": "Forbidden"}, status=403)

            if path == "/api/integrations/gmail/test":
                session = self._current_session()
                if not session:
                    return self._send_json({"ok": False, "error": "Admin sign-in required."}, status=401)
                session_email = str((session.get("admin") or {}).get("email") or "").strip().lower()
                if not gmail_test_allowed_email:
                    return self._send_json(
                        {"ok": False, "error": "GMAIL_TEST_ALLOWED_EMAIL is not configured on the server."},
                        status=503,
                    )
                if session_email != gmail_test_allowed_email:
                    return self._send_json({"ok": False, "error": "Only the configured library admin can send test emails."}, status=403)
                try:
                    self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)

                if not gmail_apps_script_url:
                    return self._send_json(
                        {"ok": False, "error": "GMAIL_APPS_SCRIPT_URL is not configured on the server."},
                        status=503,
                    )
                if not _is_apps_script_web_app_url(gmail_apps_script_url):
                    return self._send_json(
                        {
                            "ok": False,
                            "error": "GMAIL_APPS_SCRIPT_URL must be a Google Apps Script Web App URL ending in /exec.",
                        },
                        status=503,
                    )

                request = urllib.request.Request(
                    gmail_apps_script_url,
                    data=json.dumps({"action": "sendTest"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    opener = urllib.request.build_opener(_AppsScriptRedirectHandler())
                    with opener.open(request, timeout=15.0) as response:
                        result = json.loads(response.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    return self._send_json(
                        {"ok": False, "error": f"Google Apps Script returned HTTP {exc.code}."},
                        status=502,
                    )
                except (urllib.error.URLError, TimeoutError):
                    return self._send_json(
                        {"ok": False, "error": "Could not reach the Google Apps Script Web App."},
                        status=502,
                    )
                except (ValueError, UnicodeDecodeError):
                    return self._send_json(
                        {"ok": False, "error": "Google Apps Script returned an invalid response."},
                        status=502,
                    )

                if not isinstance(result, dict) or not result.get("ok"):
                    error = result.get("error") if isinstance(result, dict) else ""
                    return self._send_json(
                        {"ok": False, "error": str(error or "Google Apps Script could not send the test email.")[:240]},
                        status=502,
                    )
                return self._send_json(
                    {"ok": True, "recipient": str(result.get("recipient") or "")}
                )

            if path == "/api/qr":
                if not self._require_auth():
                    return
                try:
                    body = self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)
                data = str(body.get("data") or "").strip()
                if not data or len(data) > 2048:
                    return self._send_json(
                        {"ok": False, "error": "QR content must be between 1 and 2048 characters."},
                        status=400,
                    )
                try:
                    png = _render_qr_png(data)
                except ImportError:
                    return self._send_json(
                        {"ok": False, "error": "QR generation is unavailable. Install the project requirements."},
                        status=503,
                    )
                return self._send_png(png)

            if path == "/api/auth/login":
                try:
                    body = self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)

                email = str(body.get("email", "")).strip()
                password = str(body.get("password", ""))
                secure_suffix = "; Secure" if https_enabled else ""

                if use_supabase_auth:
                    if not email or not password:
                        return self._send_json({"ok": False, "error": "Email and password are required."}, status=400)
                    req = urllib.request.Request(
                        f"{supabase_url}/auth/v1/token?grant_type=password",
                        data=json.dumps({"email": email, "password": password}).encode("utf-8"),
                        headers={
                            "Content-Type": "application/json",
                            "apikey": supabase_anon_key,
                        },
                        method="POST",
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:
                            supa_data = json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as exc:
                        err_msg = "Invalid admin credentials."
                        try:
                            err_body = json.loads(exc.read().decode("utf-8"))
                            err_msg = (
                                err_body.get("error_description")
                                or err_body.get("msg")
                                or err_body.get("error")
                                or err_msg
                            )
                        except (ValueError, UnicodeDecodeError):
                            pass
                        return self._send_json({"ok": False, "error": err_msg}, status=401)
                    except (urllib.error.URLError, TimeoutError, ValueError):
                        return self._send_json(
                            {"ok": False, "error": "Supabase authentication service unavailable."},
                            status=502,
                        )

                    access_token = str(supa_data.get("access_token") or "").strip()
                    if not access_token:
                        return self._send_json({"ok": False, "error": "Invalid Supabase auth response."}, status=502)

                    user = supa_data.get("user") if isinstance(supa_data.get("user"), dict) else {}
                    admin_info = {
                        "id": user.get("id", ""),
                        "email": user.get("email") or email,
                        "role": user.get("role", "authenticated"),
                    }
                    with supabase_cache_lock:
                        supabase_token_cache[access_token] = (
                            time.monotonic() + supabase_cache_ttl,
                            {"token": access_token, "admin": admin_info},
                        )
                    cookie_val = f"aclc_session={access_token}; Path=/; HttpOnly; SameSite=Lax{secure_suffix}"
                    return self._send_json(
                        {"ok": True, "token": access_token, "admin": admin_info},
                        status=200,
                        extra_headers={"Set-Cookie": cookie_val},
                    )

                if not db:
                    return self._send_json({"ok": False, "error": "Auth database unavailable."}, status=503)

                sess = db.authenticate_admin(email, password)
                if not sess:
                    return self._send_json({"ok": False, "error": "Invalid admin credentials."}, status=401)

                cookie_val = f"aclc_session={sess['token']}; Path=/; HttpOnly; SameSite=Lax{secure_suffix}"
                return self._send_json(
                    {"ok": True, "token": sess["token"], "admin": sess["admin"]},
                    status=200,
                    extra_headers={"Set-Cookie": cookie_val},
                )

            if path == "/api/auth/logout":
                token = self._extract_auth_token()
                if token:
                    if use_supabase_auth:
                        _evict_supabase_token(token)
                    elif db:
                        db.delete_session(token)
                secure_suffix = "; Secure" if https_enabled else ""
                return self._send_json(
                    {"ok": True},
                    status=200,
                    extra_headers={"Set-Cookie": f"aclc_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{secure_suffix}"},
                )

            if path == "/api/parse-id":
                if not self._require_auth():
                    return
                try:
                    body = self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)

                if body.get("image_base64"):
                    result = extract_text_from_image_base64(str(body["image_base64"]))
                    status = 200 if result.get("ok") else 422
                    return self._send_json(result, status=status)

                result = parse_id_text(str(body.get("text", "")))
                result["ocr_available"] = is_ocr_available()
                status = 200 if result.get("ok") else 400
                return self._send_json(result, status=status)

            if path == "/api/state/push":
                if not self._require_auth():
                    return
                if not db:
                    return self._send_json({"ok": False, "error": "Database unavailable"}, status=503)
                try:
                    body = self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)
                action = str(body.get("action") or "").strip()
                res = db.sync_client_mutation(action, body.get("data") or {})
                if action == "clearAll":
                    broker.push(code="*", target="syncClearAll", source="admin")
                return self._send_json(res)

            if path == "/api/scan/register-book":
                if not self._require_auth():
                    return
                if not db:
                    return self._send_json({"ok": False, "error": "Database unavailable"}, status=503)
                try:
                    body = self._read_json_body()
                    book = db.register_book(body)
                except (ValueError, UnicodeDecodeError) as exc:
                    return self._send_json({"ok": False, "error": str(exc)}, status=400)
                broker.push(code=book["isbn"], target="syncAddBook", source="scanner", cover_url=book.get("cover_url", ""))
                return self._send_json({"ok": True, "book": book})

            if path == "/api/scan/update-book":
                if not self._require_auth():
                    return
                if not db:
                    return self._send_json({"ok": False, "error": "Database unavailable"}, status=503)
                try:
                    body = self._read_json_body()
                    updated = db.update_book(str(body.get("id") or body.get("isbn") or ""), body)
                except (ValueError, UnicodeDecodeError) as exc:
                    return self._send_json({"ok": False, "error": str(exc)}, status=400)
                if not updated:
                    return self._send_json({"ok": False, "error": "Barcode not found"}, status=404)
                broker.push(code=updated["isbn"], target="syncAddBook", source="scanner", cover_url=updated.get("cover_url", ""))
                return self._send_json({"ok": True, "book": updated})

            if path == "/api/scan/link-copy":
                if not self._require_auth():
                    return
                if not db:
                    return self._send_json({"ok": False, "error": "Database unavailable"}, status=503)
                try:
                    body = self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)
                res = db.link_copy_barcode(str(body.get("bookId") or ""), str(body.get("barcode") or ""))
                if not res.get("ok"):
                    return self._send_json(res, status=400)
                return self._send_json(res)

            if path == "/api/scan/delete-book":
                if not self._require_auth():
                    return
                if not db:
                    return self._send_json({"ok": False, "error": "Database unavailable"}, status=503)
                try:
                    body = self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)
                deleted = db.delete_book(str(body.get("id") or body.get("isbn") or body.get("code") or ""))
                if not deleted:
                    return self._send_json({"ok": False, "error": "Barcode not found"}, status=404)
                broker.push(code=deleted["isbn"], target="syncDeleteBook", source="scanner")
                return self._send_json({"ok": True, "book": deleted})

            if path == "/api/scan/borrow":
                if not self._require_auth():
                    return
                if not db:
                    return self._send_json({"ok": False, "error": "Database unavailable"}, status=503)
                try:
                    body = self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)
                code = str(body.get("code") or "").strip()
                raw_member = str(body.get("memberInput") or body.get("borrower") or "").strip()
                parsed_id = parse_id_text(raw_member)
                borrower_name = (parsed_id.get("full_name") or raw_member) if parsed_id.get("ok") else raw_member
                student_id = parsed_id.get("student_id", "") if parsed_id.get("ok") else str(body.get("studentId") or "")
                dept = parsed_id.get("department", "BSIT") if parsed_id.get("ok") else str(body.get("dept") or "BSIT")
                if not code or not borrower_name:
                    return self._send_json({"ok": False, "error": "Barcode and Student/Member ID are required"}, status=400)
                loan_days = int(public_env.get("LOAN_PERIOD_DAYS") or 14)
                fine_rate = float(public_env.get("OVERDUE_FINE_RATE") or 10)
                res = db.borrow_by_barcode(
                    code=code,
                    borrower_name=borrower_name,
                    student_id=student_id,
                    dept=dept,
                    loan_days=loan_days,
                    fine_rate=fine_rate,
                    pay_fines=bool(body.get("payFines")),
                )
                if not res.get("ok"):
                    status = 409 if res.get("blocked") else 400
                    return self._send_json(res, status=status)
                broker.push(code=f"{res['book']['isbn']}|{borrower_name}", target="syncBorrow", source="scanner")
                return self._send_json(res)

            if path == "/api/scan/return":
                if not self._require_auth():
                    return
                if not db:
                    return self._send_json({"ok": False, "error": "Database unavailable"}, status=503)
                try:
                    body = self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)
                code = str(body.get("code") or "").strip()
                pay_fine = bool(body.get("payFine"))
                raw_payer = str(body.get("payerId") or "").strip()
                parsed_payer = parse_id_text(raw_payer) if raw_payer else {}
                payer_id = (parsed_payer.get("student_id") or parsed_payer.get("full_name") or raw_payer) if parsed_payer.get("ok") else raw_payer
                tendered = body.get("tendered")
                tendered_val = float(tendered) if tendered not in (None, "") else None
                loan_id = body.get("loanId")
                fine_rate = float(public_env.get("OVERDUE_FINE_RATE") or 10)
                res = db.return_by_barcode(code=code, pay_fine=pay_fine, fine_rate=fine_rate, tendered=tendered_val, payer_id=payer_id, loan_id=loan_id)
                if not res.get("ok"):
                    return self._send_json(res, status=400)
                broker.push(code=code, target="syncReturn", source="scanner")
                return self._send_json(res)

            if path == "/api/members/pay-fines":
                if not self._require_auth():
                    return
                if not db:
                    return self._send_json({"ok": False, "error": "Database unavailable"}, status=503)
                try:
                    body = self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)
                raw_query = str(body.get("query") or body.get("payerId") or "").strip()
                if not raw_query:
                    return self._send_json({"ok": False, "error": "Scan or enter Student/Member ID to pay"}, status=400)
                parsed_q = parse_id_text(raw_query)
                key = (parsed_q.get("student_id") or parsed_q.get("full_name") or raw_query) if parsed_q.get("ok") else raw_query
                tendered = body.get("tendered")
                tendered_val = float(tendered) if tendered not in (None, "") else None
                res = db.pay_member_fines(key, tendered=tendered_val)
                return self._send_json(res, status=200 if res.get("ok") else 400)

            if path == "/api/scan/push":
                if not self._require_auth():
                    return
                try:
                    body = self._read_json_body()
                except (ValueError, UnicodeDecodeError):
                    return self._send_json({"ok": False, "error": "Invalid JSON body."}, status=400)

                code = str(body.get("code", "")).strip()
                if not code:
                    return self._send_json({"ok": False, "error": "Scanned code is required."}, status=400)

                target = str(body.get("target", "auto"))
                source = str(body.get("source", "phone"))
                cover_url = str(body.get("coverUrl", body.get("cover_url", "")) or "")
                event = broker.push(
                    code=code,
                    target=target,
                    source=source,
                    cover_url=cover_url,
                )
                if db:
                    db.record_scan_event(
                        code=event["code"],
                        target=event["target"],
                        source=event["source"],
                        cover_url=event.get("coverUrl", ""),
                        ts=event["ts"],
                    )
                return self._send_json({"ok": True, "event": event})

            return self._send_json({"ok": False, "error": "Not found"}, status=404)

    return LibraryRequestHandler


class LibraryHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128
    allow_reuse_address = True


def detect_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return "127.0.0.1"


def ensure_self_signed_cert(cert_file: Path, key_file: Path, lan_ip: str = "127.0.0.1") -> None:
    if cert_file.exists() and key_file.exists():
        return
    cert_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.parent.mkdir(parents=True, exist_ok=True)

    # 1. Try Python `cryptography` library first
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "ACLC Library Local HTTPS")]
        )
        san_entries: List[x509.GeneralName] = [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]
        if lan_ip and lan_ip != "127.0.0.1":
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(lan_ip)))
            except ValueError:
                pass

        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .sign(key, hashes.SHA256())
        )
        key_file.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return
    except ImportError:
        pass

    # 2. Fallback to OpenSSL CLI
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        san = "DNS:localhost,IP:127.0.0.1"
        if lan_ip and lan_ip != "127.0.0.1":
            san += f",IP:{lan_ip}"
        subprocess.run(
            [
                openssl_bin,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "365",
                "-subj",
                "/CN=ACLC Library Local HTTPS",
                "-addext",
                f"subjectAltName={san}",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return

    raise RuntimeError(
        "HTTPS requires either Python 'cryptography' package or 'openssl' CLI to generate a self-signed certificate."
    )


def create_server(
    host: str = "0.0.0.0",
    port: int = 8765,
    root_dir: Path = ROOT_DIR,
    lan_scan_only: bool = False,
    https_enabled: bool = False,
) -> ThreadingHTTPServer:
    env_vals = load_dotenv(root_dir / ".env")
    open_lib = os.environ.get("OPEN_LIBRARY_API_URL") or env_vals.get(
        "OPEN_LIBRARY_API_URL", "https://openlibrary.org/api/books"
    )
    cors_origin = os.environ.get("CORS_ORIGIN") or env_vals.get("CORS_ORIGIN", "*")
    db_path_str = os.environ.get("DB_PATH") or env_vals.get("DB_PATH") or str(root_dir / "db" / "library.db")
    db = LibraryDB(Path(db_path_str), schema_path=root_dir / "db" / "schema.sql")

    admin_email = os.environ.get("ADMIN_EMAIL") or env_vals.get("ADMIN_EMAIL", "")
    admin_password = os.environ.get("ADMIN_PASSWORD") or env_vals.get("ADMIN_PASSWORD", "")
    if admin_email and admin_password:
        db.ensure_admin(admin_email, admin_password)

    effective_https = https_enabled or (
        str(os.environ.get("HTTPS_ENABLED") or env_vals.get("HTTPS_ENABLED", "")).strip().lower()
        in ("true", "1", "yes", "on")
    )

    broker = ScanBroker()
    handler_cls = create_handler(
        root_dir,
        broker,
        open_lib,
        env_vals=env_vals,
        cors_origin=cors_origin,
        db=db,
        lan_scan_only=lan_scan_only,
        https_enabled=effective_https,
    )
    server = LibraryHTTPServer((host, port), handler_cls)
    server.daemon_threads = True
    server.db = db  # type: ignore[attr-defined]
    server.https_enabled = effective_https  # type: ignore[attr-defined]

    if effective_https:
        cert_str = os.environ.get("SSL_CERT_FILE") or env_vals.get("SSL_CERT_FILE") or str(root_dir / ".certs" / "cert.pem")
        key_str = os.environ.get("SSL_KEY_FILE") or env_vals.get("SSL_KEY_FILE") or str(root_dir / ".certs" / "key.pem")
        cert_file = Path(cert_str)
        key_file = Path(key_str)
        ensure_self_signed_cert(cert_file, key_file, lan_ip=detect_lan_ip())
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)

    return server


def main() -> None:
    env_vals = load_dotenv(ROOT_DIR / ".env")
    default_host = os.environ.get("SERVER_HOST") or env_vals.get("SERVER_HOST", "0.0.0.0")
    default_port = int(os.environ.get("SERVER_PORT") or env_vals.get("SERVER_PORT", "8765"))

    parser = argparse.ArgumentParser(description="ACLC Library Productivity Server")
    parser.add_argument("--host", default=default_host)
    parser.add_argument("--port", type=int, default=default_port)
    parser.add_argument("--lan-scan-only", action="store_true", help="Restrict non-loopback LAN clients to /scan only")
    parser.add_argument("--https", action="store_true", help="Enable HTTPS with auto-generated self-signed certificate")
    args = parser.parse_args()

    srv = create_server(host=args.host, port=args.port, lan_scan_only=args.lan_scan_only, https_enabled=args.https)
    actual_port = srv.server_address[1]
    scheme = "https" if getattr(srv, "https_enabled", False) else "http"
    print(f"ACLC Library Server running at {scheme}://127.0.0.1:{actual_port}")
    print(f"Mobile Scanner URL: {scheme}://127.0.0.1:{actual_port}/scan")
    if args.host in ("0.0.0.0", "::"):
        lan_ip = detect_lan_ip()
        print(f"LAN Mobile Scanner URL: {scheme}://{lan_ip}:{actual_port}/scan")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
