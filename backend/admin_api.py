#!/usr/bin/env python3
"""Web Admin HTTP API, static frontend router, session/CSRF security, and SVG QR generator."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import shutil
import subprocess
import threading
import time
from http import HTTPStatus
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from backend.common import ALL_PROTOCOLS, build_subscription_urls, now_ts, resolve_cache_path
from backend.db import SubscriptionDB
from backend.telemetry import ClashApiClient, TelemetryCollector, extract_slug_from_connection
from backend.vpngate_status import build_vpngate_status

MAX_LOGIN_ATTEMPTS = 5
LOGIN_WINDOW_SEC = 300
LOGIN_LOCKOUT_SEC = 300
SESSION_TTL_SEC = 7 * 86400
MAX_ADMIN_BODY_BYTES = 65536
ALLOWED_ASSETS = {
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}


def merge_user_live_stats(
    user: dict[str, Any],
    daily: dict[str, Any] | None,
    live_snap: dict[str, Any] | None,
) -> dict[str, Any]:
    """Combine persisted SQLite user totals with un-flushed in-memory telemetry."""
    out = dict(user)
    pending = ((live_snap or {}).get("pending") or {}).get(user["slug"]) or {}
    live_slug = ((live_snap or {}).get("by_slug") or {}).get(user["slug"]) or {}
    daily_bucket = daily or {}

    pend_up = int(pending.get("upload_bytes") or 0)
    pend_down = int(pending.get("download_bytes") or 0)
    pend_act = int(pending.get("active_seconds") or 0)
    pend_conns = int(pending.get("connection_count") or 0)

    out["upload_bytes"] = int(user["upload_bytes"]) + pend_up
    out["download_bytes"] = int(user["download_bytes"]) + pend_down
    out["total_bytes"] = out["upload_bytes"] + out["download_bytes"]
    out["active_seconds"] = int(user["active_seconds"]) + pend_act
    out["connection_count"] = int(user["connection_count"]) + pend_conns

    if out.get("first_used_at") is None and pending.get("first_seen_at") is not None:
        out["first_used_at"] = int(pending["first_seen_at"])
        if out.get("start_on_first_use") and out.get("ttl_days") and out.get("expires_at") is None:
            out["expires_at"] = out["first_used_at"] + int(out["ttl_days"]) * 86400

    if pending.get("last_seen_at") is not None:
        out["last_seen_at"] = max(int(out.get("last_seen_at") or 0), int(pending["last_seen_at"]))

    out["today_upload_bytes"] = int(daily_bucket.get("today_upload_bytes") or 0) + pend_up
    out["today_download_bytes"] = int(daily_bucket.get("today_download_bytes") or 0) + pend_down
    out["today_total_bytes"] = out["today_upload_bytes"] + out["today_download_bytes"]
    out["today_active_seconds"] = int(daily_bucket.get("today_active_seconds") or 0) + pend_act
    out["recent_7d_total_bytes"] = int(daily_bucket.get("recent_total_bytes") or 0) + pend_up + pend_down
    out["daily_history"] = list(daily_bucket.get("history") or [])

    out["active_connections"] = int(live_slug.get("active_connections") or 0)
    out["upload_bps"] = int(live_slug.get("upload_bps") or 0)
    out["download_bps"] = int(live_slug.get("download_bps") or 0)
    out["online"] = out["active_connections"] > 0
    return out


class LoginRateLimiter:
    """In-memory per-client-IP window lockout against password brute forcing."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}

    def check_blocked(self, client_ip: str) -> int:
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(client_ip, 0.0)
            return int(until - now) + 1 if until > now else 0

    def record_failure(self, client_ip: str) -> int:
        now = time.monotonic()
        with self._lock:
            arr = [ts for ts in self._failures.get(client_ip, []) if now - ts <= LOGIN_WINDOW_SEC]
            arr.append(now)
            self._failures[client_ip] = arr
            if len(arr) >= MAX_LOGIN_ATTEMPTS:
                self._locked_until[client_ip] = now + LOGIN_LOCKOUT_SEC
                self._failures[client_ip] = []
                return LOGIN_LOCKOUT_SEC
            return 0

    def record_success(self, client_ip: str) -> None:
        with self._lock:
            self._failures.pop(client_ip, None)
            self._locked_until.pop(client_ip, None)


def _sign_session(secret: str, sid: str, exp_ts: int) -> str:
    msg = f"{exp_ts}.{sid}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"{exp_ts}.{sid}.{sig}"


def _derive_csrf(secret: str, sid: str) -> str:
    return hmac.new(secret.encode("utf-8"), f"csrf:{sid}".encode("ascii"), hashlib.sha256).hexdigest()


def verify_session_token(secret: str, token: str | None) -> tuple[str, str] | None:
    """Validate HMAC-signed session cookie and return `(session_id, expected_csrf)` if active."""
    if not token:
        return None
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    exp_s, sid, sig = parts
    if not exp_s.isdigit() or not sid or now_ts() >= int(exp_s):
        return None
    expected_sig = hmac.new(secret.encode("utf-8"), f"{int(exp_s)}.{sid}".encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    return sid, _derive_csrf(secret, sid)


def parse_cookies(header_val: str | None) -> dict[str, str]:
    cookies: dict[str, str] = {}
    if not header_val:
        return cookies
    for item in header_val.split(";"):
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        cookies[k.strip()] = v.strip()
    return cookies


def render_qr_svg(url: str) -> bytes:
    """Render an offline standalone SVG QR code via system `qrencode`."""
    qrencode_bin = shutil.which("qrencode") or "/usr/bin/qrencode"
    proc = subprocess.run(
        [qrencode_bin, "-t", "SVG", "-m", "2", "-o", "-"],
        input=url.encode("utf-8"),
        capture_output=True,
        timeout=5,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace").strip() or "qrencode failed")
    return proc.stdout


class AdminRouter:
    """Handles /admin/ frontend static files and /admin/api/* JSON management requests."""

    def __init__(
        self,
        *,
        db: SubscriptionDB,
        meta_loader: Callable[[], dict[str, Any]],
        meta_path: Path,
        telemetry: TelemetryCollector | None,
        clash: ClashApiClient,
        sync_fn: Callable[[], dict[str, Any]],
        frontend_dir: Path,
    ) -> None:
        self.db = db
        self.meta_loader = meta_loader
        self.meta_path = meta_path
        self.telemetry = telemetry
        self.clash = clash
        self.sync_fn = sync_fn
        self.frontend_dir = Path(frontend_dir)
        self.limiter = LoginRateLimiter()

    def _client_ip(self, handler: Any) -> str:
        x_real = str(handler.headers.get("X-Real-IP") or "").strip()
        if x_real:
            return x_real
        return str(handler.client_address[0] if handler.client_address else "unknown")

    def _is_https(self, handler: Any) -> bool:
        return str(handler.headers.get("X-Forwarded-Proto") or "").strip().lower() == "https"

    def _admin_prefix(self, meta: dict[str, Any]) -> str:
        raw = "/" + str(meta.get("admin_path") or "/admin").strip("/")
        return raw if raw != "/" else "/admin"

    def _send_bytes(
        self,
        handler: Any,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("X-Frame-Options", "DENY")
        handler.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra_headers or []):
            handler.send_header(k, v)
        handler.end_headers()
        if handler.command != "HEAD":
            handler.wfile.write(body)

    def _send_json(
        self,
        handler: Any,
        status: int,
        payload: dict[str, Any],
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(handler, status, body, "application/json; charset=utf-8", extra_headers)

    def _read_json_body(self, handler: Any) -> dict[str, Any]:
        raw_len = handler.headers.get("Content-Length") or "0"
        if not raw_len.isdigit():
            raise ValueError("Invalid Content-Length")
        length = int(raw_len)
        if length == 0:
            return {}
        if length > MAX_ADMIN_BODY_BYTES:
            raise ValueError("Request body too large")
        raw = handler.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON object expected")
        return data

    def _require_auth(self, handler: Any, require_csrf: bool = False) -> tuple[str, str] | None:
        secret = self.db.ensure_session_secret()
        cookies = parse_cookies(handler.headers.get("Cookie"))
        parsed = verify_session_token(secret, cookies.get("sb_admin"))
        if not parsed:
            self._send_json(handler, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Authentication required"})
            return None
        sid, expected_csrf = parsed
        if require_csrf:
            sent_csrf = str(handler.headers.get("X-CSRF-Token") or "").strip()
            if not sent_csrf or not hmac.compare_digest(sent_csrf, expected_csrf):
                self._send_json(handler, HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid CSRF token"})
                return None
        return sid, expected_csrf

    def matches(self, path: str, meta: dict[str, Any]) -> bool:
        prefix = self._admin_prefix(meta)
        return path == prefix or path.startswith(prefix + "/")

    def handle(self, handler: Any, method: str) -> bool:
        """Process /admin UI assets and /admin/api/* routes."""
        meta = self.meta_loader()
        prefix = self._admin_prefix(meta)
        parsed_url = urlsplit(handler.path)
        path = parsed_url.path
        if not self.matches(path, meta):
            return False

        if path == prefix:
            handler.send_response(HTTPStatus.FOUND)
            handler.send_header("Location", prefix + "/")
            handler.send_header("Content-Length", "0")
            handler.send_header("Cache-Control", "no-store")
            handler.end_headers()
            return True

        rel = path[len(prefix):]
        if rel in ("/", "/index.html"):
            if method not in ("GET", "HEAD"):
                self._send_json(handler, HTTPStatus.METHOD_NOT_ALLOWED, {"ok": False, "error": "Method not allowed"})
                return True
            html = (self.frontend_dir / "index.html").read_text(encoding="utf-8")
            html = html.replace("__ADMIN_BASE__", prefix)
            self._send_bytes(handler, HTTPStatus.OK, html.encode("utf-8"), "text/html; charset=utf-8")
            return True

        if rel.startswith("/assets/"):
            if method not in ("GET", "HEAD"):
                self._send_json(handler, HTTPStatus.METHOD_NOT_ALLOWED, {"ok": False, "error": "Method not allowed"})
                return True
            asset_name = rel[len("/assets/"):]
            ctype = ALLOWED_ASSETS.get(asset_name)
            if not ctype:
                self._send_json(handler, HTTPStatus.NOT_FOUND, {"ok": False, "error": "Asset not found"})
                return True
            target = (self.frontend_dir / asset_name).resolve()
            if target.parent != self.frontend_dir.resolve() or not target.is_file():
                self._send_json(handler, HTTPStatus.NOT_FOUND, {"ok": False, "error": "Asset not found"})
                return True
            self._send_bytes(handler, HTTPStatus.OK, target.read_bytes(), ctype)
            return True

        if not rel.startswith("/api/"):
            self._send_json(handler, HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})
            return True

        api_path = rel[len("/api"):]
        query = parse_qs(parsed_url.query)
        try:
            return self._dispatch_api(handler, method, api_path, query, meta, prefix)
        except ValueError as exc:
            self._send_json(handler, HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return True
        except KeyError as exc:
            self._send_json(handler, HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
            return True
        except Exception as exc:
            self._send_json(handler, HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
            return True

    def _cookie_header(self, prefix: str, token: str, max_age: int, https: bool) -> str:
        attrs = [
            f"sb_admin={token}",
            f"Path={prefix}",
            "HttpOnly",
            "SameSite=Strict",
            f"Max-Age={max_age}",
        ]
        if https:
            attrs.append("Secure")
        return "; ".join(attrs)

    def _dispatch_api(
        self,
        handler: Any,
        method: str,
        api_path: str,
        query: dict[str, list[str]],
        meta: dict[str, Any],
        prefix: str,
    ) -> bool:
        if api_path == "/login" and method == "POST":
            client_ip = self._client_ip(handler)
            blocked = self.limiter.check_blocked(client_ip)
            if blocked > 0:
                self._send_json(
                    handler,
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"ok": False, "error": f"Too many failed attempts; retry in {blocked}s"},
                    extra_headers=[("Retry-After", str(blocked))],
                )
                return True

            body = self._read_json_body(handler)
            password = str(body.get("password") or "")
            if not self.db.verify_admin_password(password):
                lock_sec = self.limiter.record_failure(client_ip)
                msg = f"Invalid password; locked for {lock_sec}s" if lock_sec > 0 else "Invalid password"
                self._send_json(handler, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": msg})
                return True

            self.limiter.record_success(client_ip)
            secret = self.db.ensure_session_secret()
            sid = secrets.token_hex(16)
            token = _sign_session(secret, sid, now_ts() + SESSION_TTL_SEC)
            csrf = _derive_csrf(secret, sid)
            cookie = self._cookie_header(prefix, token, SESSION_TTL_SEC, self._is_https(handler))
            self._send_json(
                handler,
                HTTPStatus.OK,
                {"ok": True, "csrf_token": csrf},
                extra_headers=[("Set-Cookie", cookie)],
            )
            return True

        if api_path == "/logout" and method == "POST":
            cookie = self._cookie_header(prefix, "", 0, self._is_https(handler))
            self._send_json(handler, HTTPStatus.OK, {"ok": True}, extra_headers=[("Set-Cookie", cookie)])
            return True

        if api_path == "/me" and method == "GET":
            auth = self._require_auth(handler, require_csrf=False)
            if not auth:
                return True
            self._send_json(handler, HTTPStatus.OK, {"ok": True, "authenticated": True, "csrf_token": auth[1]})
            return True

        is_mutating = method in ("POST", "PATCH", "PUT", "DELETE")
        auth = self._require_auth(handler, require_csrf=is_mutating)
        if not auth:
            return True

        if api_path == "/overview" and method in ("GET", "HEAD"):
            users = self.db.list_users(include_owner=True)
            daily_map = self.db.get_daily_usage_map(days=7)
            live_snap = self.telemetry.get_live_snapshot() if self.telemetry else None

            enriched: list[dict[str, Any]] = []
            owner_summary = {
                "upload_bytes": 0,
                "download_bytes": 0,
                "total_bytes": 0,
                "today_total_bytes": 0,
                "active_seconds": 0,
                "active_connections": 0,
            }
            friends_summary = {
                "count": 0,
                "active_count": 0,
                "online_count": 0,
                "upload_bytes": 0,
                "download_bytes": 0,
                "today_total_bytes": 0,
                "active_seconds": 0,
                "active_connections": 0,
            }

            for u in users:
                item = merge_user_live_stats(u, daily_map.get(int(u["id"])), live_snap)
                item["urls"] = build_subscription_urls(meta, u["sub_token"])
                enriched.append(item)
                if item["role"] == "owner":
                    owner_summary = {
                        "upload_bytes": item["upload_bytes"],
                        "download_bytes": item["download_bytes"],
                        "total_bytes": item["total_bytes"],
                        "today_total_bytes": item["today_total_bytes"],
                        "active_seconds": item["active_seconds"],
                        "active_connections": item["active_connections"],
                    }
                else:
                    friends_summary["count"] += 1
                    if item["status"] == "active":
                        friends_summary["active_count"] += 1
                    if item["online"]:
                        friends_summary["online_count"] += 1
                    friends_summary["upload_bytes"] += item["upload_bytes"]
                    friends_summary["download_bytes"] += item["download_bytes"]
                    friends_summary["today_total_bytes"] += item["today_total_bytes"]
                    friends_summary["active_seconds"] += item["active_seconds"]
                    friends_summary["active_connections"] += item["active_connections"]

            friends_summary["total_bytes"] = friends_summary["upload_bytes"] + friends_summary["download_bytes"]

            cf_info: dict[str, Any] = {"updated_at": None, "counts": {}}
            cf_cache_path = resolve_cache_path(meta, self.meta_path)
            if cf_cache_path.exists():
                try:
                    cf_data = json.loads(cf_cache_path.read_text(encoding="utf-8"))
                    cf_info = {
                        "updated_at": cf_data.get("updated_at"),
                        "source": cf_data.get("source"),
                        "counts": {k: len(v) for k, v in (cf_data.get("lines") or {}).items()},
                    }
                except Exception:
                    pass

            self._send_json(
                handler,
                HTTPStatus.OK,
                {
                    "ok": True,
                    "now": now_ts(),
                    "profile_name": meta.get("profile_name", "Oracle-JP"),
                    "all_protocols": list(ALL_PROTOCOLS),
                    "global": (live_snap or {}).get("global") or {},
                    "owner_summary": owner_summary,
                    "friends_summary": friends_summary,
                    "cf_cache": cf_info,
                    "users": enriched,
                    "audit_logs": self.db.list_audit_logs(limit=30),
                },
            )
            return True

        if api_path == "/connections" and method == "GET":
            snap = self.clash.get_connections()
            users_by_slug = {u["slug"]: u for u in self.db.list_users(include_owner=True)}
            items = []
            for conn in snap.get("connections") or []:
                slug = extract_slug_from_connection(conn)
                u = users_by_slug.get(slug or "")
                md = conn.get("metadata") or {}
                items.append({
                    "id": conn.get("id"),
                    "user_id": u["id"] if u else None,
                    "display_name": u["display_name"] if u else (slug or "unknown"),
                    "slug": slug,
                    "inbound": md.get("type"),
                    "network": md.get("network"),
                    "host": md.get("host") or md.get("destinationIP"),
                    "port": md.get("destinationPort"),
                    "upload": conn.get("upload", 0),
                    "download": conn.get("download", 0),
                    "start": conn.get("start"),
                })
            self._send_json(handler, HTTPStatus.OK, {"ok": True, "connections": items})
            return True

        if api_path == "/vpngate/status" and method == "GET":
            self._send_json(handler, HTTPStatus.OK, {"ok": True, "vpngate": build_vpngate_status(meta)})
            return True

        if api_path == "/password" and method == "POST":
            body = self._read_json_body(handler)
            cur_pw = str(body.get("current_password") or "")
            new_pw = str(body.get("new_password") or "")
            if not self.db.verify_admin_password(cur_pw):
                self._send_json(handler, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Current password is incorrect"})
                return True
            self.db.set_admin_password(new_pw, actor="web")
            secret = self.db.ensure_session_secret()
            sid = secrets.token_hex(16)
            token = _sign_session(secret, sid, now_ts() + SESSION_TTL_SEC)
            csrf = _derive_csrf(secret, sid)
            cookie = self._cookie_header(prefix, token, SESSION_TTL_SEC, self._is_https(handler))
            self._send_json(
                handler,
                HTTPStatus.OK,
                {"ok": True, "csrf_token": csrf},
                extra_headers=[("Set-Cookie", cookie)],
            )
            return True

        if api_path == "/users" and method == "POST":
            body = self._read_json_body(handler)
            ttl_days_raw = body.get("ttl_days")
            ttl_days = int(ttl_days_raw) if ttl_days_raw not in (None, "", 0, "0") else None
            expires_at_raw = body.get("expires_at")
            expires_at = int(expires_at_raw) if expires_at_raw not in (None, "") else None
            limit_gb = float(body.get("traffic_limit_gb") or 0)
            limit_bytes = int(limit_gb * (1024 ** 3)) if limit_gb > 0 else 0
            user = self.db.create_friend(
                display_name=str(body.get("display_name") or ""),
                ttl_days=ttl_days,
                expires_at=expires_at,
                start_on_first_use=bool(body.get("start_on_first_use", False)),
                traffic_limit_bytes=limit_bytes,
                allowed_protocols=body.get("allowed_protocols"),
                note=str(body.get("note") or ""),
                actor="web",
            )
            sync_res = self.sync_fn()
            user["urls"] = build_subscription_urls(meta, user["sub_token"])
            self._send_json(handler, HTTPStatus.CREATED, {"ok": True, "user": user, "sync": sync_res})
            return True

        parts = [p for p in api_path.split("/") if p]
        if len(parts) >= 2 and parts[0] == "users" and parts[1].isdigit():
            uid = int(parts[1])
            action = parts[2] if len(parts) == 3 else ""

            if len(parts) == 2 and method == "PATCH":
                body = self._read_json_body(handler)
                kwargs: dict[str, Any] = {"actor": "web"}
                if "display_name" in body:
                    kwargs["display_name"] = str(body["display_name"])
                if "allowed_protocols" in body:
                    kwargs["allowed_protocols"] = body["allowed_protocols"]
                if "note" in body:
                    kwargs["note"] = str(body["note"])
                if "traffic_limit_gb" in body:
                    gb = float(body["traffic_limit_gb"] or 0)
                    kwargs["traffic_limit_bytes"] = int(gb * (1024 ** 3)) if gb > 0 else 0
                if body.get("never_expire"):
                    kwargs["expires_at"] = None
                    kwargs["ttl_days"] = None
                    kwargs["start_on_first_use"] = False
                else:
                    if "ttl_days" in body:
                        raw_ttl = body["ttl_days"]
                        kwargs["ttl_days"] = int(raw_ttl) if raw_ttl not in (None, "", 0, "0") else None
                    if "start_on_first_use" in body:
                        kwargs["start_on_first_use"] = bool(body["start_on_first_use"])
                    if "expires_at" in body:
                        raw_exp = body["expires_at"]
                        kwargs["expires_at"] = int(raw_exp) if raw_exp not in (None, "") else None
                    elif "ttl_days" in kwargs and kwargs["ttl_days"] is not None and not kwargs.get("start_on_first_use"):
                        kwargs["expires_at"] = now_ts() + int(kwargs["ttl_days"]) * 86400

                if not self.db.get_user_by_id(uid):
                    raise KeyError(f"User {uid} not found")
                updated = self.db.update_user(uid, **kwargs)
                sync_res = self.sync_fn()
                if "allowed_protocols" in body:
                    self.clash.kick_user_connections(updated["slug"])
                updated["urls"] = build_subscription_urls(meta, updated["sub_token"])
                self._send_json(handler, HTTPStatus.OK, {"ok": True, "user": updated, "sync": sync_res})
                return True

            if len(parts) == 2 and method == "DELETE":
                if self.telemetry:
                    self.telemetry.flush_now()
                target = self.db.get_user_by_id(uid)
                if not target:
                    raise KeyError(f"User {uid} not found")
                kicked = self.clash.kick_user_connections(target["slug"])
                deleted = self.db.delete_user(uid, actor="web")
                if self.telemetry:
                    self.telemetry.reset_tracking_for_slug(deleted["slug"])
                sync_res = self.sync_fn()
                self._send_json(handler, HTTPStatus.OK, {"ok": True, "deleted": deleted, "kicked": kicked, "sync": sync_res})
                return True

            if action == "qr.svg" and method in ("GET", "HEAD"):
                user = self.db.get_user_by_id(uid)
                if not user:
                    raise KeyError(f"User {uid} not found")
                urls = build_subscription_urls(meta, user["sub_token"])
                variant = (query.get("variant") or ["default"])[0].strip()
                svg = render_qr_svg(urls.get(variant, urls["default"]))
                self._send_bytes(handler, HTTPStatus.OK, svg, "image/svg+xml; charset=utf-8")
                return True

            if action == "disable" and method == "POST":
                if self.telemetry:
                    self.telemetry.flush_now()
                updated = self.db.set_status(uid, "disabled", actor="web", detail="Disabled via Web UI")
                kicked = self.clash.kick_user_connections(updated["slug"])
                sync_res = self.sync_fn()
                updated["urls"] = build_subscription_urls(meta, updated["sub_token"])
                self._send_json(handler, HTTPStatus.OK, {"ok": True, "user": updated, "kicked": kicked, "sync": sync_res})
                return True

            if action == "enable" and method == "POST":
                body = self._read_json_body(handler)
                user = self.db.get_user_by_id(uid)
                if not user:
                    raise KeyError(f"User {uid} not found")
                extend_days = int(body.get("extend_days") or 0)
                if extend_days > 0:
                    user = self.db.update_user(
                        uid,
                        expires_at=now_ts() + extend_days * 86400,
                        ttl_days=extend_days,
                        start_on_first_use=False,
                        actor="web",
                    )
                elif user.get("expires_at") is not None and int(user["expires_at"]) <= now_ts():
                    raise ValueError("Account expired; specify extend_days or clear expiration before enabling")
                limit = int(user.get("traffic_limit_bytes") or 0)
                if limit > 0 and int(user["total_bytes"]) >= limit and not body.get("ignore_quota"):
                    raise ValueError("Traffic quota exceeded; reset usage or raise limit first")
                updated = self.db.set_status(uid, "active", actor="web", detail="Enabled via Web UI")
                sync_res = self.sync_fn()
                updated["urls"] = build_subscription_urls(meta, updated["sub_token"])
                self._send_json(handler, HTTPStatus.OK, {"ok": True, "user": updated, "sync": sync_res})
                return True

            if action == "kick" and method == "POST":
                user = self.db.get_user_by_id(uid)
                if not user:
                    raise KeyError(f"User {uid} not found")
                kicked = self.clash.kick_user_connections(user["slug"])
                self._send_json(handler, HTTPStatus.OK, {"ok": True, "kicked": kicked})
                return True

            if action == "rotate" and method == "POST":
                body = self._read_json_body(handler)
                token_only = bool(body.get("token_only", False))
                if self.telemetry:
                    self.telemetry.flush_now()
                updated = self.db.rotate_credentials(uid, token_only=token_only, actor="web")
                kicked = 0
                sync_res: dict[str, Any] = {"ok": True, "changed": False}
                if not token_only:
                    kicked = self.clash.kick_user_connections(updated["slug"])
                    sync_res = self.sync_fn()
                updated["urls"] = build_subscription_urls(meta, updated["sub_token"])
                self._send_json(handler, HTTPStatus.OK, {"ok": True, "user": updated, "kicked": kicked, "sync": sync_res})
                return True

            if action == "reset-usage" and method == "POST":
                user = self.db.get_user_by_id(uid)
                if not user:
                    raise KeyError(f"User {uid} not found")
                if self.telemetry:
                    self.telemetry.flush_now()
                    self.telemetry.reset_tracking_for_slug(user["slug"])
                updated = self.db.reset_usage(uid, actor="web")
                sync_res = self.sync_fn()
                updated["urls"] = build_subscription_urls(meta, updated["sub_token"])
                self._send_json(handler, HTTPStatus.OK, {"ok": True, "user": updated, "sync": sync_res})
                return True

        self._send_json(handler, HTTPStatus.NOT_FOUND, {"ok": False, "error": "Unknown endpoint"})
        return True
