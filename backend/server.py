#!/usr/bin/env python3
"""Multi-user dynamic subscription server, admin dashboard host, and telemetry coordinator."""

from __future__ import annotations

import base64
import os
import signal
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.admin_api import AdminRouter
from backend.common import FRONTEND_DIR, load_json, now_ts, resolve_data_dir, resolve_db_path, resolve_meta_path
from backend.db import SubscriptionDB
from backend.render import (
    build_clash_yaml,
    build_singbox_json,
    build_uris,
    build_user_protocol_state,
    detect_singbox_modern,
    detect_target,
    effective_meta,
    format_subscription_userinfo,
    parse_inbound_metadata,
    should_include_anytls,
)
from backend.singbox_sync import DEFAULT_SOCKET_PATH, trigger_remote_sync
from backend.telemetry import ClashApiClient, TelemetryCollector


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class SubscriptionHandler(BaseHTTPRequestHandler):
    """HTTP handler serving multi-user proxy subscriptions and admin dashboard."""

    meta_path: Path = resolve_meta_path()
    db: SubscriptionDB | None = None
    admin_router: AdminRouter | None = None
    telemetry: TelemetryCollector | None = None

    def version_string(self) -> str:
        return "sub"

    def log_message(self, format: str, *args: Any) -> None:
        # Never log full paths or query strings containing secret tokens.
        return

    def _send_not_found(self) -> None:
        self.send_response(HTTPStatus.NOT_FOUND)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _is_user_currently_eligible(self, user: dict[str, Any]) -> bool:
        if user.get("status") != "active":
            return False
        if user.get("role") == "owner":
            return True
        now = now_ts()
        if user.get("expires_at") is not None and now >= int(user["expires_at"]):
            return False
        limit = int(user.get("traffic_limit_bytes") or 0)
        if limit > 0 and int(user.get("total_bytes") or 0) >= limit:
            return False
        return True

    def _dispatch_non_sub(self, method: str) -> None:
        if self.admin_router is not None and self.admin_router.handle(self, method):
            return
        self._send_not_found()

    def _handle_sub_request(self, send_body: bool) -> None:
        parsed = urlsplit(self.path)
        meta = load_json(self.meta_path)
        if self.admin_router is not None and self.admin_router.matches(parsed.path, meta):
            self.admin_router.handle(self, "GET" if send_body else "HEAD")
            return

        if not parsed.path.startswith("/sub/"):
            self._send_not_found()
            return

        req_token = parsed.path[len("/sub/"):].strip("/")
        if not req_token or "/" in req_token:
            self._send_not_found()
            return

        try:
            if self.db is None:
                raise RuntimeError("SubscriptionDB not initialized")
            user = self.db.get_user_by_token(req_token)
            if not user or not self._is_user_currently_eligible(user):
                self._send_not_found()
                return

            base_path = Path(meta.get("singbox_base_path") or meta.get("singbox_config_path", "/etc/sing-box/config.json"))
            singbox_cfg = load_json(base_path)
            inbound_meta = parse_inbound_metadata(singbox_cfg, default_flow=str(meta.get("reality_flow") or "xtls-rprx-vision"))
            state = build_user_protocol_state(inbound_meta, user)
            self.db.record_sub_fetch(int(user["id"]))
        except Exception as exc:
            print(f"[error] failed loading subscription state: {exc}", file=sys.stderr, flush=True)
            self.send_error(HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        query = parse_qs(parsed.query)
        user_agent = self.headers.get("User-Agent", "")
        target = detect_target(query, user_agent)
        include_anytls = should_include_anytls(query, state)
        req_meta = effective_meta(query, meta, self.meta_path)

        try:
            if target == "singbox":
                modern_112_plus = detect_singbox_modern(query, user_agent)
                payload = build_singbox_json(req_meta, state, include_anytls, modern_112_plus)
                content_type = "application/json; charset=utf-8"
            elif target == "clash":
                payload = build_clash_yaml(req_meta, state, include_anytls)
                content_type = "text/yaml; charset=utf-8"
            elif target == "uri":
                payload = ("\n".join(build_uris(req_meta, state, include_anytls)) + "\n").encode("utf-8")
                content_type = "text/plain; charset=utf-8"
            else:
                raw_uris = "\n".join(build_uris(req_meta, state, include_anytls))
                payload = base64.b64encode(raw_uris.encode("utf-8"))
                content_type = "text/plain; charset=utf-8"
        except ValueError:
            self._send_not_found()
            return

        profile_title = base64.b64encode(meta.get("profile_name", "Oracle-JP").encode("utf-8")).decode("ascii")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Profile-Update-Interval", "12")
        self.send_header("Profile-Title", f"base64:{profile_title}")
        self.send_header("Subscription-Userinfo", format_subscription_userinfo(user))
        self.end_headers()
        if send_body:
            self.wfile.write(payload)

    def do_GET(self) -> None:
        self._handle_sub_request(send_body=True)

    def do_HEAD(self) -> None:
        self._handle_sub_request(send_body=False)

    def do_POST(self) -> None:
        self._dispatch_non_sub("POST")

    def do_PATCH(self) -> None:
        self._dispatch_non_sub("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch_non_sub("DELETE")


def main() -> None:
    meta_path = resolve_meta_path()
    meta = load_json(meta_path)
    db = SubscriptionDB(resolve_db_path(meta, meta_path))
    clash_secret = db.ensure_clash_api_secret()
    clash_url = str(meta.get("clash_api_url") or f"http://{meta.get('clash_api_listen', '127.0.0.1:9090')}")
    clash = ClashApiClient(clash_url, clash_secret)

    sync_socket = Path(os.environ.get("SYNC_SOCKET_PATH", str(meta.get("sync_socket_path") or DEFAULT_SOCKET_PATH)))

    def sync_fn() -> dict[str, Any]:
        return trigger_remote_sync(sync_socket)

    def on_enforce(_users: list[dict[str, Any]]) -> None:
        try:
            sync_fn()
        except Exception as exc:
            print(f"[warn] enforcer sync deferred: {exc}", file=sys.stderr, flush=True)

    telemetry = TelemetryCollector(db=db, clash=clash, on_enforce_disable=on_enforce)
    telemetry.start()

    frontend_dir = Path(meta.get("frontend_dir") or str(FRONTEND_DIR))
    admin_router = AdminRouter(
        db=db,
        meta_loader=lambda: load_json(meta_path),
        meta_path=meta_path,
        telemetry=telemetry,
        clash=clash,
        sync_fn=sync_fn,
        frontend_dir=frontend_dir,
    )

    host = meta.get("listen_host", "127.0.0.1")
    port = int(meta.get("listen_port", 18443))

    SubscriptionHandler.meta_path = meta_path
    SubscriptionHandler.db = db
    SubscriptionHandler.telemetry = telemetry
    SubscriptionHandler.admin_router = admin_router

    server = ReusableThreadingHTTPServer((host, port), SubscriptionHandler)

    def shutdown_handler(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown_handler)
    signal.signal(signal.SIGINT, shutdown_handler)

    print(f"[info] sing-box-sub server listening on {host}:{port}", flush=True)
    try:
        server.serve_forever()
    finally:
        telemetry.stop()
        server.server_close()


if __name__ == "__main__":
    main()
