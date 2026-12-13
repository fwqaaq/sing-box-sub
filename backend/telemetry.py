#!/usr/bin/env python3
"""Real-time clash_api connection & log telemetry collector and quota/expiry enforcer."""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable
from urllib.parse import urlsplit

from backend.common import local_day_str, now_ts
from backend.db import SubscriptionDB

CHAIN_USER_PREFIX = "direct-"
RULE_USER_RE = re.compile(r"\bauth_user=([A-Za-z0-9_]+)\b")
LOG_USER_CONN_RE = re.compile(
    r"inbound/[^:\s]+\[[^\]]+\]:\s+\[(u_[A-Za-z0-9_]+)\]\s+inbound (?:packet )?connection\b"
)


VPNGATE_VARIANT_SUFFIX_RE = re.compile(r"__(?:jp_auto|jp_pin|kr_pin)$")


def normalize_slug(slug: str) -> str:
    """Map VPN Gate variant auth names (u_x__jp_pin) back to the owning user slug."""
    return VPNGATE_VARIANT_SUFFIX_RE.sub("", slug)


def extract_slug_from_connection(conn: dict[str, Any]) -> str | None:
    """Identify user slug from per-user outbound tag in chains or auth_user route rule string."""
    for chain in conn.get("chains") or []:
        c = str(chain)
        if c.startswith(CHAIN_USER_PREFIX + "u_"):
            return normalize_slug(c[len(CHAIN_USER_PREFIX):])
    rule = str(conn.get("rule") or "")
    m = RULE_USER_RE.search(rule)
    if m:
        return normalize_slug(m.group(1))
    return None


class ClashApiClient:
    """Minimal HTTP & WebSocket client for local sing-box experimental.clash_api."""

    def __init__(self, base_url: str, secret: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.secret = secret
        parsed = urlsplit(self.base_url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = int(parsed.port or 9090)

    def _request(self, method: str, path: str, timeout: float = 3.0) -> bytes:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            method=method,
            headers={"Authorization": f"Bearer {self.secret}"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()

    def get_connections(self) -> dict[str, Any]:
        raw = self._request("GET", "/connections", timeout=3.0)
        return json.loads(raw.decode("utf-8"))

    def close_connection(self, conn_id: str) -> bool:
        try:
            self._request("DELETE", f"/connections/{conn_id}", timeout=3.0)
            return True
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return False
            raise

    def kick_user_connections(self, slug: str) -> int:
        """Close all currently open clash_api connections attributed to `slug`."""
        try:
            snap = self.get_connections()
        except Exception:
            return 0
        closed = 0
        for item in snap.get("connections") or []:
            if extract_slug_from_connection(item) == slug:
                cid = str(item.get("id") or "")
                if cid:
                    try:
                        if self.close_connection(cid):
                            closed += 1
                    except Exception:
                        pass
        return closed

    def open_logs_ws(self, level: str = "info") -> tuple[socket.socket, bytes]:
        """Perform RFC 6455 HTTP Upgrade handshake for /logs?level=..."""
        sock = socket.create_connection((self.host, self.port), timeout=5.0)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET /logs?level={level} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            f"Authorization: Bearer {self.secret}\r\n"
            "\r\n"
        ).encode("ascii")
        sock.sendall(req)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                raise ConnectionError("EOF during WS /logs handshake")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        first_line = head.decode("latin1", errors="replace").splitlines()[0]
        if " 101 " not in first_line:
            sock.close()
            raise ConnectionError(f"WS /logs handshake rejected: {first_line}")
        sock.settimeout(30.0)
        return sock, rest


def _read_ws_frame(sock: socket.socket, buf: bytearray) -> tuple[int, bytes]:
    """Read one WebSocket frame cleanly, handling fragmented buffers."""
    def ensure(n: int) -> None:
        while len(buf) < n:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("WS connection closed")
            buf.extend(chunk)

    ensure(2)
    b1, b2 = buf[0], buf[1]
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    idx = 2
    if length == 126:
        ensure(idx + 2)
        length = struct.unpack("!H", buf[idx:idx + 2])[0]
        idx += 2
    elif length == 127:
        ensure(idx + 8)
        length = struct.unpack("!Q", buf[idx:idx + 8])[0]
        idx += 8
    mask_key = b""
    if masked:
        ensure(idx + 4)
        mask_key = bytes(buf[idx:idx + 4])
        idx += 4
    ensure(idx + length)
    payload = bytearray(buf[idx:idx + length])
    del buf[:idx + length]
    if masked:
        for i in range(length):
            payload[i] ^= mask_key[i & 3]
    return opcode, bytes(payload)


def _send_ws_pong(sock: socket.socket, payload: bytes) -> None:
    mask = os.urandom(4)
    length = len(payload)
    header = bytearray([0x8A])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask)
    masked_payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked_payload)


class TelemetryCollector:
    """Collects per-user bytes, active wall-clock duration, connection starts, and enforces quotas."""

    def __init__(
        self,
        db: SubscriptionDB,
        clash: ClashApiClient,
        on_enforce_disable: Callable[[list[dict[str, Any]]], None] | None = None,
        poll_interval: float = 1.0,
        flush_interval: float = 10.0,
    ) -> None:
        self.db = db
        self.clash = clash
        self.on_enforce_disable = on_enforce_disable
        self.poll_interval = poll_interval
        self.flush_interval = flush_interval

        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._conn_hwm: dict[str, tuple[str, int, int]] = {}
        self._pending: dict[str, dict[str, Any]] = {}
        self._last_active_second: dict[str, int] = {}
        self._live_by_slug: dict[str, dict[str, Any]] = {}
        self._live_global: dict[str, Any] = {
            "active_connections": 0,
            "upload_bps": 0,
            "download_bps": 0,
            "clash_api_ok": False,
        }
        self._poll_thread: threading.Thread | None = None
        self._logs_thread: threading.Thread | None = None
        self._logs_connected = False

    def start(self) -> None:
        if self._poll_thread and self._poll_thread.is_alive():
            return
        self._stop.clear()
        self._poll_thread = threading.Thread(target=self._poll_loop, name="telemetry-poll", daemon=True)
        self._logs_thread = threading.Thread(target=self._logs_loop, name="telemetry-logs", daemon=True)
        self._poll_thread.start()
        self._logs_thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.flush_now()
        if self._poll_thread:
            self._poll_thread.join(timeout=3.0)
        if self._logs_thread:
            self._logs_thread.join(timeout=3.0)

    def _ensure_pending_locked(self, slug: str) -> dict[str, Any]:
        bucket = self._pending.get(slug)
        if bucket is None:
            bucket = {
                "upload_bytes": 0,
                "download_bytes": 0,
                "active_seconds": 0,
                "connection_count": 0,
                "first_seen_at": None,
                "last_seen_at": None,
            }
            self._pending[slug] = bucket
        return bucket

    def _mark_second_active_locked(self, slug: str, ts: int) -> None:
        bucket = self._ensure_pending_locked(slug)
        if bucket["first_seen_at"] is None:
            bucket["first_seen_at"] = ts
        bucket["last_seen_at"] = max(bucket["last_seen_at"] or 0, ts)
        if self._last_active_second.get(slug) != ts:
            self._last_active_second[slug] = ts
            bucket["active_seconds"] += 1

    def ingest_connections_snapshot(self, snap: dict[str, Any], ts: int | None = None, dt: float = 1.0) -> None:
        """Process one GET /connections payload safely under lock."""
        cur_ts = ts if ts is not None else now_ts()
        connections = snap.get("connections") or []
        seen_ids: set[str] = set()
        per_slug_live: dict[str, dict[str, Any]] = {}
        total_up_bps = 0
        total_down_bps = 0

        with self._lock:
            for conn in connections:
                cid = str(conn.get("id") or "")
                if not cid:
                    continue
                seen_ids.add(cid)
                slug = extract_slug_from_connection(conn)
                if not slug:
                    continue

                cur_up = max(0, int(conn.get("upload") or 0))
                cur_down = max(0, int(conn.get("download") or 0))
                prev = self._conn_hwm.get(cid)
                is_new_conn = prev is None
                if prev is None:
                    dup, ddown = cur_up, cur_down
                else:
                    dup = max(0, cur_up - prev[1])
                    ddown = max(0, cur_down - prev[2])

                self._conn_hwm[cid] = (slug, cur_up, cur_down)
                bucket = self._ensure_pending_locked(slug)
                bucket["upload_bytes"] += dup
                bucket["download_bytes"] += ddown
                if is_new_conn and not self._logs_connected:
                    bucket["connection_count"] += 1
                self._mark_second_active_locked(slug, cur_ts)

                slug_live = per_slug_live.setdefault(slug, {
                    "active_connections": 0,
                    "upload_bps": 0,
                    "download_bps": 0,
                    "connections": [],
                })
                up_bps = int(dup / max(dt, 0.25))
                down_bps = int(ddown / max(dt, 0.25))
                total_up_bps += up_bps
                total_down_bps += down_bps
                slug_live["active_connections"] += 1
                slug_live["upload_bps"] += up_bps
                slug_live["download_bps"] += down_bps
                meta = conn.get("metadata") or {}
                slug_live["connections"].append({
                    "id": cid,
                    "inbound": str(meta.get("type") or ""),
                    "network": str(meta.get("network") or ""),
                    "host": str(meta.get("host") or meta.get("destinationIP") or ""),
                    "port": str(meta.get("destinationPort") or ""),
                    "upload": cur_up,
                    "download": cur_down,
                    "start": str(conn.get("start") or ""),
                })

            stale = [cid for cid in self._conn_hwm if cid not in seen_ids]
            for cid in stale:
                del self._conn_hwm[cid]

            self._live_by_slug = per_slug_live
            self._live_global = {
                "active_connections": len(connections),
                "upload_bps": total_up_bps,
                "download_bps": total_down_bps,
                "clash_api_ok": True,
            }

    def ingest_log_line(self, line: str, ts: int | None = None) -> None:
        """Record sub-second connection attempts from sing-box info logs."""
        m = LOG_USER_CONN_RE.search(line)
        if not m:
            return
        slug = normalize_slug(m.group(1))
        cur_ts = ts if ts is not None else now_ts()
        with self._lock:
            bucket = self._ensure_pending_locked(slug)
            bucket["connection_count"] += 1
            self._mark_second_active_locked(slug, cur_ts)

    def flush_now(self) -> None:
        """Persist buffered deltas immediately to SQLite."""
        with self._lock:
            if not self._pending:
                return
            snapshot = self._pending
            self._pending = {}
        try:
            self.db.record_telemetry_batch(snapshot, day_local=local_day_str())
        except Exception as exc:
            print(f"[error] telemetry flush failed: {exc}", file=sys.stderr, flush=True)
            with self._lock:
                for slug, delta in snapshot.items():
                    dst = self._ensure_pending_locked(slug)
                    dst["upload_bytes"] += delta["upload_bytes"]
                    dst["download_bytes"] += delta["download_bytes"]
                    dst["active_seconds"] += delta["active_seconds"]
                    dst["connection_count"] += delta["connection_count"]
                    if dst["first_seen_at"] is None:
                        dst["first_seen_at"] = delta["first_seen_at"]
                    if delta["last_seen_at"] is not None:
                        dst["last_seen_at"] = max(dst["last_seen_at"] or 0, delta["last_seen_at"])

    def reset_tracking_for_slug(self, slug: str) -> None:
        """Discard un-flushed in-memory deltas for `slug` when resetting user counters."""
        with self._lock:
            self._pending.pop(slug, None)

    def get_live_snapshot(self) -> dict[str, Any]:
        """Return thread-safe snapshot of currently active connections and pending un-flushed deltas."""
        with self._lock:
            return {
                "global": dict(self._live_global),
                "by_slug": {k: dict(v) for k, v in self._live_by_slug.items()},
                "pending": {k: dict(v) for k, v in self._pending.items()},
            }

    def enforce_limits_once(self) -> list[dict[str, Any]]:
        """Disable any active friend surpassing expiry or traffic limit and terminate open sockets."""
        over = self.db.find_over_limit_users()
        if not over:
            return []
        disabled_users: list[dict[str, Any]] = []
        for user, new_status, reason in over:
            try:
                updated = self.db.set_status(int(user["id"]), new_status, actor="enforcer", detail=reason)
                self.clash.kick_user_connections(str(user["slug"]))
                disabled_users.append(updated)
            except Exception as exc:
                print(f"[error] failed enforcing limit on user {user.get('id')}: {exc}", file=sys.stderr, flush=True)
        if disabled_users and self.on_enforce_disable:
            try:
                self.on_enforce_disable(disabled_users)
            except Exception as exc:
                print(f"[error] on_enforce_disable callback failed: {exc}", file=sys.stderr, flush=True)
        return disabled_users

    def _poll_loop(self) -> None:
        last_flush = time.monotonic()
        last_poll_mono = time.monotonic()
        while not self._stop.is_set():
            now_mono = time.monotonic()
            dt = max(0.25, now_mono - last_poll_mono)
            last_poll_mono = now_mono
            try:
                snap = self.clash.get_connections()
                self.ingest_connections_snapshot(snap, ts=now_ts(), dt=dt)
            except Exception:
                with self._lock:
                    self._live_global["clash_api_ok"] = False

            if now_mono - last_flush >= self.flush_interval:
                self.flush_now()
                self.enforce_limits_once()
                last_flush = now_mono

            self._stop.wait(self.poll_interval)

    def _logs_loop(self) -> None:
        fail_streak = 0
        while not self._stop.is_set():
            sock: socket.socket | None = None
            was_connected = False
            try:
                sock, rest = self.clash.open_logs_ws(level="info")
                was_connected = True
                fail_streak = 0
                self._logs_connected = True
                buf = bytearray(rest)
                while not self._stop.is_set():
                    try:
                        opcode, payload = _read_ws_frame(sock, buf)
                    except socket.timeout:
                        continue
                    if opcode == 0x8:
                        break
                    if opcode == 0x9:
                        _send_ws_pong(sock, payload)
                        continue
                    if opcode in (0x1, 0x2):
                        try:
                            msg = json.loads(payload.decode("utf-8", errors="replace"))
                            text = str(msg.get("payload") or "")
                        except Exception:
                            text = payload.decode("utf-8", errors="replace")
                        if text:
                            self.ingest_log_line(text, ts=now_ts())
            except Exception:
                fail_streak += 1
            finally:
                self._logs_connected = False
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass
            delay = 0.25 if was_connected else min(2.0, 0.25 * (2 ** min(fail_streak, 3)))
            self._stop.wait(delay)
