#!/usr/bin/env python3
"""SQLite WAL data layer for multi-user sing-box subscriptions, usage telemetry, and audit logs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from backend.common import (
    ALL_PROTOCOLS,
    VALID_STATUSES,
    local_day_str,
    normalize_protocols,
    now_ts,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'friend')),
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'expired', 'quota_exceeded')),
    sub_token TEXT NOT NULL UNIQUE,
    vless_uuid TEXT NOT NULL,
    hy2_password TEXT NOT NULL,
    anytls_password TEXT NOT NULL,
    allowed_protocols TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    first_used_at INTEGER,
    last_sub_fetch_at INTEGER,
    last_seen_at INTEGER,
    expires_at INTEGER,
    ttl_days INTEGER,
    start_on_first_use INTEGER NOT NULL DEFAULT 0,
    traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    active_seconds INTEGER NOT NULL DEFAULT 0,
    connection_count INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS daily_usage (
    day_local TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    active_seconds INTEGER NOT NULL DEFAULT 0,
    connection_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day_local, user_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_user_id INTEGER,
    target_label TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_sub_token ON users(sub_token);
CREATE INDEX IF NOT EXISTS idx_users_slug ON users(slug);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
"""


def hash_password(password: str) -> str:
    """Hash an admin password with random salt using stdlib scrypt."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    salt = os.urandom(16)
    n, r, p = 16384, 8, 1
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return (
        f"scrypt${n}${r}${p}$"
        f"{base64.b64encode(salt).decode('ascii')}$"
        f"{base64.b64encode(dk).decode('ascii')}"
    )


def verify_password(password: str, stored: str) -> bool:
    """Verify a password against a stored scrypt digest in constant time."""
    try:
        algo, n_s, r_s, p_s, salt_b64, hash_b64 = stored.split("$", 5)
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(hash_b64.encode("ascii"))
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def generate_credentials() -> dict[str, str]:
    """Generate fresh random per-user subscription token and protocol secrets."""
    return {
        "sub_token": secrets.token_urlsafe(24),
        "vless_uuid": str(uuid.uuid4()),
        "hy2_password": secrets.token_urlsafe(18),
        "anytls_password": secrets.token_urlsafe(18),
    }


def _row_to_user(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    try:
        d["allowed_protocols"] = json.loads(d["allowed_protocols"])
    except Exception:
        d["allowed_protocols"] = list(ALL_PROTOCOLS)
    d["start_on_first_use"] = bool(d["start_on_first_use"])
    d["total_bytes"] = int(d["upload_bytes"]) + int(d["download_bytes"])
    return d


class SubscriptionDB:
    """Thread-safe and multi-process safe SQLite store for multi-user proxy management."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                yield conn
                if conn.in_transaction:
                    conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK;")
                    except Exception:
                        pass
                raise
            finally:
                conn.close()

    @contextmanager
    def _read_conn(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(SCHEMA_SQL)
            finally:
                conn.close()
        self.preserve_dir_ownership()

    def preserve_dir_ownership(self) -> None:
        """If invoked as root (e.g., during init or sync), keep DB files owned by the project owner."""
        if os.geteuid() != 0:
            return
        try:
            parent_stat = self.db_path.parent.parent.stat()
            target_uid, target_gid = parent_stat.st_uid, parent_stat.st_gid
            if target_uid == 0:
                return
            os.chown(self.db_path.parent, target_uid, target_gid)
            for suffix in ("", "-wal", "-shm"):
                p = Path(f"{self.db_path}{suffix}")
                if p.exists():
                    os.chown(p, target_uid, target_gid)
        except OSError:
            pass

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self._read_conn() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._write_tx() as conn:
            conn.execute(
                "INSERT INTO settings(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def ensure_session_secret(self) -> str:
        existing = self.get_setting("session_secret")
        if existing:
            return existing
        secret = secrets.token_hex(32)
        self.set_setting("session_secret", secret)
        return secret

    def ensure_clash_api_secret(self) -> str:
        existing = self.get_setting("clash_api_secret")
        if existing:
            return existing
        secret = secrets.token_urlsafe(24)
        self.set_setting("clash_api_secret", secret)
        return secret

    def set_admin_password(self, password: str, actor: str = "cli") -> None:
        digest = hash_password(password)
        with self._write_tx() as conn:
            conn.execute(
                "INSERT INTO settings(key, value) VALUES('admin_password_hash', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (digest,),
            )
            conn.execute(
                "INSERT INTO settings(key, value) VALUES('session_secret', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (secrets.token_hex(32),),
            )
            self._audit(conn, actor, "change_password", None, "admin", "Updated admin login password")

    def verify_admin_password(self, password: str) -> bool:
        stored = self.get_setting("admin_password_hash")
        if not stored:
            return False
        return verify_password(password, stored)

    def _audit(
        self,
        conn: sqlite3.Connection,
        actor: str,
        action: str,
        target_user_id: int | None,
        target_label: str,
        detail: str,
    ) -> None:
        conn.execute(
            "INSERT INTO audit_logs(created_at, actor, action, target_user_id, target_label, detail) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (now_ts(), actor, action, target_user_id, target_label, detail),
        )

    def list_users(self, include_owner: bool = True) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            if include_owner:
                rows = conn.execute(
                    "SELECT * FROM users ORDER BY CASE WHEN role='owner' THEN 0 ELSE 1 END, id ASC"
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM users WHERE role = 'friend' ORDER BY id ASC").fetchall()
            return [_row_to_user(r) for r in rows if r is not None]

    def list_active_users(self) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM users WHERE status = 'active' "
                "ORDER BY CASE WHEN role='owner' THEN 0 ELSE 1 END, id ASC"
            ).fetchall()
            return [_row_to_user(r) for r in rows if r is not None]

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return _row_to_user(row)

    def get_user_by_slug(self, slug: str) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE slug = ?", (slug,)).fetchone()
            return _row_to_user(row)

    def get_user_by_token(self, token: str) -> dict[str, Any] | None:
        """Look up user by subscription token using constant-time comparison across rows."""
        if not token or "/" in token:
            return None
        with self._read_conn() as conn:
            rows = conn.execute("SELECT * FROM users").fetchall()
        matched: sqlite3.Row | None = None
        for row in rows:
            if hmac.compare_digest(str(row["sub_token"]), token):
                matched = row
        return _row_to_user(matched)

    def resolve_user(self, identifier: str) -> dict[str, Any] | None:
        """Resolve user by numeric ID, slug, or unique display_name."""
        ident = identifier.strip()
        if not ident:
            return None
        if ident.isdigit():
            u = self.get_user_by_id(int(ident))
            if u:
                return u
        u = self.get_user_by_slug(ident)
        if u:
            return u
        with self._read_conn() as conn:
            rows = conn.execute("SELECT * FROM users WHERE display_name = ?", (ident,)).fetchall()
            if len(rows) == 1:
                return _row_to_user(rows[0])
            if len(rows) > 1:
                raise ValueError(f"Multiple users share display name '{ident}'; specify numeric ID or slug")
        return None

    def upsert_owner(
        self,
        *,
        sub_token: str,
        vless_uuid: str,
        hy2_password: str,
        anytls_password: str,
        display_name: str = "本人 (Owner)",
        allowed_protocols: list[str] | None = None,
    ) -> dict[str, Any]:
        """Idempotently seed or sync the owner account while keeping exact credentials."""
        protos = normalize_protocols(allowed_protocols or list(ALL_PROTOCOLS))
        with self._write_tx() as conn:
            existing = conn.execute("SELECT * FROM users WHERE role = 'owner' LIMIT 1").fetchone()
            if existing:
                conn.execute(
                    "UPDATE users SET display_name = ?, sub_token = ?, vless_uuid = ?, "
                    "hy2_password = ?, anytls_password = ?, allowed_protocols = ? WHERE id = ?",
                    (
                        display_name,
                        sub_token,
                        vless_uuid,
                        hy2_password,
                        anytls_password,
                        json.dumps(protos),
                        existing["id"],
                    ),
                )
                uid = int(existing["id"])
                self._audit(conn, "init", "sync_owner", uid, display_name, "Preserved existing owner credentials")
            else:
                ts = now_ts()
                cur = conn.execute(
                    "INSERT INTO users(slug, display_name, role, status, sub_token, vless_uuid, "
                    "hy2_password, anytls_password, allowed_protocols, created_at, note) "
                    "VALUES (?, ?, 'owner', 'active', ?, ?, ?, ?, ?, ?, ?)",
                    (
                        "u_owner",
                        display_name,
                        sub_token,
                        vless_uuid,
                        hy2_password,
                        anytls_password,
                        json.dumps(protos),
                        ts,
                        "Primary admin account",
                    ),
                )
                uid = int(cur.lastrowid)
                self._audit(conn, "init", "create_owner", uid, display_name, "Imported owner profile")
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return _row_to_user(row)  # type: ignore[return-value]

    def create_friend(
        self,
        *,
        display_name: str,
        ttl_days: int | None = None,
        expires_at: int | None = None,
        start_on_first_use: bool = False,
        traffic_limit_bytes: int = 0,
        allowed_protocols: list[str] | tuple[str, ...] | str | None = None,
        note: str = "",
        actor: str = "web",
    ) -> dict[str, Any]:
        """Create a new friend account with isolated credentials and quotas."""
        name = display_name.strip()
        if not name:
            raise ValueError("display_name cannot be empty")
        if ttl_days is not None and ttl_days <= 0:
            raise ValueError("ttl_days must be positive")
        if traffic_limit_bytes < 0:
            raise ValueError("traffic_limit_bytes cannot be negative")

        protos = normalize_protocols(allowed_protocols)
        creds = generate_credentials()
        ts = now_ts()
        if expires_at is None and ttl_days is not None and not start_on_first_use:
            expires_at = ts + int(ttl_days) * 86400

        with self._write_tx() as conn:
            while True:
                slug = f"u_{secrets.token_hex(4)}"
                if not conn.execute("SELECT 1 FROM users WHERE slug = ?", (slug,)).fetchone():
                    break
            cur = conn.execute(
                "INSERT INTO users(slug, display_name, role, status, sub_token, vless_uuid, "
                "hy2_password, anytls_password, allowed_protocols, created_at, expires_at, ttl_days, "
                "start_on_first_use, traffic_limit_bytes, note) "
                "VALUES (?, ?, 'friend', 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    slug,
                    name,
                    creds["sub_token"],
                    creds["vless_uuid"],
                    creds["hy2_password"],
                    creds["anytls_password"],
                    json.dumps(protos),
                    ts,
                    expires_at,
                    ttl_days,
                    1 if start_on_first_use else 0,
                    int(traffic_limit_bytes),
                    note.strip(),
                ),
            )
            uid = int(cur.lastrowid)
            self._audit(
                conn,
                actor,
                "create",
                uid,
                name,
                f"protocols={','.join(protos)} limit={traffic_limit_bytes} ttl_days={ttl_days} expires_at={expires_at}",
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return _row_to_user(row)  # type: ignore[return-value]

    def update_user(
        self,
        user_id: int,
        *,
        display_name: str | None = None,
        allowed_protocols: list[str] | tuple[str, ...] | str | None = None,
        expires_at: int | None = ...,  # type: ignore[assignment]
        ttl_days: int | None = ...,  # type: ignore[assignment]
        start_on_first_use: bool | None = None,
        traffic_limit_bytes: int | None = None,
        note: str | None = None,
        actor: str = "web",
    ) -> dict[str, Any]:
        """Update editable user profile, protocol whitelist, expiry, or traffic limit."""
        with self._write_tx() as conn:
            cur_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not cur_row:
                raise KeyError(f"User {user_id} not found")

            updates: list[str] = []
            params: list[Any] = []
            if display_name is not None:
                cleaned = display_name.strip()
                if not cleaned:
                    raise ValueError("display_name cannot be empty")
                updates.append("display_name = ?")
                params.append(cleaned)
            if allowed_protocols is not None:
                protos = normalize_protocols(allowed_protocols)
                updates.append("allowed_protocols = ?")
                params.append(json.dumps(protos))
            if expires_at is not ...:
                updates.append("expires_at = ?")
                params.append(expires_at)
            if ttl_days is not ...:
                updates.append("ttl_days = ?")
                params.append(ttl_days)
            if start_on_first_use is not None:
                updates.append("start_on_first_use = ?")
                params.append(1 if start_on_first_use else 0)
            if traffic_limit_bytes is not None:
                if traffic_limit_bytes < 0:
                    raise ValueError("traffic_limit_bytes cannot be negative")
                updates.append("traffic_limit_bytes = ?")
                params.append(int(traffic_limit_bytes))
            if note is not None:
                updates.append("note = ?")
                params.append(note.strip())

            if updates:
                params.append(user_id)
                conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)
                self._audit(conn, actor, "update", user_id, cur_row["display_name"], f"fields={len(updates)}")
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return _row_to_user(row)  # type: ignore[return-value]

    def set_status(self, user_id: int, status: str, actor: str = "web", detail: str = "") -> dict[str, Any]:
        if status not in VALID_STATUSES:
            raise ValueError(f"Invalid status: {status}")
        with self._write_tx() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise KeyError(f"User {user_id} not found")
            if row["role"] == "owner" and status != "active":
                raise ValueError("Owner account cannot be disabled")
            conn.execute("UPDATE users SET status = ? WHERE id = ?", (status, user_id))
            action = "enable" if status == "active" else status
            self._audit(conn, actor, action, user_id, row["display_name"], detail or f"status -> {status}")
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return _row_to_user(updated)  # type: ignore[return-value]

    def rotate_credentials(
        self,
        user_id: int,
        *,
        token_only: bool = False,
        actor: str = "web",
    ) -> dict[str, Any]:
        """Rotate subscription token (and optionally node UUID/passwords) so old links/creds expire."""
        creds = generate_credentials()
        with self._write_tx() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise KeyError(f"User {user_id} not found")
            if token_only:
                conn.execute("UPDATE users SET sub_token = ? WHERE id = ?", (creds["sub_token"], user_id))
            else:
                conn.execute(
                    "UPDATE users SET sub_token = ?, vless_uuid = ?, hy2_password = ?, anytls_password = ? WHERE id = ?",
                    (
                        creds["sub_token"],
                        creds["vless_uuid"],
                        creds["hy2_password"],
                        creds["anytls_password"],
                        user_id,
                    ),
                )
            self._audit(
                conn,
                actor,
                "rotate_creds",
                user_id,
                row["display_name"],
                "token_only=true" if token_only else "full credential rotation",
            )
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return _row_to_user(updated)  # type: ignore[return-value]

    def reset_usage(self, user_id: int, actor: str = "web") -> dict[str, Any]:
        """Reset cumulative traffic & active duration counters for a user (reactivating quota_exceeded)."""
        with self._write_tx() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise KeyError(f"User {user_id} not found")
            new_status = "active" if row["status"] == "quota_exceeded" else row["status"]
            conn.execute(
                "UPDATE users SET upload_bytes = 0, download_bytes = 0, active_seconds = 0, "
                "connection_count = 0, status = ? WHERE id = ?",
                (new_status, user_id),
            )
            conn.execute("DELETE FROM daily_usage WHERE user_id = ?", (user_id,))
            self._audit(conn, actor, "reset_usage", user_id, row["display_name"], "Zeroed usage and daily counters")
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return _row_to_user(updated)  # type: ignore[return-value]

    def delete_user(self, user_id: int, actor: str = "web") -> dict[str, Any]:
        with self._write_tx() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise KeyError(f"User {user_id} not found")
            if row["role"] == "owner":
                raise ValueError("Cannot delete primary owner account")
            deleted = _row_to_user(row)
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            self._audit(conn, actor, "delete", user_id, row["display_name"], f"Removed slug={row['slug']}")
            return deleted  # type: ignore[return-value]

    def record_sub_fetch(self, user_id: int, ts: int | None = None) -> None:
        t = ts if ts is not None else now_ts()
        with self._write_tx() as conn:
            conn.execute("UPDATE users SET last_sub_fetch_at = ? WHERE id = ?", (t, user_id))

    def record_telemetry_batch(
        self,
        updates: dict[str, dict[str, Any]],
        day_local: str | None = None,
    ) -> None:
        """Atomically persist batched upload/download/active_seconds/connection_count deltas keyed by slug."""
        if not updates:
            return
        day = day_local or local_day_str()
        with self._write_tx() as conn:
            slug_rows = conn.execute(
                "SELECT id, slug, first_used_at, start_on_first_use, ttl_days, expires_at FROM users"
            ).fetchall()
            slug_map = {str(r["slug"]): r for r in slug_rows}

            for slug, delta in updates.items():
                row = slug_map.get(slug)
                if not row:
                    continue
                uid = int(row["id"])
                up = int(delta.get("upload_bytes", 0))
                down = int(delta.get("download_bytes", 0))
                act = int(delta.get("active_seconds", 0))
                conns = int(delta.get("connection_count", 0))
                first_seen = delta.get("first_seen_at")
                last_seen = delta.get("last_seen_at")

                new_first = row["first_used_at"]
                new_exp = row["expires_at"]
                if new_first is None and (first_seen is not None or up > 0 or down > 0 or conns > 0 or act > 0):
                    new_first = int(first_seen or last_seen or now_ts())
                    if row["start_on_first_use"] and row["ttl_days"] and new_exp is None:
                        new_exp = new_first + int(row["ttl_days"]) * 86400

                conn.execute(
                    "UPDATE users SET "
                    "upload_bytes = upload_bytes + ?, "
                    "download_bytes = download_bytes + ?, "
                    "active_seconds = active_seconds + ?, "
                    "connection_count = connection_count + ?, "
                    "first_used_at = COALESCE(first_used_at, ?), "
                    "expires_at = COALESCE(expires_at, ?), "
                    "last_seen_at = CASE WHEN ? IS NOT NULL THEN MAX(COALESCE(last_seen_at, 0), ?) ELSE last_seen_at END "
                    "WHERE id = ?",
                    (up, down, act, conns, new_first, new_exp, last_seen, last_seen, uid),
                )
                if up > 0 or down > 0 or act > 0 or conns > 0:
                    conn.execute(
                        "INSERT INTO daily_usage(day_local, user_id, upload_bytes, download_bytes, active_seconds, connection_count) "
                        "VALUES (?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(day_local, user_id) DO UPDATE SET "
                        "upload_bytes = daily_usage.upload_bytes + excluded.upload_bytes, "
                        "download_bytes = daily_usage.download_bytes + excluded.download_bytes, "
                        "active_seconds = daily_usage.active_seconds + excluded.active_seconds, "
                        "connection_count = daily_usage.connection_count + excluded.connection_count",
                        (day, uid, up, down, act, conns),
                    )

    def find_over_limit_users(self, ts: int | None = None) -> list[tuple[dict[str, Any], str, str]]:
        """Return active friend accounts exceeding expiry or traffic limits: [(user, new_status, reason)]."""
        now = ts if ts is not None else now_ts()
        hits: list[tuple[dict[str, Any], str, str]] = []
        for u in self.list_active_users():
            if u["role"] == "owner":
                continue
            exp = u.get("expires_at")
            if exp is not None and now >= int(exp):
                hits.append((u, "expired", f"Expired at {exp}"))
                continue
            limit = int(u.get("traffic_limit_bytes") or 0)
            if limit > 0 and int(u["total_bytes"]) >= limit:
                hits.append((u, "quota_exceeded", f"Reached traffic limit {u['total_bytes']} >= {limit}"))
        return hits

    def get_daily_usage_map(self, days: int = 7) -> dict[int, dict[str, Any]]:
        """Return today's and recent N-day aggregated usage keyed by user_id."""
        today = local_day_str()
        since_ts = now_ts() - max(1, days - 1) * 86400
        since_day = local_day_str(since_ts)
        res: dict[int, dict[str, Any]] = {}
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT day_local, user_id, upload_bytes, download_bytes, active_seconds, connection_count "
                "FROM daily_usage WHERE day_local >= ? ORDER BY day_local ASC",
                (since_day,),
            ).fetchall()
        for r in rows:
            uid = int(r["user_id"])
            bucket = res.setdefault(
                uid,
                {
                    "today_upload_bytes": 0,
                    "today_download_bytes": 0,
                    "today_active_seconds": 0,
                    "recent_total_bytes": 0,
                    "recent_active_seconds": 0,
                    "history": [],
                },
            )
            up = int(r["upload_bytes"])
            down = int(r["download_bytes"])
            act = int(r["active_seconds"])
            bucket["recent_total_bytes"] += up + down
            bucket["recent_active_seconds"] += act
            if str(r["day_local"]) == today:
                bucket["today_upload_bytes"] = up
                bucket["today_download_bytes"] = down
                bucket["today_active_seconds"] = act
            bucket["history"].append({
                "day": str(r["day_local"]),
                "upload_bytes": up,
                "download_bytes": down,
                "active_seconds": act,
                "connection_count": int(r["connection_count"]),
            })
        return res

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT id, created_at, actor, action, target_user_id, target_label, detail "
                "FROM audit_logs ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
            return [dict(r) for r in rows]
