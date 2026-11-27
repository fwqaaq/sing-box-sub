#!/usr/bin/env python3
"""Shared path resolution, config loading, formatting, and subscription URL helpers."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT_DIR / "frontend"
DEPLOY_DIR = ROOT_DIR / "deploy"
LOCAL_TZ = timezone(timedelta(hours=8))

ALL_PROTOCOLS: tuple[str, ...] = ("vless-reality", "hy2", "anytls", "vless-ws")
VALID_ROLES = {"owner", "friend"}
VALID_STATUSES = {"active", "disabled", "expired", "quota_exceeded"}

RULESET_RAW_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat"
RULESET_JSDELIVR_BASE = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat"


def ruleset_url(branch: str, rel_path: str, cdn_mode: str = "raw") -> str:
    """Build verified MetaCubeX/meta-rules-dat URL for raw.githubusercontent or jsDelivr."""
    clean_path = rel_path.lstrip("/")
    if cdn_mode == "jsdelivr":
        return f"{RULESET_JSDELIVR_BASE}@{branch}/{clean_path}"
    return f"{RULESET_RAW_BASE}/{branch}/{clean_path}"


def build_singbox_remote_ruleset(
    tag: str,
    rel_path: str,
    *,
    download_detour: str = "proxy",
    cdn_mode: str = "raw",
    update_interval: str = "1d",
) -> dict[str, str]:
    """Construct one remote binary (.srs) rule_set entry from MetaCubeX/meta-rules-dat sing branch."""
    return {
        "tag": tag,
        "type": "remote",
        "format": "binary",
        "url": ruleset_url("sing", rel_path, cdn_mode=cdn_mode),
        "download_detour": download_detour,
        "update_interval": update_interval,
    }


def resolve_meta_path(explicit: str | Path | None = None) -> Path:
    """Resolve runtime meta.json path from explicit arg, META_PATH env, or project root."""
    if explicit:
        return Path(explicit)
    env_val = os.environ.get("META_PATH", "").strip()
    return Path(env_val) if env_val else (ROOT_DIR / "meta.json")


def resolve_data_dir(meta: dict[str, Any], meta_path: Path) -> Path:
    """Resolve data directory containing sub.db and singbox.base.json."""
    return Path(meta.get("data_dir") or str(meta_path.parent / "data"))


def resolve_db_path(meta: dict[str, Any], meta_path: Path) -> Path:
    """Resolve SQLite database path."""
    return Path(meta.get("db_path") or str(resolve_data_dir(meta, meta_path) / "sub.db"))


def resolve_cache_path(meta: dict[str, Any], meta_path: Path) -> Path:
    """Resolve Cloudflare preferred IP cache path (inside writable data/ directory)."""
    env_val = os.environ.get("CF_CACHE_PATH", "").strip()
    if env_val:
        return Path(env_val)
    if meta.get("cf_cache_path"):
        return Path(str(meta["cf_cache_path"]))
    data_cache = resolve_data_dir(meta, meta_path) / "cf_ips_cache.json"
    legacy_cache = meta_path.with_name("cf_ips_cache.json")
    if data_cache.exists() or not legacy_cache.exists():
        return data_cache
    return legacy_cache


def load_json(path: Path) -> dict[str, Any]:
    """Load and parse a UTF-8 JSON file."""
    return json.loads(path.read_text(encoding="utf-8"))


def write_json_atomic(path: Path, data: dict[str, Any], mode: int | None = None) -> None:
    """Atomically write formatted JSON to `path`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp")
    tmp_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if mode is not None:
        os.chmod(tmp_path, mode)
    os.replace(tmp_path, path)


def now_ts() -> int:
    """Return current Unix epoch seconds."""
    return int(time.time())


def local_day_str(ts: int | None = None) -> str:
    """Return YYYY-MM-DD in Asia/Shanghai (UTC+8) for daily usage rollups."""
    dt = datetime.fromtimestamp(ts if ts is not None else now_ts(), tz=LOCAL_TZ)
    return dt.strftime("%Y-%m-%d")


def fmt_bytes(n: int) -> str:
    """Format byte count for CLI display."""
    val = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024 or unit == "TB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024
    return f"{val:.2f} TB"


def fmt_duration(sec: int) -> str:
    """Format elapsed seconds concisely for CLI display."""
    s = max(0, int(sec or 0))
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m, _ = divmod(rem, 60)
    if d > 0:
        return f"{d}d{h}h"
    if h > 0:
        return f"{h}h{m}m"
    return f"{m}m" if m > 0 else f"{s}s"


def fmt_dt(ts: int | None) -> str:
    """Format Unix timestamp in local timezone."""
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts, tz=LOCAL_TZ).strftime("%Y-%m-%d %H:%M")


def normalize_protocols(raw: list[str] | tuple[str, ...] | str | None) -> list[str]:
    """Validate and preserve canonical order of enabled proxy protocols."""
    if raw is None or raw == "" or raw == "all":
        return list(ALL_PROTOCOLS)
    if isinstance(raw, str):
        items = [part.strip().lower() for part in raw.split(",") if part.strip()]
    else:
        items = [str(part).strip().lower() for part in raw if str(part).strip()]
    allowed = [proto for proto in ALL_PROTOCOLS if proto in set(items)]
    if not allowed:
        raise ValueError(f"At least one valid protocol required from {', '.join(ALL_PROTOCOLS)}")
    return allowed


def build_subscription_urls(meta: dict[str, Any], sub_token: str) -> dict[str, str]:
    """Generate default and query-variant subscription URLs for a user token."""
    domain = meta.get("cf_domain") or meta["domain"]
    port = int(meta.get("cf_port", 8443))
    base = f"https://{domain}:{port}/sub/{sub_token}"
    return {
        "default": base,
        "cu": f"{base}?isp=cu",
        "cm": f"{base}?isp=cm",
        "all_isp": f"{base}?isp=all",
        "no_anytls": f"{base}?no_anytls=1",
        "no_mport": f"{base}?no_mport=1",
        "clash": f"{base}?target=clash",
        "singbox": f"{base}?target=singbox",
    }
