#!/usr/bin/env python3
"""Deterministic multi-user sing-box config renderer, validator, and privileged Unix socket sync worker."""

from __future__ import annotations

import copy
import grp
import hashlib
import json
import os
import pwd
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.common import (
    ALL_PROTOCOLS,
    build_singbox_remote_ruleset,
    resolve_data_dir,
    resolve_db_path,
    resolve_meta_path,
)
from backend.db import SubscriptionDB
from backend.render import VPNGATE_ENTRIES, classify_inbound_protocol, vpngate_variant_uuid

DEFAULT_SOCKET_PATH = Path("/run/sing-box-sync/sync.sock")
DEFAULT_SINGBOX_CONFIG = Path("/etc/sing-box/config.json")
DEFAULT_SINGBOX_BIN = "/usr/bin/sing-box"
MANAGED_SERVER_RULESET_TAGS = {"geoip-private", "geosite-category-ads-all"}


def extract_owner_credentials(singbox_cfg: dict[str, Any]) -> dict[str, Any]:
    """Extract existing single-user credentials cleanly from a pre-migration sing-box config."""
    vless_uuid = ""
    vless_flow = "xtls-rprx-vision"
    vless_ws_uuid = ""
    hy2_password = ""
    anytls_password = ""

    for inbound in singbox_cfg.get("inbounds", []):
        proto = classify_inbound_protocol(inbound)
        users = inbound.get("users") or []
        first = users[0] if users else {}
        if proto == "vless-reality":
            vless_uuid = str(first.get("uuid", ""))
            vless_flow = str(first.get("flow", "xtls-rprx-vision")) or "xtls-rprx-vision"
        elif proto == "vless-ws":
            vless_ws_uuid = str(first.get("uuid", ""))
        elif proto == "hy2":
            hy2_password = str(first.get("password", ""))
        elif proto == "anytls":
            anytls_password = str(first.get("password", ""))

    final_uuid = vless_uuid or vless_ws_uuid
    if not final_uuid or not hy2_password:
        raise ValueError("Missing required vless or hysteria2 credentials in sing-box config")
    return {
        "vless_uuid": final_uuid,
        "vless_flow": vless_flow,
        "hy2_password": hy2_password,
        "anytls_password": anytls_password or hy2_password,
    }


def strip_generated_sections(cfg: dict[str, Any]) -> dict[str, Any]:
    """Extract clean template base config by removing dynamic per-user rules/outbounds and user lists."""
    base = copy.deepcopy(cfg)
    for inbound in base.get("inbounds", []):
        if classify_inbound_protocol(inbound) is not None:
            inbound["users"] = []

    base["outbounds"] = [
        ob for ob in base.get("outbounds", [])
        if not str(ob.get("tag", "")).startswith("direct-u_")
        and not str(ob.get("tag", "")).startswith("vpngate-")
    ]
    if not any(ob.get("tag") == "direct" for ob in base["outbounds"]):
        base["outbounds"].insert(0, {"type": "direct", "tag": "direct"})

    route = base.setdefault("route", {})
    route["rules"] = [
        rule for rule in route.get("rules", [])
        if "auth_user" not in rule and rule.get("rule_set") not in MANAGED_SERVER_RULESET_TAGS
    ]
    if "rule_set" in route:
        remaining_rs = [rs for rs in route.get("rule_set", []) if rs.get("tag") not in MANAGED_SERVER_RULESET_TAGS]
        if remaining_rs:
            route["rule_set"] = remaining_rs
        else:
            route.pop("rule_set", None)
    if "final" not in route:
        route["final"] = "direct"
    return base


def _user_entry_for_protocol(proto: str, user: dict[str, Any], flow: str = "xtls-rprx-vision") -> dict[str, Any]:
    slug = str(user["slug"])
    if proto == "vless-reality":
        return {"name": slug, "uuid": user["vless_uuid"], "flow": flow}
    if proto == "vless-ws":
        return {"name": slug, "uuid": user["vless_uuid"]}
    if proto in ("hy2", "anytls"):
        key = "hy2_password" if proto == "hy2" else "anytls_password"
        return {"name": slug, "password": user[key]}
    raise ValueError(f"Unsupported protocol: {proto}")


def build_singbox_config(
    base_cfg: dict[str, Any],
    active_users: list[dict[str, Any]],
    *,
    clash_api_listen: str = "127.0.0.1:9090",
    clash_api_secret: str,
    reality_flow: str = "xtls-rprx-vision",
    server_adblock: bool = True,
    ruleset_cdn: str = "raw",
    vpngate_entries: list[dict[str, Any]] | None = None,
    vpngate_allowed_slugs: list[str] | None = None,
) -> dict[str, Any]:
    """Render deterministic multi-user sing-box config from template, active users, and clash_api config."""
    cfg = copy.deepcopy(base_cfg)

    experimental = cfg.setdefault("experimental", {})
    experimental["clash_api"] = {
        "external_controller": clash_api_listen,
        "secret": clash_api_secret,
    }

    log_cfg = cfg.setdefault("log", {})
    log_cfg["disabled"] = False
    if not log_cfg.get("level") or log_cfg["level"] in ("warn", "error", "fatal", "panic"):
        log_cfg["level"] = "info"
    log_cfg["timestamp"] = True

    proto_to_tag: dict[str, str] = {}
    for inbound in cfg.get("inbounds", []):
        proto = classify_inbound_protocol(inbound)
        if proto is None:
            continue
        tag = str(inbound.get("tag") or proto)
        proto_to_tag[proto] = tag
        inbound["users"] = [
            _user_entry_for_protocol(proto, user, flow=reality_flow)
            for user in active_users
            if proto in (user.get("allowed_protocols") or ALL_PROTOCOLS)
        ]
        if proto == "vless-reality" and vpngate_entries:
            for user in active_users:
                if proto not in (user.get("allowed_protocols") or ALL_PROTOCOLS):
                    continue
                if vpngate_allowed_slugs is not None and user["slug"] not in vpngate_allowed_slugs:
                    continue
                for entry in vpngate_entries:
                    inbound["users"].append({
                        "name": f"{user['slug']}__{entry['tag']}",
                        "uuid": vpngate_variant_uuid(str(user["vless_uuid"]), entry["tag"]),
                        "flow": reality_flow,
                    })

    base_outbounds = [
        ob for ob in cfg.get("outbounds", [])
        if not str(ob.get("tag", "")).startswith("direct-u_")
        and not str(ob.get("tag", "")).startswith("vpngate-")
    ]
    per_user_outbounds = [
        {"type": "direct", "tag": f"direct-{user['slug']}"}
        for user in active_users
    ]
    vpngate_outbounds = [
        {
            "type": "shadowsocks",
            "tag": f"vpngate-{entry['tag']}",
            "server": str(entry.get("server") or "127.0.0.1"),
            "server_port": int(entry["port"]),
            "method": str(entry.get("method") or "chacha20-ietf-poly1305"),
            "password": str(entry["password"]),
        }
        for entry in (vpngate_entries or [])
    ]
    cfg["outbounds"] = base_outbounds + per_user_outbounds + vpngate_outbounds

    route = cfg.setdefault("route", {})
    base_rules = [
        r for r in route.get("rules", [])
        if "auth_user" not in r and r.get("rule_set") not in MANAGED_SERVER_RULESET_TAGS
    ]

    managed_server_rules: list[dict[str, Any]] = [
        {"rule_set": "geoip-private", "action": "reject"},
    ]
    managed_rule_sets: list[dict[str, Any]] = [
        build_singbox_remote_ruleset(
            "geoip-private",
            "geo/geoip/private.srs",
            download_detour="direct",
            cdn_mode=ruleset_cdn,
        ),
    ]
    if server_adblock:
        managed_server_rules.append({"rule_set": "geosite-category-ads-all", "action": "reject"})
        managed_rule_sets.append(
            build_singbox_remote_ruleset(
                "geosite-category-ads-all",
                "geo/geosite/category-ads-all.srs",
                download_detour="direct",
                cdn_mode=ruleset_cdn,
            )
        )

    existing_custom_rs = [
        rs for rs in route.get("rule_set", [])
        if rs.get("tag") not in MANAGED_SERVER_RULESET_TAGS
    ]
    route["rule_set"] = existing_custom_rs + managed_rule_sets

    user_rules: list[dict[str, Any]] = []
    all_present_protos = set(proto_to_tag.keys())

    for user in active_users:
        slug = str(user["slug"])
        allowed = [p for p in (user.get("allowed_protocols") or ALL_PROTOCOLS) if p in proto_to_tag]
        if not allowed:
            user_rules.append({"auth_user": [slug], "action": "reject"})
            continue
        if set(allowed) >= all_present_protos:
            user_rules.append({
                "auth_user": [slug],
                "action": "route",
                "outbound": f"direct-{slug}",
            })
        else:
            user_rules.append({
                "auth_user": [slug],
                "inbound": [proto_to_tag[p] for p in allowed],
                "action": "route",
                "outbound": f"direct-{slug}",
            })
            user_rules.append({"auth_user": [slug], "action": "reject"})

    vpngate_rules: list[dict[str, Any]] = []
    if vpngate_entries and "vless-reality" in proto_to_tag:
        for entry in vpngate_entries:
            names = [
                f"{user['slug']}__{entry['tag']}"
                for user in active_users
                if "vless-reality" in (user.get("allowed_protocols") or ALL_PROTOCOLS)
                and (vpngate_allowed_slugs is None or user["slug"] in vpngate_allowed_slugs)
            ]
            if names:
                vpngate_rules.append({
                    "auth_user": names,
                    "inbound": [proto_to_tag["vless-reality"]],
                    "action": "route",
                    "outbound": f"vpngate-{entry['tag']}",
                })

    route["rules"] = base_rules + managed_server_rules + vpngate_rules + user_rules
    if "final" not in route:
        route["final"] = "direct"
    return cfg


def render_config_bytes(cfg: dict[str, Any]) -> bytes:
    """Serialize sing-box config deterministically as UTF-8 JSON."""
    return (json.dumps(cfg, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def load_vpngate_entries(meta: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Resolve VPN Gate gateway entries from meta, reading passwords from files.

    meta["vpngate_gateway"] = {"enabled": true, "entries": [
        {"tag": "jp_auto", "port": 2053, "password_file": "/path/sspass.txt"}, ...]}
    Entries not listed fall back to VPNGATE_ENTRIES defaults by tag.
    """
    cfg = meta.get("vpngate_gateway") or {}
    if not cfg.get("enabled"):
        return None
    defaults = {entry["tag"]: entry for entry in VPNGATE_ENTRIES}
    raw_entries = cfg.get("entries") or [
        {"tag": entry["tag"], "port": entry["port"]} for entry in VPNGATE_ENTRIES
    ]
    entries: list[dict[str, Any]] = []
    for raw in raw_entries:
        tag = str(raw.get("tag") or "")
        if tag not in defaults:
            raise ValueError(f"Unknown vpngate entry tag: {tag!r}")
        password = str(raw.get("password") or "")
        if not password and raw.get("password_file"):
            password = Path(str(raw["password_file"])).read_text(encoding="utf-8").strip()
        if not password:
            raise ValueError(f"Missing password for vpngate entry {tag}")
        entries.append({
            "tag": tag,
            "port": int(raw.get("port") or defaults[tag]["port"]),
            "server": str(raw.get("server") or "127.0.0.1"),
            "method": str(raw.get("method") or "chacha20-ietf-poly1305"),
            "password": password,
        })
    return entries or None


def apply_singbox_sync(
    *,
    meta_path: Path,
    db: SubscriptionDB | None = None,
    singbox_bin: str = DEFAULT_SINGBOX_BIN,
    reload_service: bool = True,
    force: bool = False,
) -> dict[str, Any]:
    """Build multi-user sing-box config, run `sing-box check`, atomically replace config, and reload."""
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    data_dir = resolve_data_dir(meta, meta_path)
    database = db or SubscriptionDB(resolve_db_path(meta, meta_path))
    database.preserve_dir_ownership()
    base_path = Path(meta.get("singbox_base_path") or str(data_dir / "singbox.base.json"))
    cfg_path = Path(meta.get("singbox_config_path") or str(DEFAULT_SINGBOX_CONFIG))

    if not base_path.exists():
        raise FileNotFoundError(f"Base sing-box template not found: {base_path}")

    base_cfg = json.loads(base_path.read_text(encoding="utf-8"))
    active_users = database.list_active_users()
    clash_secret = database.ensure_clash_api_secret()
    clash_listen = str(meta.get("clash_api_listen") or "127.0.0.1:9090")
    flow = str(meta.get("reality_flow") or "xtls-rprx-vision")
    server_adblock = bool(meta.get("server_adblock", True))
    ruleset_cdn = "jsdelivr" if str(meta.get("ruleset_cdn", "raw")).lower() in ("jsdelivr", "cdn") else "raw"

    vpngate_entries = load_vpngate_entries(meta)

    rendered = build_singbox_config(
        base_cfg,
        active_users,
        clash_api_listen=clash_listen,
        clash_api_secret=clash_secret,
        reality_flow=flow,
        server_adblock=server_adblock,
        ruleset_cdn=ruleset_cdn,
        vpngate_entries=vpngate_entries,
        vpngate_allowed_slugs=(meta.get("vpngate_gateway") or {}).get("allowed_slugs"),
    )
    payload = render_config_bytes(rendered)
    new_hash = hashlib.sha256(payload).hexdigest()

    old_hash = hashlib.sha256(cfg_path.read_bytes()).hexdigest() if cfg_path.exists() else ""
    if not force and old_hash == new_hash:
        return {
            "ok": True,
            "changed": False,
            "reloaded": False,
            "active_users": len(active_users),
            "sha256": new_hash,
        }

    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cfg_path.with_name(f".{cfg_path.name}.sync.tmp")
    tmp_path.write_bytes(payload)
    try:
        if os.geteuid() == 0:
            try:
                sb_gid = grp.getgrnam("sing-box").gr_gid
                os.chown(tmp_path, 0, sb_gid)
            except KeyError:
                pass
        os.chmod(tmp_path, 0o640)

        check_proc = subprocess.run(
            [singbox_bin, "check", "-c", str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if check_proc.returncode != 0:
            err = (check_proc.stderr or check_proc.stdout).strip()
            raise RuntimeError(f"sing-box check failed: {err}")

        os.replace(tmp_path, cfg_path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    reloaded = False
    if reload_service:
        rel_proc = subprocess.run(["systemctl", "reload", "sing-box"], capture_output=True, text=True, timeout=15)
        if rel_proc.returncode != 0:
            rst_proc = subprocess.run(["systemctl", "restart", "sing-box"], capture_output=True, text=True, timeout=20)
            if rst_proc.returncode != 0:
                err = (rst_proc.stderr or rst_proc.stdout).strip()
                raise RuntimeError(f"Failed reloading/restarting sing-box: {err}")
        reloaded = True

    return {
        "ok": True,
        "changed": True,
        "reloaded": reloaded,
        "active_users": len(active_users),
        "sha256": new_hash,
    }


def trigger_remote_sync(socket_path: Path = DEFAULT_SOCKET_PATH, timeout: float = 20.0) -> dict[str, Any]:
    """Send SYNC request to the privileged sing-box-sync Unix socket worker."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(socket_path))
        sock.sendall(b"SYNC\n")
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    if not raw:
        raise RuntimeError("Empty response from sing-box-sync worker")
    resp = json.loads(raw)
    if not resp.get("ok"):
        raise RuntimeError(resp.get("error") or "Unknown sync error")
    return resp


def serve_sync_daemon(meta_path: Path, socket_path: Path = DEFAULT_SOCKET_PATH) -> None:
    """Run privileged Unix socket daemon executing deterministic DB -> sing-box config sync."""
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    if socket_path.exists():
        socket_path.unlink()

    sync_lock = threading.Lock()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(socket_path))
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    service_group = str(meta.get("service_user") or "ubuntu")
    try:
        uid = pwd.getpwnam("root").pw_uid
        gid = grp.getgrnam(service_group).gr_gid
        os.chown(socket_path, uid, gid)
    except KeyError:
        pass
    os.chmod(socket_path, 0o660)
    srv.listen(16)
    print(f"[info] sing-box-sync listening on {socket_path}", flush=True)

    while True:
        conn, _ = srv.accept()
        with conn:
            try:
                conn.settimeout(10.0)
                cmd = conn.recv(256).decode("utf-8", errors="replace").strip().upper()
                if cmd == "PING":
                    res: dict[str, Any] = {"ok": True, "pong": True}
                elif cmd in ("SYNC", "SYNC FORCE"):
                    with sync_lock:
                        res = apply_singbox_sync(meta_path=meta_path, force=(cmd == "SYNC FORCE"))
                else:
                    res = {"ok": False, "error": f"Unsupported command: {cmd!r}"}
            except Exception as exc:
                print(f"[error] sing-box-sync failed: {exc}", file=sys.stderr, flush=True)
                res = {"ok": False, "error": str(exc)}
            conn.sendall((json.dumps(res) + "\n").encode("utf-8"))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="sing-box multi-user config sync helper")
    parser.add_argument("--meta", default=str(resolve_meta_path()))
    parser.add_argument("--socket", default=os.environ.get("SYNC_SOCKET_PATH", str(DEFAULT_SOCKET_PATH)))
    parser.add_argument("--daemon", action="store_true", help="Run privileged Unix socket worker")
    parser.add_argument("--once", action="store_true", help="Apply config sync directly once and exit")
    parser.add_argument("--no-reload", action="store_true", help="Check and write config without systemctl reload")
    args = parser.parse_args()

    mpath = Path(args.meta)
    if args.daemon:
        serve_sync_daemon(mpath, Path(args.socket))
    elif args.once:
        out = apply_singbox_sync(meta_path=mpath, reload_service=not args.no_reload)
        print(json.dumps(out))
    else:
        parser.print_help()
        sys.exit(2)
