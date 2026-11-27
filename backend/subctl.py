#!/usr/bin/env python3
"""Command-line administration tool (subctl) for multi-user sing-box subscriptions."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.common import (
    ALL_PROTOCOLS,
    build_subscription_urls,
    fmt_bytes,
    fmt_dt,
    fmt_duration,
    load_json,
    now_ts,
    resolve_data_dir,
    resolve_db_path,
    resolve_meta_path,
    write_json_atomic,
)
from backend.db import SubscriptionDB
from backend.singbox_sync import (
    DEFAULT_SOCKET_PATH,
    apply_singbox_sync,
    extract_owner_credentials,
    strip_generated_sections,
    trigger_remote_sync,
)
from backend.telemetry import ClashApiClient, extract_slug_from_connection


def load_context(meta_path: Path) -> tuple[dict[str, Any], SubscriptionDB, ClashApiClient]:
    meta = load_json(meta_path)
    db = SubscriptionDB(resolve_db_path(meta, meta_path))
    clash_url = str(meta.get("clash_api_url") or f"http://{meta.get('clash_api_listen', '127.0.0.1:9090')}")
    clash = ClashApiClient(clash_url, db.ensure_clash_api_secret())
    return meta, db, clash


def sync_config(meta_path: Path, direct: bool = False, no_reload: bool = False) -> dict[str, Any]:
    if direct or os.geteuid() == 0:
        return apply_singbox_sync(meta_path=meta_path, reload_service=not no_reload)
    return trigger_remote_sync(DEFAULT_SOCKET_PATH)


def print_qr_terminal(url: str) -> None:
    qr = shutil.which("qrencode")
    if qr:
        subprocess.run([qr, "-t", "ANSIUTF8", "-m", "1", url], check=False)


def cmd_init(args: argparse.Namespace) -> int:
    meta_path = Path(args.meta)
    meta = load_json(meta_path)
    data_dir = resolve_data_dir(meta, meta_path)
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = resolve_db_path(meta, meta_path)
    base_cfg_path = Path(meta.get("singbox_base_path") or str(data_dir / "singbox.base.json"))
    sb_cfg_path = Path(meta.get("singbox_config_path") or "/etc/sing-box/config.json")

    if sb_cfg_path.exists():
        sb_cfg = load_json(sb_cfg_path)
        owner_creds = extract_owner_credentials(sb_cfg)
        if not base_cfg_path.exists() or args.force_base:
            write_json_atomic(base_cfg_path, strip_generated_sections(sb_cfg))
    elif base_cfg_path.exists():
        base_cfg = load_json(base_cfg_path)
        # Fresh server path: base template exists with empty users; generate fresh owner secrets cleanly.
        existing_db = SubscriptionDB(db_path)
        existing_owner = next((u for u in existing_db.list_users() if u["role"] == "owner"), None)
        if existing_owner:
            owner_creds = {
                "vless_uuid": existing_owner["vless_uuid"],
                "vless_flow": str(meta.get("reality_flow") or "xtls-rprx-vision"),
                "hy2_password": existing_owner["hy2_password"],
                "anytls_password": existing_owner["anytls_password"],
            }
        else:
            import uuid
            owner_creds = {
                "vless_uuid": str(uuid.uuid4()),
                "vless_flow": str(meta.get("reality_flow") or "xtls-rprx-vision"),
                "hy2_password": secrets.token_urlsafe(18),
                "anytls_password": secrets.token_urlsafe(18),
            }
    else:
        raise FileNotFoundError(f"Neither {sb_cfg_path} nor {base_cfg_path} exists")

    db = SubscriptionDB(db_path)
    db.ensure_session_secret()
    clash_secret = db.ensure_clash_api_secret()

    owner = db.upsert_owner(
        sub_token=meta["sub_token"],
        vless_uuid=owner_creds["vless_uuid"],
        hy2_password=owner_creds["hy2_password"],
        anytls_password=owner_creds["anytls_password"],
        display_name=args.owner_name,
    )

    generated_pw = ""
    if not db.get_setting("admin_password_hash") or args.password:
        pw = args.password or secrets.token_urlsafe(14)
        if not args.password:
            generated_pw = pw
        db.set_admin_password(pw, actor="cli-init")

    meta.setdefault("data_dir", str(data_dir))
    meta.setdefault("db_path", str(db_path))
    meta.setdefault("singbox_base_path", str(base_cfg_path))
    meta.setdefault("clash_api_listen", "127.0.0.1:9090")
    meta.setdefault("clash_api_url", "http://127.0.0.1:9090")
    meta.setdefault("admin_path", "/admin")
    meta.setdefault("service_user", "ubuntu")
    meta["reality_flow"] = owner_creds["vless_flow"]
    write_json_atomic(meta_path, meta, mode=0o600)

    sync_res = sync_config(meta_path, direct=args.direct, no_reload=args.no_reload)
    out: dict[str, Any] = {
        "ok": True,
        "owner_slug": owner["slug"],
        "owner_sub_url": build_subscription_urls(meta, owner["sub_token"])["default"],
        "clash_api_listen": meta["clash_api_listen"],
        "clash_api_secret_len": len(clash_secret),
        "admin_url": f"https://{meta['domain']}:{meta.get('cf_port', 8443)}{meta['admin_path']}/",
        "sync": sync_res,
    }
    if generated_pw:
        out["initial_admin_password"] = generated_pw
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_user_add(args: argparse.Namespace) -> int:
    meta_path = Path(args.meta)
    meta, db, _ = load_context(meta_path)
    limit_bytes = int(float(args.gb) * (1024 ** 3)) if args.gb and float(args.gb) > 0 else 0
    ttl_days = int(args.days) if args.days and int(args.days) > 0 else None
    user = db.create_friend(
        display_name=args.name,
        ttl_days=ttl_days,
        start_on_first_use=bool(args.start_on_use),
        traffic_limit_bytes=limit_bytes,
        allowed_protocols=args.protocols,
        note=args.note or "",
        actor="cli",
    )
    sync_res = sync_config(meta_path, direct=args.direct)
    urls = build_subscription_urls(meta, user["sub_token"])
    if args.json:
        print(json.dumps({"ok": True, "user": user, "urls": urls, "sync": sync_res}, indent=2, ensure_ascii=False))
        return 0
    print(f"Created friend #{user['id']} ({user['display_name']}, slug={user['slug']})")
    print(f"Protocols : {', '.join(user['allowed_protocols'])}")
    print(f"Quota     : {fmt_bytes(limit_bytes) if limit_bytes else 'Unlimited'}")
    if ttl_days and args.start_on_use:
        print(f"Expiry    : {ttl_days} days starting on first connection")
    elif user["expires_at"]:
        print(f"Expiry    : {fmt_dt(user['expires_at'])}")
    else:
        print("Expiry    : Never")
    print(f"Sub URL   : {urls['default']}")
    print(f"No AnyTLS : {urls['no_anytls']}")
    print(f"CU / CM   : {urls['cu']}  |  {urls['cm']}")
    if not args.no_qr:
        print("\nQR Code:")
        print_qr_terminal(urls["default"])
    return 0


def cmd_user_list(args: argparse.Namespace) -> int:
    meta, db, clash = load_context(Path(args.meta))
    users = db.list_users(include_owner=True)
    daily = db.get_daily_usage_map(days=7)
    live_conns_count: dict[str, int] = {}
    try:
        for item in (clash.get_connections().get("connections") or []):
            slug = extract_slug_from_connection(item)
            if slug:
                live_conns_count[slug] = live_conns_count.get(slug, 0) + 1
    except Exception:
        pass

    if args.json:
        out = []
        for u in users:
            d = dict(u)
            d["active_connections"] = live_conns_count.get(u["slug"], 0)
            d["today_total_bytes"] = int((daily.get(int(u["id"])) or {}).get("today_upload_bytes", 0)) + int(
                (daily.get(int(u["id"])) or {}).get("today_download_bytes", 0)
            )
            d["urls"] = build_subscription_urls(meta, u["sub_token"])
            out.append(d)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    print(
        f"{'ID':>3} {'Role':<6} {'Name':<14} {'Status':<10} {'Live':>4} "
        f"{'Total':>10} {'Today':>10} {'Active':>8} {'LastSeen':<16} {'Expires':<16}"
    )
    print("-" * 106)
    for u in users:
        d = daily.get(int(u["id"])) or {}
        today_b = int(d.get("today_upload_bytes", 0)) + int(d.get("today_download_bytes", 0))
        live = live_conns_count.get(u["slug"], 0)
        exp_str = "never"
        if u.get("start_on_first_use") and not u.get("first_used_at") and u.get("ttl_days"):
            exp_str = f"on-use+{u['ttl_days']}d"
        elif u.get("expires_at"):
            exp_str = fmt_dt(u["expires_at"])
        name_disp = u["display_name"][:13]
        print(
            f"{u['id']:>3} {u['role']:<6} {name_disp:<14} {u['status']:<10} {live:>4} "
            f"{fmt_bytes(u['total_bytes']):>10} {fmt_bytes(today_b):>10} {fmt_duration(u['active_seconds']):>8} "
            f"{fmt_dt(u.get('last_seen_at')):<16} {exp_str:<16}"
        )
    return 0


def cmd_user_show(args: argparse.Namespace) -> int:
    meta, db, _ = load_context(Path(args.meta))
    u = db.resolve_user(args.target)
    if not u:
        print(f"User not found: {args.target}", file=sys.stderr)
        return 1
    daily = db.get_daily_usage_map(days=7).get(int(u["id"])) or {}
    urls = build_subscription_urls(meta, u["sub_token"])
    out = dict(u)
    out["daily"] = daily
    out["urls"] = urls
    print(json.dumps(out, indent=2, ensure_ascii=False))
    if args.qr:
        print_qr_terminal(urls["default"])
    return 0


def cmd_user_disable(args: argparse.Namespace) -> int:
    meta_path = Path(args.meta)
    _, db, clash = load_context(meta_path)
    u = db.resolve_user(args.target)
    if not u:
        print(f"User not found: {args.target}", file=sys.stderr)
        return 1
    db.set_status(int(u["id"]), "disabled", actor="cli", detail="Disabled via subctl")
    kicked = clash.kick_user_connections(u["slug"])
    sync_res = sync_config(meta_path, direct=args.direct)
    print(f"Disabled {u['display_name']} (#{u['id']}); kicked {kicked} active connection(s); sync={sync_res['changed']}")
    return 0


def cmd_user_enable(args: argparse.Namespace) -> int:
    meta_path = Path(args.meta)
    _, db, _ = load_context(meta_path)
    u = db.resolve_user(args.target)
    if not u:
        print(f"User not found: {args.target}", file=sys.stderr)
        return 1
    uid = int(u["id"])
    if args.days and int(args.days) > 0:
        u = db.update_user(
            uid,
            expires_at=now_ts() + int(args.days) * 86400,
            ttl_days=int(args.days),
            start_on_first_use=False,
            actor="cli",
        )
    updated = db.set_status(uid, "active", actor="cli", detail="Enabled via subctl")
    sync_res = sync_config(meta_path, direct=args.direct)
    print(f"Enabled {updated['display_name']} (#{updated['id']}); sync={sync_res['changed']}")
    return 0


def cmd_user_edit(args: argparse.Namespace) -> int:
    meta_path = Path(args.meta)
    _, db, clash = load_context(meta_path)
    u = db.resolve_user(args.target)
    if not u:
        print(f"User not found: {args.target}", file=sys.stderr)
        return 1
    kwargs: dict[str, Any] = {"actor": "cli"}
    if args.name:
        kwargs["display_name"] = args.name
    if args.protocols:
        kwargs["allowed_protocols"] = args.protocols
    if args.gb is not None:
        kwargs["traffic_limit_bytes"] = int(float(args.gb) * (1024 ** 3)) if float(args.gb) > 0 else 0
    if args.never_expire:
        kwargs["expires_at"] = None
        kwargs["ttl_days"] = None
        kwargs["start_on_first_use"] = False
    elif args.days is not None:
        d = int(args.days)
        kwargs["ttl_days"] = d if d > 0 else None
        kwargs["start_on_first_use"] = False
        kwargs["expires_at"] = (now_ts() + d * 86400) if d > 0 else None
    if args.note is not None:
        kwargs["note"] = args.note

    updated = db.update_user(int(u["id"]), **kwargs)
    if args.protocols:
        clash.kick_user_connections(updated["slug"])
    sync_res = sync_config(meta_path, direct=args.direct)
    print(f"Updated {updated['display_name']} (#{updated['id']}); sync={sync_res['changed']}")
    return 0


def cmd_user_kick(args: argparse.Namespace) -> int:
    _, db, clash = load_context(Path(args.meta))
    u = db.resolve_user(args.target)
    if not u:
        print(f"User not found: {args.target}", file=sys.stderr)
        return 1
    kicked = clash.kick_user_connections(u["slug"])
    print(f"Closed {kicked} active connection(s) for {u['display_name']}")
    return 0


def cmd_user_reset_usage(args: argparse.Namespace) -> int:
    meta_path = Path(args.meta)
    _, db, _ = load_context(meta_path)
    u = db.resolve_user(args.target)
    if not u:
        print(f"User not found: {args.target}", file=sys.stderr)
        return 1
    updated = db.reset_usage(int(u["id"]), actor="cli")
    sync_res = sync_config(meta_path, direct=args.direct)
    print(f"Reset usage for {updated['display_name']}; status={updated['status']}; sync={sync_res['changed']}")
    return 0


def cmd_user_rotate(args: argparse.Namespace) -> int:
    meta_path = Path(args.meta)
    meta, db, clash = load_context(meta_path)
    u = db.resolve_user(args.target)
    if not u:
        print(f"User not found: {args.target}", file=sys.stderr)
        return 1
    updated = db.rotate_credentials(int(u["id"]), token_only=args.token_only, actor="cli")
    if not args.token_only:
        clash.kick_user_connections(updated["slug"])
        sync_config(meta_path, direct=args.direct)
    print(f"New Sub URL: {build_subscription_urls(meta, updated['sub_token'])['default']}")
    return 0


def cmd_user_delete(args: argparse.Namespace) -> int:
    meta_path = Path(args.meta)
    _, db, clash = load_context(meta_path)
    u = db.resolve_user(args.target)
    if not u:
        print(f"User not found: {args.target}", file=sys.stderr)
        return 1
    if not args.yes:
        ans = input(f"Delete friend '{u['display_name']}' (#{u['id']}) permanently? [y/N]: ").strip().lower()
        if ans != "y":
            print("Cancelled")
            return 1
    kicked = clash.kick_user_connections(u["slug"])
    deleted = db.delete_user(int(u["id"]), actor="cli")
    sync_res = sync_config(meta_path, direct=args.direct)
    print(f"Deleted {deleted['display_name']} (#{deleted['id']}); kicked={kicked}; sync={sync_res['changed']}")
    return 0


def cmd_conns(args: argparse.Namespace) -> int:
    _, db, clash = load_context(Path(args.meta))
    users_by_slug = {u["slug"]: u["display_name"] for u in db.list_users(include_owner=True)}
    snap = clash.get_connections()
    conns = snap.get("connections") or []
    print(f"Active connections: {len(conns)} (total up={fmt_bytes(snap.get('uploadTotal', 0))}, down={fmt_bytes(snap.get('downloadTotal', 0))})")
    for c in conns:
        slug = extract_slug_from_connection(c) or "-"
        name = users_by_slug.get(slug, slug)
        md = c.get("metadata") or {}
        dest = md.get("host") or md.get("destinationIP") or ""
        print(
            f"  {c.get('id','')[:8]}  {name:<14} {md.get('type',''):<22} "
            f"{dest}:{md.get('destinationPort','')}  ↑{fmt_bytes(c.get('upload',0))} ↓{fmt_bytes(c.get('download',0))}"
        )
    return 0


def cmd_passwd(args: argparse.Namespace) -> int:
    _, db, _ = load_context(Path(args.meta))
    pw = args.password
    if not pw:
        p1 = getpass.getpass("New Web Admin password (min 8 chars): ")
        p2 = getpass.getpass("Confirm password: ")
        if p1 != p2:
            print("Passwords do not match", file=sys.stderr)
            return 1
        pw = p1
    db.set_admin_password(pw, actor="cli")
    print("Admin password updated cleanly.")
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    res = sync_config(Path(args.meta), direct=args.direct, no_reload=args.no_reload)
    print(json.dumps(res, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="subctl", description="Multi-user sing-box subscription manager")
    p.add_argument("--meta", default=str(resolve_meta_path()), help="Path to meta.json")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Migrate existing owner config and initialize multi-user DB")
    p_init.add_argument("--password", help="Set initial admin password (auto-generates random if omitted)")
    p_init.add_argument("--owner-name", default="本人 (Owner)")
    p_init.add_argument("--force-base", action="store_true")
    p_init.add_argument("--direct", action="store_true")
    p_init.add_argument("--no-reload", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_user = sub.add_parser("user", help="Manage owner/friend accounts")
    usub = p_user.add_subparsers(dest="ucmd", required=True)

    pa = usub.add_parser("add", help="Create a new friend subscription link")
    pa.add_argument("name", help="Friend display name")
    pa.add_argument("--days", type=int, default=30, help="Validity days (0 = never expire)")
    pa.add_argument("--start-on-use", action="store_true", help="Start countdown on first proxy connection")
    pa.add_argument("--gb", type=float, default=0, help="Traffic quota in GB (0 = unlimited)")
    pa.add_argument("--protocols", default="all", help=f"Comma-separated from {','.join(ALL_PROTOCOLS)} or 'all'")
    pa.add_argument("--note", default="")
    pa.add_argument("--no-qr", action="store_true")
    pa.add_argument("--json", action="store_true")
    pa.add_argument("--direct", action="store_true")
    pa.set_defaults(func=cmd_user_add)

    pl = usub.add_parser("list", help="List all users with usage and active duration")
    pl.add_argument("--json", action="store_true")
    pl.set_defaults(func=cmd_user_list)

    ps = usub.add_parser("show", help="Show detailed user info & URLs")
    ps.add_argument("target", help="User ID, slug, or display name")
    ps.add_argument("--qr", action="store_true")
    ps.set_defaults(func=cmd_user_show)

    pd = usub.add_parser("disable", help="Disable user, kick active sessions, remove from sing-box")
    pd.add_argument("target")
    pd.add_argument("--direct", action="store_true")
    pd.set_defaults(func=cmd_user_disable)

    pe = usub.add_parser("enable", help="Re-enable user (optionally extend validity)")
    pe.add_argument("target")
    pe.add_argument("--days", type=int, default=0)
    pe.add_argument("--direct", action="store_true")
    pe.set_defaults(func=cmd_user_enable)

    ped = usub.add_parser("edit", help="Edit friend quotas, protocols, or display name")
    ped.add_argument("target")
    ped.add_argument("--name")
    ped.add_argument("--days", type=int)
    ped.add_argument("--never-expire", action="store_true")
    ped.add_argument("--gb", type=float)
    ped.add_argument("--protocols")
    ped.add_argument("--note")
    ped.add_argument("--direct", action="store_true")
    ped.set_defaults(func=cmd_user_edit)

    pk = usub.add_parser("kick", help="Close active connections for a user without disabling")
    pk.add_argument("target")
    pk.set_defaults(func=cmd_user_kick)

    pr = usub.add_parser("reset-usage", help="Reset traffic and active duration counters")
    pr.add_argument("target")
    pr.add_argument("--direct", action="store_true")
    pr.set_defaults(func=cmd_user_reset_usage)

    prot = usub.add_parser("rotate", help="Rotate subscription token (and optionally node passwords/UUID)")
    prot.add_argument("target")
    prot.add_argument("--token-only", action="store_true")
    prot.add_argument("--direct", action="store_true")
    prot.set_defaults(func=cmd_user_rotate)

    pdel = usub.add_parser("delete", help="Permanently delete a friend account")
    pdel.add_argument("target")
    pdel.add_argument("-y", "--yes", action="store_true")
    pdel.add_argument("--direct", action="store_true")
    pdel.set_defaults(func=cmd_user_delete)

    pc = sub.add_parser("conns", help="Show live active connections per user")
    pc.set_defaults(func=cmd_conns)

    pp = sub.add_parser("passwd", help="Update Web Admin login password")
    pp.add_argument("--password")
    pp.set_defaults(func=cmd_passwd)

    psync = sub.add_parser("sync", help="Force sync SQLite state into /etc/sing-box/config.json")
    psync.add_argument("--direct", action="store_true")
    psync.add_argument("--no-reload", action="store_true")
    psync.set_defaults(func=cmd_sync)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
