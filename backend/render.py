#!/usr/bin/env python3
"""Multi-client subscription payload renderers (sing-box 1.11/1.12+, Mihomo/Clash YAML, URIs)."""

from __future__ import annotations

import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote

from backend.common import ALL_PROTOCOLS, build_singbox_remote_ruleset, load_json, resolve_cache_path, ruleset_url

SINGBOX_UA_MARKERS = ("sing-box", "sfi", "sfm", "sfa", "sft")
CLASH_UA_MARKERS = ("clash", "mihomo", "stash", "flclash", "verge", "nyanpasu")
SINGBOX_CORE_VER_RE = re.compile(r"sing-box[/\s]+(\d+)\.(\d+)", re.IGNORECASE)
# VPN Gate home-broadband gateway entries (deep merge): each entry is exposed to
# clients as an extra VLESS-REALITY node whose derived UUID routes server-side
# to the local gateway container's Shadowsocks inbound on 127.0.0.1:<port>.
# The gateway ports are never published; clients only see the existing entry.
VPNGATE_ENTRIES: tuple[dict[str, Any], ...] = (
    {"tag": "jp_auto", "name": "日韩家宽-自动池", "port": 2053},
    {"tag": "jp_pin", "name": "日本家宽-钉死", "port": 2054},
    {"tag": "jp_pin2", "name": "日本家宽-钉死2", "port": 2056},
    {"tag": "jp_pin3", "name": "日本家宽-钉死3", "port": 2057},
    {"tag": "kr_pin", "name": "韩国家宽-钉死", "port": 2055},
    {"tag": "kr_pin2", "name": "韩国家宽-钉死2", "port": 2058},
    {"tag": "kr_pin3", "name": "韩国家宽-钉死3", "port": 2059},
)


def vpngate_enabled(meta: dict[str, Any]) -> bool:
    cfg = meta.get("vpngate_gateway") or {}
    return bool(cfg.get("enabled"))


def vpngate_variant_uuid(base_uuid: str, entry_tag: str) -> str:
    """Derive a stable per-entry UUID from the user's own VLESS UUID."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"vpngate:{entry_tag}:{base_uuid}"))


def vpngate_variants(meta: dict[str, Any], state: dict[str, Any]) -> list[dict[str, str]]:
    """Return gateway entry variants for this user, or [] when disabled/no REALITY."""
    vless = state.get("vless")
    if not vless or not vpngate_enabled(meta):
        return []
    allowed = (meta.get("vpngate_gateway") or {}).get("allowed_slugs")
    if allowed is not None and state.get("slug") not in allowed:
        return []
    return [
        {
            "tag": entry["tag"],
            "name": entry["name"],
            "uuid": vpngate_variant_uuid(vless["uuid"], entry["tag"]),
        }
        for entry in VPNGATE_ENTRIES
    ]


VALID_TARGETS = {
    "singbox": "singbox",
    "sing-box": "singbox",
    "clash": "clash",
    "mihomo": "clash",
    "base64": "base64",
    "v2ray": "base64",
    "uri": "uri",
}


def classify_inbound_protocol(inbound: dict[str, Any]) -> str | None:
    """Map a sing-box inbound definition to one of our canonical protocol keys."""
    itype = inbound.get("type")
    if itype == "vless":
        tls = inbound.get("tls", {})
        if tls.get("reality", {}).get("enabled"):
            return "vless-reality"
        if inbound.get("transport", {}).get("type") == "ws":
            return "vless-ws"
    elif itype == "hysteria2":
        return "hy2"
    elif itype == "anytls":
        return "anytls"
    return None


def yaml_str(value: str) -> str:
    """Serialize a string as a safe double-quoted YAML scalar."""
    return json.dumps(value, ensure_ascii=False)


def parse_inbound_metadata(cfg: dict[str, Any], default_flow: str = "xtls-rprx-vision") -> dict[str, Any]:
    """Extract server-side inbound ports/SNI/obfs/WS paths without requiring populated user arrays."""
    vless_meta: dict[str, Any] | None = None
    vless_ws_meta: dict[str, Any] | None = None
    hy2_meta: dict[str, Any] | None = None
    anytls_meta: dict[str, Any] | None = None

    for inbound in cfg.get("inbounds", []):
        proto = classify_inbound_protocol(inbound)
        tls = inbound.get("tls", {})
        users = inbound.get("users") or []
        first = users[0] if users else {}
        if proto == "vless-reality" and vless_meta is None:
            reality = tls.get("reality", {})
            short_ids = reality.get("short_id") or [""]
            vless_meta = {
                "port": int(inbound.get("listen_port", 443)),
                "flow": str(first.get("flow") or default_flow or "xtls-rprx-vision"),
                "sni": tls.get("server_name", ""),
                "short_id": short_ids[0] if isinstance(short_ids, list) else str(short_ids),
            }
        elif proto == "vless-ws" and vless_ws_meta is None:
            transport = inbound.get("transport", {})
            vless_ws_meta = {
                "path": transport.get("path", "/ws"),
            }
        elif proto == "hy2" and hy2_meta is None:
            obfs = inbound.get("obfs", {})
            hy2_meta = {
                "port": int(inbound.get("listen_port", 443)),
                "obfs_type": obfs.get("type", ""),
                "obfs_password": obfs.get("password", ""),
                "sni": tls.get("server_name", ""),
            }
        elif proto == "anytls" and anytls_meta is None:
            anytls_meta = {
                "port": int(inbound.get("listen_port", 8444)),
                "sni": tls.get("server_name", ""),
            }

    return {
        "vless": vless_meta,
        "vless_ws": vless_ws_meta,
        "hy2": hy2_meta,
        "anytls": anytls_meta,
    }


def build_user_protocol_state(inbound_meta: dict[str, Any], user: dict[str, Any]) -> dict[str, Any]:
    """Combine server inbound metadata with one user's isolated credentials and protocol ACL."""
    allowed = set(user.get("allowed_protocols") or ALL_PROTOCOLS)
    state: dict[str, Any] = {
        "slug": user.get("slug"),
        "vless": None,
        "vless_ws": None,
        "hy2": None,
        "anytls": None,
    }
    if "vless-reality" in allowed and inbound_meta.get("vless"):
        state["vless"] = {**inbound_meta["vless"], "uuid": user["vless_uuid"]}
    if "vless-ws" in allowed and inbound_meta.get("vless_ws"):
        state["vless_ws"] = {**inbound_meta["vless_ws"], "uuid": user["vless_uuid"]}
    if "hy2" in allowed and inbound_meta.get("hy2"):
        state["hy2"] = {**inbound_meta["hy2"], "password": user["hy2_password"]}
    if "anytls" in allowed and inbound_meta.get("anytls"):
        state["anytls"] = {**inbound_meta["anytls"], "password": user["anytls_password"]}
    return state


def format_subscription_userinfo(user: dict[str, Any]) -> str:
    """Format Clash / Shadowrocket standard Subscription-Userinfo header value."""
    parts = [
        f"upload={int(user.get('upload_bytes') or 0)}",
        f"download={int(user.get('download_bytes') or 0)}",
    ]
    limit = int(user.get("traffic_limit_bytes") or 0)
    if limit > 0:
        parts.append(f"total={limit}")
    if user.get("expires_at"):
        parts.append(f"expire={int(user['expires_at'])}")
    return "; ".join(parts)


def detect_target(query: dict[str, list[str]], user_agent: str) -> str:
    """Resolve response format from explicit ?target= override or client User-Agent."""
    requested = (query.get("target") or [""])[0].strip().lower()
    if requested in VALID_TARGETS:
        return VALID_TARGETS[requested]

    ua = user_agent.lower()
    if any(marker in ua for marker in SINGBOX_UA_MARKERS):
        return "singbox"
    if any(marker in ua for marker in CLASH_UA_MARKERS):
        return "clash"
    return "base64"


def detect_singbox_modern(query: dict[str, list[str]], user_agent: str) -> bool:
    """Return True if client sing-box core supports 1.12+ typed DNS & AnyTLS."""
    ver_override = (query.get("singbox_ver") or [""])[0].strip()
    if ver_override:
        match = re.match(r"^(\d+)\.(\d+)", ver_override)
        if match:
            return (int(match.group(1)), int(match.group(2))) >= (1, 12)

    match = SINGBOX_CORE_VER_RE.search(user_agent)
    if match:
        return (int(match.group(1)), int(match.group(2))) >= (1, 12)
    return True


def should_include_anytls(query: dict[str, list[str]], state: dict[str, Any]) -> bool:
    """Check whether AnyTLS is permitted for the user and not disabled by ?no_anytls=1."""
    if not state.get("anytls"):
        return False
    flag = (query.get("no_anytls") or [""])[0].strip().lower()
    return flag not in ("1", "true", "yes")


def resolve_cf_endpoints(
    query: dict[str, list[str]],
    meta: dict[str, Any],
    meta_path: Path,
) -> list[dict[str, str]]:
    """Build ordered Cloudflare endpoints: dynamic preferred IPs + dynamic domain fallback."""
    cf_host = meta.get("cf_domain") or meta["domain"]
    endpoints: list[dict[str, str]] = []

    manual_ips = (query.get("cf_ip") or [""])[0].strip()
    if manual_ips:
        for idx, raw_ip in enumerate(manual_ips.split(","), start=1):
            ip_val = raw_ip.strip()
            if ip_val and not any(ch.isspace() for ch in ip_val):
                endpoints.append({
                    "tag": f"vless-cf-{idx}",
                    "name": f"Oracle-CF-{idx}",
                    "server": ip_val,
                })
    else:
        cache_path = resolve_cache_path(meta, meta_path)
        isp_pref = (query.get("isp") or [meta.get("default_cf_isp", "ct")])[0].strip().upper()
        limit = int(meta.get("cf_ips_limit", 3))
        if cache_path.exists():
            try:
                cache_data = load_json(cache_path)
                lines = cache_data.get("lines", {})
                selected_isps = ("CT", "CU", "CM") if isp_pref == "ALL" else (
                    (isp_pref,) if isp_pref in ("CT", "CU", "CM") else ("CT",)
                )
                seen_ips: set[str] = set()
                for isp in selected_isps:
                    per_isp = 2 if isp_pref == "ALL" else limit
                    for idx, item in enumerate(lines.get(isp, [])[:per_isp], start=1):
                        ip_val = str(item.get("ip", "")).strip()
                        if ip_val and ip_val not in seen_ips:
                            seen_ips.add(ip_val)
                            endpoints.append({
                                "tag": f"vless-cf-{isp.lower()}-{idx}",
                                "name": f"Oracle-CF-{isp}-{idx}",
                                "server": ip_val,
                            })
            except Exception as exc:
                print(f"[warn] failed reading cf_ips_cache: {exc}", file=sys.stderr, flush=True)

    endpoints.append({
        "tag": "vless-cf-domain",
        "name": "Oracle-VLESS-CF",
        "server": cf_host,
    })
    return endpoints


def effective_meta(query: dict[str, list[str]], meta: dict[str, Any], meta_path: Path) -> dict[str, Any]:
    """Return a copy of meta with ?no_mport=1, ?cf_port=, ?adblock=, ?ruleset_cdn=, and CF endpoints."""
    updated = dict(meta)
    flag = (query.get("no_mport") or [""])[0].strip().lower()
    if flag in ("1", "true", "yes"):
        updated["hy2_ports"] = ""

    cf_port = (query.get("cf_port") or [""])[0].strip()
    if cf_port.isdigit() and 1 <= int(cf_port) <= 65535:
        updated["cf_port"] = int(cf_port)

    adblock_param = (query.get("adblock") or [""])[0].strip().lower()
    if adblock_param in ("0", "false", "no"):
        updated["adblock"] = False
    elif adblock_param in ("1", "true", "yes"):
        updated["adblock"] = True
    else:
        updated["adblock"] = bool(meta.get("adblock", True))

    cdn_param = (query.get("ruleset_cdn") or [str(meta.get("ruleset_cdn", "raw"))])[0].strip().lower()
    updated["ruleset_cdn"] = "jsdelivr" if cdn_param in ("jsdelivr", "cdn") else "raw"

    updated["cf_endpoints"] = resolve_cf_endpoints(query, updated, meta_path)
    return updated


def build_uris(meta: dict[str, Any], state: dict[str, Any], include_anytls: bool) -> list[str]:
    """Build standard Shadowrocket/v2rayN/NekoBox share URIs for allowed protocols."""
    domain = meta["domain"]
    public_ip = meta["public_ip"]
    uris: list[str] = []

    vless_ws = state.get("vless_ws")
    if vless_ws:
        cf_host = meta.get("cf_domain") or domain
        cf_port = int(meta.get("cf_port", 8443))
        for ep in meta.get("cf_endpoints", []):
            uris.append(
                f"vless://{quote(vless_ws['uuid'], safe='')}@{ep['server']}:{cf_port}"
                f"?encryption=none&security=tls&sni={quote(cf_host)}&fp=chrome"
                f"&type=ws&path={quote(vless_ws['path'], safe='')}"
                f"&host={quote(cf_host)}#{quote(ep['name'])}"
            )

    if include_anytls and state.get("anytls"):
        anytls = state["anytls"]
        anytls_sni = anytls["sni"] or domain
        uris.append(
            f"anytls://{quote(anytls['password'], safe='')}@{public_ip}:{anytls['port']}/"
            f"?sni={quote(anytls_sni)}&fp=chrome&insecure=0#Oracle-AnyTLS"
        )

    hy2 = state.get("hy2")
    if hy2:
        hy2_ports = meta.get("hy2_ports", "")
        hy2_sni = hy2["sni"] or domain
        hy2_params = []
        if hy2_ports:
            hy2_params.append(f"mport={quote(hy2_ports, safe='-:,')}")
        if hy2["obfs_type"] and hy2["obfs_password"]:
            hy2_params.append(f"obfs={quote(hy2['obfs_type'])}")
            hy2_params.append(f"obfs-password={quote(hy2['obfs_password'], safe='')}")
        hy2_params.append(f"sni={quote(hy2_sni)}")
        uris.append(
            f"hysteria2://{quote(hy2['password'], safe='')}@{public_ip}:{hy2['port']}/"
            f"?{'&'.join(hy2_params)}#Oracle-Hysteria2"
        )

    vless = state.get("vless")
    if vless:
        uris.append(
            f"vless://{quote(vless['uuid'], safe='')}@{public_ip}:{vless['port']}"
            f"?encryption=none&flow={quote(vless['flow'])}&security=reality"
            f"&sni={quote(vless['sni'])}&fp=chrome"
            f"&pbk={quote(meta['reality_public_key'], safe='')}"
            f"&sid={quote(vless['short_id'], safe='')}&type=tcp#Oracle-VLESS-REALITY"
        )
        for variant in vpngate_variants(meta, state):
            uris.append(
                f"vless://{quote(variant['uuid'], safe='')}@{public_ip}:{vless['port']}"
                f"?encryption=none&flow={quote(vless['flow'])}&security=reality"
                f"&sni={quote(vless['sni'])}&fp=chrome"
                f"&pbk={quote(meta['reality_public_key'], safe='')}"
                f"&sid={quote(vless['short_id'], safe='')}&type=tcp#{quote(variant['name'])}"
            )

    if not uris:
        raise ValueError("No enabled protocols remain for requested subscription filters")
    return uris


def build_singbox_json(
    meta: dict[str, Any],
    state: dict[str, Any],
    include_anytls: bool,
    modern_112_plus: bool,
) -> bytes:
    """Build a sing-box client configuration JSON for either 1.11.x or 1.12+ cores."""
    domain = meta["domain"]
    public_ip = meta["public_ip"]
    proxy_tags: list[str] = []
    proxy_outbounds: list[dict[str, Any]] = []
    cf_tags: list[str] = []

    vless_ws = state.get("vless_ws")
    if vless_ws:
        cf_host = meta.get("cf_domain") or domain
        cf_port = int(meta.get("cf_port", 8443))
        for ep in meta.get("cf_endpoints", []):
            cf_tags.append(ep["tag"])
            proxy_outbounds.append({
                "type": "vless",
                "tag": ep["tag"],
                "server": ep["server"],
                "server_port": cf_port,
                "uuid": vless_ws["uuid"],
                "tls": {
                    "enabled": True,
                    "server_name": cf_host,
                    "utls": {
                        "enabled": True,
                        "fingerprint": "chrome",
                    },
                },
                "transport": {
                    "type": "ws",
                    "path": vless_ws["path"],
                    "headers": {
                        "Host": cf_host,
                    },
                },
            })

    if len(cf_tags) > 1:
        proxy_tags.append("cf-auto")
        proxy_outbounds.insert(0, {
            "type": "urltest",
            "tag": "cf-auto",
            "outbounds": cf_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m",
            "tolerance": 50,
        })
    proxy_tags.extend(cf_tags)

    if modern_112_plus and include_anytls and state.get("anytls"):
        anytls = state["anytls"]
        anytls_sni = anytls["sni"] or domain
        proxy_tags.append("anytls-out")
        proxy_outbounds.append({
            "type": "anytls",
            "tag": "anytls-out",
            "server": public_ip,
            "server_port": anytls["port"],
            "password": anytls["password"],
            "idle_session_check_interval": "30s",
            "idle_session_timeout": "30s",
            "min_idle_session": 5,
            "tls": {
                "enabled": True,
                "server_name": anytls_sni,
                "utls": {
                    "enabled": True,
                    "fingerprint": "chrome",
                },
            },
        })

    hy2 = state.get("hy2")
    if hy2:
        hy2_sni = hy2["sni"] or domain
        hy2_outbound: dict[str, Any] = {
            "type": "hysteria2",
            "tag": "hy2-out",
            "server": public_ip,
            "password": hy2["password"],
            "tls": {
                "enabled": True,
                "server_name": hy2_sni,
            },
        }
        if meta.get("hy2_ports"):
            hy2_outbound["server_ports"] = [meta["hy2_ports"].replace("-", ":")]
            hy2_outbound["hop_interval"] = meta.get("hy2_hop_interval", "30s")
        else:
            hy2_outbound["server_port"] = hy2["port"]
        if hy2["obfs_type"] and hy2["obfs_password"]:
            hy2_outbound["obfs"] = {
                "type": hy2["obfs_type"],
                "password": hy2["obfs_password"],
            }
        proxy_tags.append("hy2-out")
        proxy_outbounds.append(hy2_outbound)

    vless = state.get("vless")
    if vless:
        vless_outbound = {
            "type": "vless",
            "tag": "vless-reality-out",
            "server": public_ip,
            "server_port": vless["port"],
            "uuid": vless["uuid"],
            "flow": vless["flow"],
            "tls": {
                "enabled": True,
                "server_name": vless["sni"],
                "utls": {
                    "enabled": True,
                    "fingerprint": "chrome",
                },
                "reality": {
                    "enabled": True,
                    "public_key": meta["reality_public_key"],
                    "short_id": vless["short_id"],
                },
            },
        }
        proxy_tags.append("vless-reality-out")
        proxy_outbounds.append(vless_outbound)
        for variant in vpngate_variants(meta, state):
            tag = f"vpngate-{variant['tag']}-out"
            proxy_tags.append(tag)
            proxy_outbounds.append({
                **vless_outbound,
                "tag": tag,
                "uuid": variant["uuid"],
            })

    if not proxy_tags:
        raise ValueError("No enabled protocols remain for requested sing-box profile")

    selector_outbound = {
        "type": "selector",
        "tag": "proxy",
        "outbounds": proxy_tags,
        "default": proxy_tags[0],
    }

    direct_nodes = [t for t in proxy_tags if t in ("vless-reality-out", "anytls-out", "hy2-out")]
    ai_outbounds: list[str] = []
    for cand in [*direct_nodes, "proxy", *proxy_tags]:
        if cand not in ai_outbounds:
            ai_outbounds.append(cand)
    ai_outbound = {
        "type": "selector",
        "tag": "ai",
        "outbounds": ai_outbounds,
        "default": direct_nodes[0] if direct_nodes else "proxy",
    }

    adblock = bool(meta.get("adblock", True))
    cdn_mode = str(meta.get("ruleset_cdn") or "raw")
    download_detour = "direct" if cdn_mode == "jsdelivr" else "proxy"

    dns_rules: list[dict[str, Any]] = []
    if adblock:
        dns_rules.append({"rule_set": "geosite-category-ads-all", "action": "reject"})
    dns_rules.append({
        "rule_set": ["geosite-private", "geosite-apple-cn", "geosite-microsoft@cn", "geosite-cn"],
        "server": "local",
    })

    if modern_112_plus:
        dns_block: dict[str, Any] = {
            "servers": [
                {"tag": "local", "type": "local"},
                {"tag": "remote", "type": "https", "server": "1.1.1.1", "detour": "proxy"},
            ],
            "rules": dns_rules,
            "final": "remote",
            "strategy": "prefer_ipv4",
        }
    else:
        dns_block = {
            "servers": [
                {"tag": "local", "address": "local", "detour": "direct"},
                {
                    "tag": "remote",
                    "address": "https://1.1.1.1/dns-query",
                    "address_resolver": "local",
                    "detour": "proxy",
                },
            ],
            "rules": [
                {"outbound": "any", "server": "local"},
                *dns_rules,
            ],
            "final": "remote",
            "strategy": "prefer_ipv4",
        }

    route_rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"clash_mode": "direct", "outbound": "direct"},
        {"clash_mode": "global", "outbound": "proxy"},
        {"rule_set": "geosite-private", "outbound": "direct"},
        {"ip_is_private": True, "outbound": "direct"},
        {"rule_set": "geoip-private", "outbound": "direct"},
    ]
    if adblock:
        route_rules.append({"rule_set": "geosite-category-ads-all", "action": "reject"})
    route_rules.extend([
        {"rule_set": "geosite-category-ai-!cn", "outbound": "ai"},
        {"rule_set": ["geosite-telegram", "geoip-telegram"], "outbound": "proxy"},
        {"rule_set": ["geosite-apple-cn", "geosite-microsoft@cn", "geosite-cn", "geoip-cn"], "outbound": "direct"},
        {"rule_set": "geosite-geolocation-!cn", "outbound": "proxy"},
    ])

    ruleset_specs: list[tuple[str, str]] = [
        ("geosite-private", "geo/geosite/private.srs"),
        ("geosite-apple-cn", "geo/geosite/apple-cn.srs"),
        ("geosite-microsoft@cn", "geo/geosite/microsoft@cn.srs"),
        ("geosite-cn", "geo/geosite/cn.srs"),
        ("geosite-category-ai-!cn", "geo/geosite/category-ai-!cn.srs"),
        ("geosite-telegram", "geo/geosite/telegram.srs"),
        ("geosite-geolocation-!cn", "geo/geosite/geolocation-!cn.srs"),
        ("geoip-private", "geo/geoip/private.srs"),
        ("geoip-cn", "geo/geoip/cn.srs"),
        ("geoip-telegram", "geo/geoip/telegram.srs"),
    ]
    if adblock:
        ruleset_specs.insert(1, ("geosite-category-ads-all", "geo/geosite/category-ads-all.srs"))

    route_block: dict[str, Any] = {
        "rules": route_rules,
        "rule_set": [
            build_singbox_remote_ruleset(tag, rel_path, download_detour=download_detour, cdn_mode=cdn_mode)
            for tag, rel_path in ruleset_specs
        ],
        "final": "proxy",
        "auto_detect_interface": True,
    }
    if modern_112_plus:
        route_block["default_domain_resolver"] = "local"

    cfg = {
        "log": {
            "level": "info",
            "timestamp": True,
        },
        "dns": dns_block,
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "auto_route": True,
                "strict_route": True,
            },
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 10808,
            },
        ],
        "outbounds": [
            selector_outbound,
            ai_outbound,
            *proxy_outbounds,
            {"type": "direct", "tag": "direct"},
        ],
        "route": route_block,
    }
    return (json.dumps(cfg, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def parse_hop_seconds(raw: str) -> int:
    """Convert duration strings like '30s' to integer seconds for Mihomo YAML."""
    cleaned = str(raw).strip().lower()
    if cleaned.endswith("s"):
        cleaned = cleaned[:-1]
    return int(cleaned) if cleaned.isdigit() else 30


def build_clash_yaml(meta: dict[str, Any], state: dict[str, Any], include_anytls: bool) -> bytes:
    """Build a Mihomo / Clash Meta / Clash Verge Rev / Stash / FlClash YAML config."""
    domain = meta["domain"]
    public_ip = meta["public_ip"]
    hy2_ports = meta.get("hy2_ports", "")
    hop_sec = parse_hop_seconds(meta.get("hy2_hop_interval", "30s"))

    lines = [
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "unified-delay: true",
        "global-client-fingerprint: chrome",
        "dns:",
        "  enable: true",
        "  ipv6: false",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  respect-rules: true",
        "  proxy-server-nameserver:",
        "    - https://223.5.5.5/dns-query",
        "    - https://119.29.29.29/dns-query",
        "  default-nameserver:",
        "    - 223.5.5.5",
        "    - 119.29.29.29",
        "  nameserver:",
        "    - https://1.1.1.1/dns-query",
        "    - https://dns.google/dns-query",
        "  nameserver-policy:",
        '    "rule-set:private_domain,apple_cn,microsoft_cn,cn_domain":',
        "      - https://223.5.5.5/dns-query",
        "      - https://119.29.29.29/dns-query",
        "proxies:",
    ]

    node_names: list[str] = []
    vless_ws = state.get("vless_ws")
    if vless_ws:
        cf_host = meta.get("cf_domain") or domain
        cf_port = int(meta.get("cf_port", 8443))
        for ep in meta.get("cf_endpoints", []):
            node_names.append(ep["name"])
            lines.extend([
                f"  - name: {yaml_str(ep['name'])}",
                "    type: vless",
                f"    server: {yaml_str(ep['server'])}",
                f"    port: {cf_port}",
                f"    uuid: {yaml_str(vless_ws['uuid'])}",
                "    tls: true",
                "    udp: true",
                f"    servername: {yaml_str(cf_host)}",
                "    client-fingerprint: chrome",
                "    network: ws",
                "    ws-opts:",
                f"      path: {yaml_str(vless_ws['path'])}",
                "      headers:",
                f"        Host: {yaml_str(cf_host)}",
            ])

    if include_anytls and state.get("anytls"):
        anytls = state["anytls"]
        anytls_sni = anytls["sni"] or domain
        node_names.append("Oracle-AnyTLS")
        lines.extend([
            '  - name: "Oracle-AnyTLS"',
            "    type: anytls",
            f"    server: {yaml_str(public_ip)}",
            f"    port: {anytls['port']}",
            f"    password: {yaml_str(anytls['password'])}",
            f"    sni: {yaml_str(anytls_sni)}",
            "    skip-cert-verify: false",
            "    udp: true",
            "    client-fingerprint: chrome",
            "    idle-session-check-interval: 30",
            "    idle-session-timeout: 60",
            "    min-idle-session: 4",
        ])

    hy2 = state.get("hy2")
    if hy2:
        hy2_sni = hy2["sni"] or domain
        node_names.append("Oracle-Hysteria2")
        lines.extend([
            '  - name: "Oracle-Hysteria2"',
            "    type: hysteria2",
            f"    server: {yaml_str(public_ip)}",
            f"    port: {hy2['port']}",
        ])
        if hy2_ports:
            lines.append(f"    ports: {yaml_str(hy2_ports)}")
            lines.append(f"    hop-interval: {hop_sec}")
        lines.append(f"    password: {yaml_str(hy2['password'])}")
        if hy2["obfs_type"] and hy2["obfs_password"]:
            lines.append(f"    obfs: {hy2['obfs_type']}")
            lines.append(f"    obfs-password: {yaml_str(hy2['obfs_password'])}")
        lines.extend([
            f"    sni: {yaml_str(hy2_sni)}",
            "    skip-cert-verify: false",
            "    alpn:",
            "      - h3",
        ])

    vless = state.get("vless")
    if vless:
        node_names.append("Oracle-VLESS-REALITY")
        lines.extend([
            '  - name: "Oracle-VLESS-REALITY"',
            "    type: vless",
            f"    server: {yaml_str(public_ip)}",
            f"    port: {vless['port']}",
            f"    uuid: {yaml_str(vless['uuid'])}",
            "    network: tcp",
            "    udp: true",
            "    tls: true",
            f"    flow: {vless['flow']}",
            f"    servername: {yaml_str(vless['sni'])}",
            "    client-fingerprint: chrome",
            "    reality-opts:",
            f"      public-key: {yaml_str(meta['reality_public_key'])}",
            f"      short-id: {yaml_str(vless['short_id'])}",
        ])

    home_node_names: list[str] = []
    if vless:
        for variant in vpngate_variants(meta, state):
            home_node_names.append(variant["name"])
            lines.extend([
                f"  - name: {yaml_str(variant['name'])}",
                "    type: vless",
                f"    server: {yaml_str(public_ip)}",
                f"    port: {vless['port']}",
                f"    uuid: {yaml_str(variant['uuid'])}",
                "    network: tcp",
                "    udp: true",
                "    tls: true",
                f"    flow: {vless['flow']}",
                f"    servername: {yaml_str(vless['sni'])}",
                "    client-fingerprint: chrome",
                "    reality-opts:",
                f"      public-key: {yaml_str(meta['reality_public_key'])}",
                f"      short-id: {yaml_str(vless['short_id'])}",
            ])

    if not node_names:
        raise ValueError("No enabled protocols remain for requested Clash profile")

    adblock = bool(meta.get("adblock", True))
    cdn_mode = str(meta.get("ruleset_cdn") or "raw")
    provider_proxy = "DIRECT" if cdn_mode == "jsdelivr" else "PROXY"

    direct_clash_nodes = [n for n in node_names if n in ("Oracle-VLESS-REALITY", "Oracle-AnyTLS", "Oracle-Hysteria2")]
    ai_clash_proxies: list[str] = []
    for cand in [*direct_clash_nodes, "PROXY", "AUTO", *node_names]:
        if cand not in ai_clash_proxies:
            ai_clash_proxies.append(cand)

    lines.extend([
        "proxy-groups:",
        '  - name: "PROXY"',
        "    type: select",
        "    proxies:",
        '      - "AUTO"',
    ])
    for name in node_names:
        lines.append(f"      - {yaml_str(name)}")
    for name in home_node_names:
        lines.append(f"      - {yaml_str(name)}")
    if home_node_names:
        lines.append('      - "家宽"')
    lines.extend([
        "      - DIRECT",
        '  - name: "AI"',
        "    type: select",
        "    proxies:",
    ])
    for name in ai_clash_proxies:
        lines.append(f"      - {yaml_str(name)}")
    lines.extend([
        '  - name: "AUTO"',
        "    type: url-test",
        "    proxies:",
    ])
    for name in node_names:
        lines.append(f"      - {yaml_str(name)}")
    lines.extend([
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 300",
        "    tolerance: 50",
    ])
    if home_node_names:
        lines.extend([
            '  - name: "家宽"',
            "    type: select",
            "    proxies:",
        ])
        for name in home_node_names:
            lines.append(f"      - {yaml_str(name)}")
    lines.append("rule-providers:")

    mrs_providers: list[tuple[str, str, str]] = [
        ("private_domain", "domain", "geo/geosite/private.mrs"),
        ("apple_cn", "domain", "geo/geosite/apple-cn.mrs"),
        ("microsoft_cn", "domain", "geo/geosite/microsoft@cn.mrs"),
        ("cn_domain", "domain", "geo/geosite/cn.mrs"),
        ("ai_domain", "domain", "geo/geosite/category-ai-!cn.mrs"),
        ("telegram_domain", "domain", "geo/geosite/telegram.mrs"),
        ("geolocation_not_cn", "domain", "geo/geosite/geolocation-!cn.mrs"),
        ("private_ip", "ipcidr", "geo/geoip/private.mrs"),
        ("cn_ip", "ipcidr", "geo/geoip/cn.mrs"),
        ("telegram_ip", "ipcidr", "geo/geoip/telegram.mrs"),
    ]
    if adblock:
        mrs_providers.insert(1, ("ads_domain", "domain", "geo/geosite/category-ads-all.mrs"))

    for pname, behavior, rel_path in mrs_providers:
        lines.extend([
            f"  {pname}:",
            "    type: http",
            f"    behavior: {behavior}",
            "    format: mrs",
            f"    url: {yaml_str(ruleset_url('meta', rel_path, cdn_mode=cdn_mode))}",
            f"    path: {yaml_str(f'./ruleset/{pname}.mrs')}",
            "    interval: 86400",
            f"    proxy: {yaml_str(provider_proxy)}",
        ])

    lines.extend([
        "rules:",
        "  - RULE-SET,private_domain,DIRECT",
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "  - RULE-SET,private_ip,DIRECT,no-resolve",
    ])
    if adblock:
        lines.append("  - RULE-SET,ads_domain,REJECT")
    lines.extend([
        "  - RULE-SET,ai_domain,AI",
        "  - RULE-SET,telegram_domain,PROXY",
        "  - RULE-SET,telegram_ip,PROXY,no-resolve",
        "  - RULE-SET,apple_cn,DIRECT",
        "  - RULE-SET,microsoft_cn,DIRECT",
        "  - RULE-SET,cn_domain,DIRECT",
        "  - RULE-SET,cn_ip,DIRECT,no-resolve",
        "  - RULE-SET,geolocation_not_cn,PROXY",
        "  - MATCH,PROXY",
    ])
    return ("\n".join(lines) + "\n").encode("utf-8")
