#!/usr/bin/env python3
"""Periodically fetch, CIDR-verify, and WS-handshake-test Cloudflare preferred IPs."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import ssl
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.common import load_json, resolve_cache_path, resolve_meta_path

CF_IPS_V4_URL = "https://www.cloudflare.com/ips-v4"
HOSTMONIT_URL = "https://api.hostmonit.com/get_optimization_ip"
FALLBACK_API_URL = "https://addressesapi.090227.xyz/CloudFlareYes"

FALLBACK_CF_CIDRS = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
]


def load_cf_networks() -> list[ipaddress.IPv4Network]:
    """Download official Cloudflare IPv4 CIDRs, falling back to published defaults."""
    cidr_lines = FALLBACK_CF_CIDRS
    try:
        req = urllib.request.Request(CF_IPS_V4_URL, headers={"User-Agent": "sing-box-sub/1.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            text = resp.read().decode("utf-8", errors="ignore")
        parsed = [line.strip() for line in text.splitlines() if "/" in line]
        if len(parsed) >= 10:
            cidr_lines = parsed
    except Exception as exc:
        print(f"[warn] using fallback CF CIDR list: {exc}", file=sys.stderr)
    return [ipaddress.ip_network(line, strict=False) for line in cidr_lines]


def is_official_cf_ipv4(ip_str: str, networks: list[ipaddress.IPv4Network]) -> bool:
    """Verify an IPv4 address belongs to an official Cloudflare CIDR block."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return addr.version == 4 and any(addr in net for net in networks)


def fetch_hostmonit_candidates() -> dict[str, list[dict[str, Any]]]:
    """Fetch preferred IPs grouped by ISP line (CT, CU, CM) from HostMonit."""
    payload = json.dumps({"key": "iDetkOys"}).encode("utf-8")
    req = urllib.request.Request(
        HOSTMONIT_URL,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "sing-box-sub/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    grouped: dict[str, list[dict[str, Any]]] = {"CT": [], "CU": [], "CM": []}
    for item in data.get("info", []):
        line = str(item.get("line", "")).upper()
        if line in grouped and item.get("ip"):
            grouped[line].append({
                "ip": str(item["ip"]).strip(),
                "latency": item.get("latency"),
                "loss": item.get("loss", 0),
                "speed": item.get("speed"),
            })
    return grouped


def fetch_fallback_candidates() -> dict[str, list[dict[str, Any]]]:
    """Fallback parser for addressesapi.090227.xyz/CloudFlareYes."""
    req = urllib.request.Request(FALLBACK_API_URL, headers={"User-Agent": "sing-box-sub/1.0"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        text = resp.read().decode("utf-8", errors="ignore")

    grouped: dict[str, list[dict[str, Any]]] = {"CT": [], "CU": [], "CM": []}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if "#" not in line:
            continue
        ip_part, tag_part = line.split("#", 1)
        tag_upper = tag_part.upper()
        for isp in ("CT", "CU", "CM"):
            if tag_upper.startswith(isp):
                grouped[isp].append({"ip": ip_part.strip(), "latency": None, "loss": 0, "speed": None})
                break
    return grouped


def test_cf_ws_handshake(ip_str: str, domain: str, port: int, ws_path: str) -> bool:
    """Verify TLS SNI certificate validation and HTTP 101 WebSocket upgrade via candidate IP."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip_str, port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                tls_sock.settimeout(5)
                req = (
                    f"GET {ws_path} HTTP/1.1\r\n"
                    f"Host: {domain}:{port}\r\n"
                    "Connection: Upgrade\r\n"
                    "Upgrade: websocket\r\n"
                    "Sec-WebSocket-Version: 13\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "\r\n"
                ).encode("ascii")
                tls_sock.sendall(req)
                head = tls_sock.recv(1024).decode("latin1", errors="ignore")
                return head.startswith("HTTP/1.1 101")
    except Exception:
        return False


def get_ws_path(singbox_cfg_path: Path) -> str:
    cfg = load_json(singbox_cfg_path)
    for ib in cfg.get("inbounds", []):
        if ib.get("type") == "vless" and ib.get("transport", {}).get("type") == "ws":
            return ib["transport"]["path"]
    raise RuntimeError("No vless-ws inbound found in sing-box config")


def main() -> None:
    meta_path = resolve_meta_path()
    meta = load_json(meta_path)
    cache_path = resolve_cache_path(meta, meta_path)

    domain = meta.get("cf_domain") or meta["domain"]
    port = int(meta.get("cf_port", 8443))
    cfg_path = Path(meta.get("singbox_config_path") or meta.get("singbox_base_path") or "/etc/sing-box/config.json")
    ws_path = get_ws_path(cfg_path)
    networks = load_cf_networks()

    source = "hostmonit"
    try:
        candidates = fetch_hostmonit_candidates()
        if not any(candidates.values()):
            raise RuntimeError("Empty candidate list from HostMonit")
    except Exception as exc:
        print(f"[warn] HostMonit failed ({exc}), trying fallback API", file=sys.stderr)
        source = "090227"
        candidates = fetch_fallback_candidates()

    validated: dict[str, list[dict[str, Any]]] = {"CT": [], "CU": [], "CM": []}
    tested_cache: dict[str, bool] = {}

    for isp in ("CT", "CU", "CM"):
        seen: set[str] = set()
        for entry in candidates.get(isp, []):
            ip_str = entry["ip"]
            if ip_str in seen or not is_official_cf_ipv4(ip_str, networks):
                continue
            seen.add(ip_str)
            if ip_str not in tested_cache:
                tested_cache[ip_str] = test_cf_ws_handshake(ip_str, domain, port, ws_path)
            if tested_cache[ip_str]:
                validated[isp].append(entry)

    total = sum(len(v) for v in validated.values())
    if total == 0:
        raise RuntimeError("No candidate Cloudflare IPs passed CIDR + WS 101 validation")

    result = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "port": port,
        "lines": validated,
    }

    tmp_path = cache_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, cache_path)
    print(f"CF_IPS_UPDATED_OK source={source} CT={len(validated['CT'])} CU={len(validated['CU'])} CM={len(validated['CM'])}")


if __name__ == "__main__":
    main()
