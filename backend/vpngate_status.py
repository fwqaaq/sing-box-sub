#!/usr/bin/env python3
"""Read-only VPN Gate gateway status for the admin panel.

Parses the gateway container's harvest_state.json + harvest.log from a shared
data directory (bind-mounted on the host). No secrets are read: password files
in the same directory are never touched.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from pathlib import Path
from typing import Any

DONE_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\] harvest done\[(?P<cc>JP|KR)\]: "
    r"candidates=(?P<candidates>\d+) alive=(?P<alive>\d+) .*?"
    r"admitted=(?P<admitted>\d+) .*?pool=(?P<pool>\d+) pinned=(?P<pinned>\S+)"
)
SWITCH_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\] PINNED SWITCH \[(?P<cc>JP|KR)\]: "
    r"(?P<old>\S+) -> (?P<new>\S+), reason: (?P<reason>.+)$"
)
FINISH_RE = re.compile(r"^\[(?P<ts>[^\]]+)\] harvest done: .*activated=(?P<ok>\w+)")

_isp_cache: dict[str, tuple[float, dict[str, Any]]] = {}
ISP_CACHE_TTL = 3600


def lookup_isp(ip: str) -> dict[str, Any]:
    """Best-effort ip-api lookup with a 1h in-process cache; {} on failure."""
    now = time.time()
    hit = _isp_cache.get(ip)
    if hit and now - hit[0] < ISP_CACHE_TTL:
        return hit[1]
    info: dict[str, Any] = {}
    try:
        url = f"http://ip-api.com/json/{ip}?fields=isp,org,proxy,hosting,country"
        with urllib.request.urlopen(url, timeout=3) as resp:
            info = json.loads(resp.read().decode("utf-8"))
    except Exception:
        info = {}
    _isp_cache[ip] = (now, info)
    return info


def parse_harvest_log(text: str) -> dict[str, Any]:
    countries: dict[str, dict[str, Any]] = {}
    switches: list[dict[str, Any]] = []
    last_finish: str | None = None
    for line in text.splitlines():
        m = DONE_RE.match(line)
        if m:
            countries[m["cc"]] = {
                "candidates": int(m["candidates"]),
                "alive": int(m["alive"]),
                "admitted": int(m["admitted"]),
                "pool": int(m["pool"]),
                "pinned_ip": m["pinned"],
                "at": m["ts"],
            }
            continue
        m = SWITCH_RE.match(line)
        if m:
            switches.append({
                "at": m["ts"], "country": m["cc"],
                "old_ip": m["old"], "new_ip": m["new"], "reason": m["reason"].strip(),
            })
            continue
        m = FINISH_RE.match(line)
        if m:
            last_finish = m["ts"]
    return {"countries": countries, "switches": switches[-10:], "last_harvest_at": last_finish}


def build_vpngate_status(meta: dict[str, Any]) -> dict[str, Any]:
    cfg = meta.get("vpngate_gateway") or {}
    if not cfg.get("enabled"):
        return {"enabled": False}
    data_dir = Path(str(cfg.get("status_dir") or "/home/ubuntu/vpngate-gw/data"))
    status: dict[str, Any] = {"enabled": True, "pinned": {}, "countries": {}, "switches": []}

    state_path = data_dir / "harvest_state.json"
    if state_path.is_file():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            for cc, pins in (state.get("pinned_by_country") or {}).items():
                if isinstance(pins, dict):
                    pins = [pins]
                status["pinned"][cc] = [
                    {
                        "ip": str(pin.get("ip") or ""),
                        "hostname": pin.get("hostname"),
                        "name": pin.get("name"),
                        "since": pin.get("since"),
                        "isp": lookup_isp(str(pin.get("ip") or ""))
                        if pin.get("ip") else {},
                    }
                    for pin in (pins or []) if isinstance(pin, dict)
                ]
        except Exception as exc:
            status["state_error"] = str(exc)

    log_path = data_dir / "harvest.log"
    if log_path.is_file():
        try:
            parsed = parse_harvest_log(log_path.read_text(encoding="utf-8", errors="replace"))
            status["countries"] = parsed["countries"]
            status["switches"] = parsed["switches"]
            status["last_harvest_at"] = parsed["last_harvest_at"]
        except Exception as exc:
            status["log_error"] = str(exc)
    return status
