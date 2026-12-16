#!/usr/bin/env python3
"""Keep the 自动切换 select group on a pin node that really forwards.

Mihomo url-test/fallback do not advance past a dead OpenVPN member
(delay=0 reads as fastest), and the group health-check "alive" flag
only measures the volunteer handshake, not data forwarding (both
verified 2026-12-16). So the auto entry is a select group and this
watchdog real-tests members through the controller delay API --
an actual HTTPS request through the tunnel -- and moves the group
to the first member that passes.
"""
import json
import os
import time
import urllib.parse
import urllib.request

API = "http://127.0.0.1:9091"
GROUP = "自动切换"
TEST_URL = "https://1.1.1.1/cdn-cgi/trace"


def get(path, timeout=5):
    with urllib.request.urlopen(API + path, timeout=timeout) as r:
        return json.load(r)


def delay_ok(name):
    u = ("/proxies/" + urllib.parse.quote(name) + "/delay?url="
         + urllib.parse.quote(TEST_URL) + "&timeout=8000")
    try:
        return get(u, timeout=12).get("delay", 0) > 0
    except Exception:
        return False


FAIL_FILE = "/data/node_failures.json"


def record_failure(name):
    """Feed real-test failures back to harvest selection: nodes with
    2+ failures in 24h get demoted / unpinned next harvest."""
    try:
        data = {}
        if os.path.exists(FAIL_FILE):
            with open(FAIL_FILE) as f:
                data = json.load(f)
        cutoff = time.time() - 86400
        data = {k: [t for t in v if t > cutoff]
                for k, v in data.items()}
        data = {k: v for k, v in data.items() if v}
        data.setdefault(name, []).append(time.time())
        tmp = FAIL_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, FAIL_FILE)
    except Exception as e:
        print(f"auto watchdog: record_failure {e}", flush=True)


def switch(name):
    req = urllib.request.Request(
        API + "/proxies/" + urllib.parse.quote(GROUP),
        data=json.dumps({"name": name}).encode(),
        headers={"Content-Type": "application/json"}, method="PUT")
    urllib.request.urlopen(req, timeout=5).read()


def main():
    while True:
        try:
            proxies = get("/proxies")["proxies"]
            group = proxies.get(GROUP) or {}
            members = group.get("all") or []
            now = group.get("now")
            if members and now and not delay_ok(now):
                record_failure(now)
                for m in members:
                    if m != now and delay_ok(m):
                        switch(m)
                        print(f"auto watchdog: {now} dead -> {m}",
                              flush=True)
                        break
                else:
                    print(f"auto watchdog: {now} dead, no live member",
                          flush=True)
        except Exception as e:  # controller not up yet / restarting
            print(f"auto watchdog: {e}", flush=True)
        time.sleep(60)


if __name__ == "__main__":
    main()
