#!/usr/bin/env python3
"""HTTP integration tests for subscription rendering, admin auth, CSRF, rate-limit, and static assets."""

from __future__ import annotations

import base64
import http.cookiejar
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.admin_api import AdminRouter
from backend.db import SubscriptionDB
from backend.server import ReusableThreadingHTTPServer, SubscriptionHandler
from backend.singbox_sync import strip_generated_sections
from backend.telemetry import ClashApiClient, TelemetryCollector
from tests.test_db_and_sync import build_sample_base


class ServerAndAdminTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="sb_http_"))
        raw_cfg, pub_key, owner_uid = build_sample_base(self.tmpdir)
        base_cfg = strip_generated_sections(raw_cfg)
        base_path = self.tmpdir / "singbox.base.json"
        base_path.write_text(json.dumps(base_cfg), encoding="utf-8")

        self.db = SubscriptionDB(self.tmpdir / "sub.db")
        self.db.set_admin_password("TestPassw0rd!", actor="test")
        self.owner = self.db.upsert_owner(
            sub_token="OWNER_TOKEN_XYZ",
            vless_uuid=owner_uid,
            hy2_password="owner_hy2_pw",
            anytls_password="owner_any_pw",
        )
        self.friend = self.db.create_friend(
            display_name="Friend's \"Phone\"",
            ttl_days=30,
            allowed_protocols=["hy2", "vless-ws"],
        )

        class MockClash(ClashApiClient):
            def __init__(self) -> None:
                super().__init__("http://127.0.0.1:19090", "sec")
                self.kicked: list[str] = []

            def get_connections(self) -> dict:
                return {"connections": []}

            def kick_user_connections(self, slug: str) -> int:
                self.kicked.append(slug)
                return 1

        self.clash = MockClash()
        self.telem = TelemetryCollector(db=self.db, clash=self.clash)
        self.meta_path = self.tmpdir / "meta.json"
        self.meta_path.write_text(
            json.dumps({
                "domain": "api.example.com",
                "public_ip": "203.0.113.10",
                "reality_public_key": pub_key,
                "hy2_ports": "20000-40000",
                "hy2_hop_interval": "30s",
                "sub_token": "OWNER_TOKEN_XYZ",
                "profile_name": "Oracle-JP",
                "singbox_config_path": str(base_path),
                "singbox_base_path": str(base_path),
                "data_dir": str(self.tmpdir),
                "db_path": str(self.tmpdir / "sub.db"),
                "listen_host": "127.0.0.1",
                "listen_port": 0,
                "cf_domain": "api.example.com",
                "cf_port": 8443,
                "default_cf_isp": "ct",
                "cf_ips_limit": 3,
                "admin_path": "/admin",
            }),
            encoding="utf-8",
        )

        self.router = AdminRouter(
            db=self.db,
            meta_loader=lambda: json.loads(self.meta_path.read_text(encoding="utf-8")),
            meta_path=self.meta_path,
            telemetry=self.telem,
            clash=self.clash,
            sync_fn=lambda: {"ok": True, "changed": True},
            frontend_dir=ROOT_DIR / "frontend",
        )
        SubscriptionHandler.meta_path = self.meta_path
        SubscriptionHandler.db = self.db
        SubscriptionHandler.telemetry = self.telem
        SubscriptionHandler.admin_router = self.router

        self.httpd = ReusableThreadingHTTPServer(("127.0.0.1", 0), SubscriptionHandler)
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_static_assets_and_traversal_block(self) -> None:
        with urllib.request.urlopen(f"{self.base_url}/admin/", timeout=3) as r:
            html = r.read().decode("utf-8")
            self.assertIn("/admin/assets/styles.css", html)
            self.assertIn("/admin/assets/app.js", html)
            self.assertIn('content="/admin"', html)

        for asset, marker in [("styles.css", "--bg:"), ("app.js", "ADMIN_BASE")]:
            with urllib.request.urlopen(f"{self.base_url}/admin/assets/{asset}", timeout=3) as r:
                self.assertEqual(r.status, 200)
                self.assertIn(marker, r.read().decode("utf-8"))

        for bad in ["/admin/assets/../backend/db.py", "/admin/assets/nonexistent.js", "/", "/sub/BAD"]:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{self.base_url}{bad}", timeout=3)
            self.assertEqual(ctx.exception.code, 404)

    def test_subscriptions_and_admin_security_flow(self) -> None:
        # Owner all 4 protocols, sing-box 1.14+ passes current `sing-box check`, 1.11 emits legacy schema
        req_modern = urllib.request.Request(
            f"{self.base_url}/sub/{self.owner['sub_token']}?target=singbox",
            headers={"User-Agent": "SFI/1.14.0"},
        )
        with urllib.request.urlopen(req_modern, timeout=3) as r:
            txt = r.read().decode("utf-8")
            self.assertIn('"anytls-out"', txt)
            ow14 = json.loads(txt)
            ow14_tags = {ob["tag"]: ob for ob in ow14["outbounds"]}
            self.assertIn("ai", ow14_tags)
            self.assertEqual(ow14_tags["ai"]["type"], "selector")
            self.assertIn("proxy", ow14_tags["ai"]["outbounds"])
            self.assertNotEqual(ow14_tags["ai"]["default"], "proxy")
            rs14 = {rs["tag"]: rs for rs in ow14["route"]["rule_set"]}
            self.assertEqual(len(rs14), 11)
            self.assertIn("geosite-category-ads-all", rs14)
            self.assertIn("geosite-category-ai-!cn", rs14)
            self.assertIn("geosite-apple-cn", rs14)
            self.assertTrue(
                all(
                    rs["url"].startswith("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/")
                    and rs["download_detour"] == "proxy"
                    for rs in rs14.values()
                )
            )
            self.assertIn({"rule_set": "geosite-category-ads-all", "action": "reject"}, ow14["dns"]["rules"])
            p = self.tmpdir / "ow14.json"
            p.write_text(txt, encoding="utf-8")
            chk = subprocess.run(["/usr/bin/sing-box", "check", "-c", str(p)], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, chk.stderr)

        req_noad_cdn = urllib.request.Request(
            f"{self.base_url}/sub/{self.owner['sub_token']}?target=singbox&adblock=0&ruleset_cdn=jsdelivr",
            headers={"User-Agent": "SFI/1.14.0"},
        )
        with urllib.request.urlopen(req_noad_cdn, timeout=3) as r:
            txt_noad = r.read().decode("utf-8")
            noad_cfg = json.loads(txt_noad)
            rs_noad = {rs["tag"]: rs for rs in noad_cfg["route"]["rule_set"]}
            self.assertEqual(len(rs_noad), 10)
            self.assertNotIn("geosite-category-ads-all", rs_noad)
            self.assertTrue(
                all(
                    rs["url"].startswith("https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/")
                    and rs["download_detour"] == "direct"
                    for rs in rs_noad.values()
                )
            )
            p_noad = self.tmpdir / "ow14_noad.json"
            p_noad.write_text(txt_noad, encoding="utf-8")
            chk_noad = subprocess.run(["/usr/bin/sing-box", "check", "-c", str(p_noad)], capture_output=True, text=True)
            self.assertEqual(chk_noad.returncode, 0, chk_noad.stderr)

        req_legacy = urllib.request.Request(
            f"{self.base_url}/sub/{self.owner['sub_token']}?target=singbox",
            headers={"User-Agent": "SFI/1.12.2 (sing-box 1.11.4)"},
        )
        with urllib.request.urlopen(req_legacy, timeout=3) as r:
            legacy_cfg = json.loads(r.read().decode("utf-8"))
            self.assertEqual(legacy_cfg["dns"]["servers"][1]["address_resolver"], "local")
            self.assertFalse(any(ob["tag"] == "anytls-out" for ob in legacy_cfg["outbounds"]))
            self.assertEqual(len(legacy_cfg["route"]["rule_set"]), 11)
            self.assertIn({"rule_set": "geosite-category-ads-all", "action": "reject"}, legacy_cfg["dns"]["rules"])
            self.assertTrue(any(ob["tag"] == "ai" for ob in legacy_cfg["outbounds"]))

        # Friend restricted to hy2 + vless-ws across singbox / clash / base64
        with urllib.request.urlopen(
            urllib.request.Request(f"{self.base_url}/sub/{self.friend['sub_token']}", headers={"User-Agent": "SFI/1.14.0"}),
            timeout=3,
        ) as r:
            self.assertIn("upload=0; download=0; expire=", r.headers.get("Subscription-Userinfo", ""))
            friend_txt = r.read().decode("utf-8")
            cfg = json.loads(friend_txt)
            tags = {ob["tag"] for ob in cfg["outbounds"]}
            self.assertIn("hy2-out", tags)
            self.assertIn("vless-cf-domain", tags)
            self.assertIn("ai", tags)
            self.assertNotIn("vless-reality-out", tags)
            self.assertNotIn("anytls-out", tags)
            p_fr = self.tmpdir / "friend14.json"
            p_fr.write_text(friend_txt, encoding="utf-8")
            chk_fr = subprocess.run(["/usr/bin/sing-box", "check", "-c", str(p_fr)], capture_output=True, text=True)
            self.assertEqual(chk_fr.returncode, 0, chk_fr.stderr)

        with urllib.request.urlopen(f"{self.base_url}/sub/{self.friend['sub_token']}?target=clash", timeout=3) as r:
            yml = r.read().decode("utf-8")
            self.assertIn("Oracle-Hysteria2", yml)
            self.assertNotIn("Oracle-AnyTLS", yml)
            self.assertIn('name: "AI"', yml)
            self.assertIn("respect-rules: true", yml)
            self.assertIn("proxy-server-nameserver:", yml)
            self.assertIn("nameserver-policy:", yml)
            self.assertIn("rule-providers:", yml)
            self.assertIn("MetaCubeX/meta-rules-dat/meta/geo/", yml)
            self.assertIn("format: mrs", yml)
            self.assertIn("RULE-SET,", yml)

        with urllib.request.urlopen(
            f"{self.base_url}/sub/{self.friend['sub_token']}?target=clash&adblock=0&ruleset_cdn=jsdelivr",
            timeout=3,
        ) as r:
            yml_noad = r.read().decode("utf-8")
            self.assertNotIn("category-ads-all", yml_noad)
            self.assertIn("cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/", yml_noad)

        with urllib.request.urlopen(f"{self.base_url}/sub/{self.friend['sub_token']}", timeout=3) as r:
            uris = base64.b64decode(r.read()).decode("utf-8").splitlines()
            self.assertEqual(len(uris), 2)

        # Login -> CSRF -> Disable -> 404
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        with opener.open(
            urllib.request.Request(
                f"{self.base_url}/admin/api/login",
                data=json.dumps({"password": "TestPassw0rd!"}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            ),
            timeout=3,
        ) as r:
            csrf = json.loads(r.read().decode())["csrf_token"]

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            opener.open(
                urllib.request.Request(
                    f"{self.base_url}/admin/api/users/{self.friend['id']}/disable",
                    data=b"{}",
                    headers={"Content-Type": "application/json"},
                    method="POST",
                ),
                timeout=3,
            )
        self.assertEqual(ctx.exception.code, 403)

        with opener.open(
            urllib.request.Request(
                f"{self.base_url}/admin/api/users/{self.friend['id']}/disable",
                data=b"{}",
                headers={"Content-Type": "application/json", "X-CSRF-Token": csrf},
                method="POST",
            ),
            timeout=3,
        ) as r:
            self.assertEqual(json.loads(r.read().decode())["kicked"], 1)

        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(f"{self.base_url}/sub/{self.friend['sub_token']}", timeout=3)
        self.assertEqual(ctx2.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
