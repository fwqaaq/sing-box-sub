#!/usr/bin/env python3
"""Unit tests for SQLite persistence and sing-box config generation."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.db import SubscriptionDB
from backend.singbox_sync import build_singbox_config, extract_owner_credentials, strip_generated_sections


def build_sample_base(tmpdir: Path) -> tuple[dict, str, str]:
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", f"{tmpdir}/key.pem", "-out", f"{tmpdir}/cert.pem",
            "-days", "1", "-subj", "/CN=api.example.com",
        ],
        check=True,
        capture_output=True,
    )
    kp = subprocess.check_output(["/usr/bin/sing-box", "generate", "reality-keypair"], text=True)
    priv = [l.split(": ")[1].strip() for l in kp.splitlines() if l.startswith("PrivateKey:")][0]
    pub = [l.split(": ")[1].strip() for l in kp.splitlines() if l.startswith("PublicKey:")][0]
    uid = subprocess.check_output(["/usr/bin/sing-box", "generate", "uuid"], text=True).strip()

    raw_cfg = {
        "log": {"disabled": False, "level": "info", "timestamp": True},
        "inbounds": [
            {
                "type": "vless",
                "tag": "vless-reality-in",
                "listen": "::",
                "listen_port": 443,
                "users": [{"uuid": uid, "flow": "xtls-rprx-vision"}],
                "tls": {
                    "enabled": True,
                    "server_name": "addons.mozilla.org",
                    "reality": {
                        "enabled": True,
                        "handshake": {"server": "addons.mozilla.org", "server_port": 443},
                        "private_key": priv,
                        "short_id": ["6e28eeaa"],
                    },
                },
            },
            {
                "type": "hysteria2",
                "tag": "hy2-in",
                "listen": "::",
                "listen_port": 443,
                "users": [{"name": "main", "password": "owner_hy2_pw"}],
                "obfs": {"type": "salamander", "password": "obfs_pw"},
                "tls": {
                    "enabled": True,
                    "server_name": "api.example.com",
                    "certificate_path": f"{tmpdir}/cert.pem",
                    "key_path": f"{tmpdir}/key.pem",
                },
            },
            {
                "type": "anytls",
                "tag": "anytls-in",
                "listen": "::",
                "listen_port": 8444,
                "users": [{"name": "main", "password": "owner_any_pw"}],
                "tls": {
                    "enabled": True,
                    "server_name": "api.example.com",
                    "certificate_path": f"{tmpdir}/cert.pem",
                    "key_path": f"{tmpdir}/key.pem",
                },
            },
            {
                "type": "vless",
                "tag": "vless-ws-in",
                "listen": "127.0.0.1",
                "listen_port": 18444,
                "users": [{"uuid": uid}],
                "transport": {"type": "ws", "path": "/ws-testpath"},
            },
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"action": "resolve", "strategy": "ipv4_only"},
                {"ip_is_private": True, "action": "reject"},
                {"protocol": "bittorrent", "action": "reject"},
            ],
            "final": "direct",
        },
    }
    return raw_cfg, pub, uid


class DBAndSyncTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="sb_db_"))
        self.raw_cfg, self.pub_key, self.owner_uid = build_sample_base(self.tmpdir)
        self.db = SubscriptionDB(self.tmpdir / "sub.db")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_owner_migration_and_friend_lifecycle(self) -> None:
        creds = extract_owner_credentials(self.raw_cfg)
        self.assertEqual(creds["vless_uuid"], self.owner_uid)
        self.assertEqual(creds["hy2_password"], "owner_hy2_pw")
        self.assertEqual(creds["anytls_password"], "owner_any_pw")

        owner = self.db.upsert_owner(
            sub_token="OWNER_STATIC_TOKEN_123456",
            vless_uuid=creds["vless_uuid"],
            hy2_password=creds["hy2_password"],
            anytls_password=creds["anytls_password"],
        )
        self.assertEqual(owner["slug"], "u_owner")

        # Cannot disable or delete owner
        with self.assertRaises(ValueError):
            self.db.set_status(owner["id"], "disabled")
        with self.assertRaises(ValueError):
            self.db.delete_user(owner["id"])

        friend = self.db.create_friend(
            display_name="小明",
            ttl_days=14,
            start_on_first_use=True,
            traffic_limit_bytes=5 * 1024 ** 3,
            allowed_protocols=["hy2", "vless-ws"],
        )
        self.assertIsNone(friend["expires_at"])
        self.assertEqual(friend["allowed_protocols"], ["hy2", "vless-ws"])

        found = self.db.get_user_by_token(friend["sub_token"])
        self.assertIsNotNone(found)
        self.assertEqual(found["id"], friend["id"])

        # Token rotation invalidates old token
        old_tok = friend["sub_token"]
        rotated = self.db.rotate_credentials(friend["id"], token_only=True)
        self.assertNotEqual(rotated["sub_token"], old_tok)
        self.assertIsNone(self.db.get_user_by_token(old_tok))

    def test_singbox_config_render_and_acl_order(self) -> None:
        base_cfg = strip_generated_sections(self.raw_cfg)
        self.db.upsert_owner(
            sub_token="OWNER_STATIC",
            vless_uuid=self.owner_uid,
            hy2_password="p1",
            anytls_password="p2",
        )
        alice = self.db.create_friend(
            display_name="Alice",
            allowed_protocols=["vless-ws", "hy2"],
        )
        rendered = build_singbox_config(
            base_cfg,
            self.db.list_active_users(),
            clash_api_listen="127.0.0.1:19090",
            clash_api_secret="sec",
        )
        cfg_file = self.tmpdir / "rendered.json"
        cfg_file.write_text(json.dumps(rendered, indent=2), encoding="utf-8")
        res = subprocess.run(["/usr/bin/sing-box", "check", "-c", str(cfg_file)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

        rules = rendered["route"]["rules"]
        reject_idx = next(i for i, r in enumerate(rules) if r.get("ip_is_private"))
        geoip_rs_idx = next(
            i for i, r in enumerate(rules) if r.get("rule_set") == "geoip-private" and r.get("action") == "reject"
        )
        ads_rs_idx = next(
            i
            for i, r in enumerate(rules)
            if r.get("rule_set") == "geosite-category-ads-all" and r.get("action") == "reject"
        )
        alice_route_idx = next(
            i for i, r in enumerate(rules) if r.get("auth_user") == [alice["slug"]] and r.get("action") == "route"
        )
        alice_reject_idx = next(
            i for i, r in enumerate(rules) if r.get("auth_user") == [alice["slug"]] and r.get("action") == "reject"
        )
        self.assertLess(reject_idx, alice_route_idx)
        self.assertLess(geoip_rs_idx, alice_route_idx)
        self.assertLess(ads_rs_idx, alice_route_idx)
        self.assertLess(alice_route_idx, alice_reject_idx)

        rs_by_tag = {rs["tag"]: rs for rs in rendered["route"]["rule_set"]}
        self.assertIn("geoip-private", rs_by_tag)
        self.assertIn("geosite-category-ads-all", rs_by_tag)
        self.assertEqual(rs_by_tag["geoip-private"]["download_detour"], "direct")
        self.assertIn("MetaCubeX/meta-rules-dat/sing/geo/geoip/private.srs", rs_by_tag["geoip-private"]["url"])

        rendered_noad = build_singbox_config(
            base_cfg,
            self.db.list_active_users(),
            clash_api_listen="127.0.0.1:19090",
            clash_api_secret="sec",
            server_adblock=False,
            ruleset_cdn="jsdelivr",
        )
        noad_tags = {rs["tag"]: rs for rs in rendered_noad["route"]["rule_set"]}
        self.assertEqual(set(noad_tags.keys()), {"geoip-private"})
        self.assertIn("cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/", noad_tags["geoip-private"]["url"])
        cfg_noad_file = self.tmpdir / "rendered_noad.json"
        cfg_noad_file.write_text(json.dumps(rendered_noad, indent=2), encoding="utf-8")
        res_noad = subprocess.run(["/usr/bin/sing-box", "check", "-c", str(cfg_noad_file)], capture_output=True, text=True)
        self.assertEqual(res_noad.returncode, 0, res_noad.stderr)


if __name__ == "__main__":
    unittest.main()
