"""VPN Gate home-broadband deep-merge: render variants, sync routing, telemetry slugs."""
from __future__ import annotations

import json
import unittest

from backend.render import (
    build_clash_yaml,
    build_singbox_json,
    build_uris,
    vpngate_variant_uuid,
    vpngate_variants,
)
from backend.singbox_sync import build_singbox_config, load_vpngate_entries
from backend.telemetry import extract_slug_from_connection, normalize_slug

BASE_UUID = "11111111-2222-3333-4444-555555555555"

META = {
    "domain": "api.example.com",
    "public_ip": "192.0.2.1",
    "reality_public_key": "PUBKEY",
    "vpngate_gateway": {"enabled": True},
}

STATE = {
    "vless": {"port": 443, "flow": "xtls-rprx-vision", "sni": "www.example.com",
              "short_id": "abcd", "uuid": BASE_UUID},
    "vless_ws": None,
    "hy2": None,
    "anytls": None,
}

ENTRIES = [
    {"tag": "jp_auto", "port": 2053, "password": "pw-auto"},
    {"tag": "jp_pin", "port": 2054, "password": "pw-jp"},
    {"tag": "kr_pin", "port": 2055, "password": "pw-kr"},
]

BASE_CFG = {
    "log": {},
    "inbounds": [
        {
            "type": "vless", "tag": "vless-reality-in", "listen": "::", "listen_port": 443,
            "users": [],
            "tls": {"enabled": True, "server_name": "www.example.com",
                    "reality": {"enabled": True, "short_id": ["abcd"]}},
        },
    ],
    "outbounds": [{"type": "direct", "tag": "direct"}],
    "route": {"rules": [], "final": "direct"},
}

USER = {
    "slug": "u_owner",
    "vless_uuid": BASE_UUID,
    "hy2_password": "hy2pw",
    "anytls_password": "anypw",
    "allowed_protocols": ["vless-reality"],
}


class VariantUuidTest(unittest.TestCase):
    def test_deterministic_and_distinct(self):
        a = vpngate_variant_uuid(BASE_UUID, "jp_pin")
        self.assertEqual(a, vpngate_variant_uuid(BASE_UUID, "jp_pin"))
        self.assertNotEqual(a, vpngate_variant_uuid(BASE_UUID, "jp_auto"))
        self.assertNotEqual(a, BASE_UUID)

    def test_disabled_returns_empty(self):
        meta = {**META, "vpngate_gateway": {"enabled": False}}
        self.assertEqual(vpngate_variants(meta, STATE), [])
        self.assertEqual(vpngate_variants({}, STATE), [])


class RenderTest(unittest.TestCase):
    def test_uris_include_home_nodes(self):
        uris = build_uris(META, STATE, include_anytls=False)
        self.assertEqual(len(uris), 4)
        joined = "\n".join(uris)
        self.assertIn(vpngate_variant_uuid(BASE_UUID, "jp_pin"), joined)

    def test_uris_without_gateway_unchanged(self):
        meta = {k: v for k, v in META.items() if k != "vpngate_gateway"}
        self.assertEqual(len(build_uris(meta, STATE, include_anytls=False)), 1)

    def test_clash_yaml_home_group_not_in_auto(self):
        text = build_clash_yaml(META, STATE, include_anytls=False).decode()
        self.assertIn("日本家宽-钉死", text)
        self.assertIn('"家宽"', text)
        auto_section = text.split('- name: "AUTO"')[1].split('- name: "家宽"')[0]
        self.assertNotIn("家宽-钉死", auto_section)

    def test_singbox_json_home_outbounds(self):
        cfg = json.loads(build_singbox_json(META, STATE, False, True))
        tags = [o["tag"] for o in cfg["outbounds"]]
        self.assertIn("vpngate-jp_pin-out", tags)
        home = next(o for o in cfg["outbounds"] if o["tag"] == "vpngate-jp_pin-out")
        self.assertEqual(home["uuid"], vpngate_variant_uuid(BASE_UUID, "jp_pin"))
        self.assertEqual(home["server_port"], 443)


class SyncConfigTest(unittest.TestCase):
    def test_variant_users_outbounds_rules(self):
        cfg = build_singbox_config(
            BASE_CFG, [USER], clash_api_secret="s", vpngate_entries=ENTRIES,
        )
        users = cfg["inbounds"][0]["users"]
        names = [u["name"] for u in users]
        self.assertEqual(names, ["u_owner", "u_owner__jp_auto", "u_owner__jp_pin", "u_owner__kr_pin"])
        jp_user = next(u for u in users if u["name"] == "u_owner__jp_pin")
        self.assertEqual(jp_user["uuid"], vpngate_variant_uuid(BASE_UUID, "jp_pin"))

        ss = [o for o in cfg["outbounds"] if o["type"] == "shadowsocks"]
        self.assertEqual([o["server_port"] for o in ss], [2053, 2054, 2055])
        self.assertTrue(all(o["server"] == "127.0.0.1" for o in ss))

        rules = cfg["route"]["rules"]
        jp_rule = next(r for r in rules if r.get("outbound") == "vpngate-jp_pin")
        self.assertEqual(jp_rule["auth_user"], ["u_owner__jp_pin"])
        self.assertEqual(jp_rule["inbound"], ["vless-reality-in"])

    def test_no_gateway_no_variants(self):
        cfg = build_singbox_config(BASE_CFG, [USER], clash_api_secret="s")
        self.assertEqual([u["name"] for u in cfg["inbounds"][0]["users"]], ["u_owner"])
        self.assertFalse(any(o["type"] == "shadowsocks" for o in cfg["outbounds"]))

    def test_load_entries_from_meta(self):
        meta = {"vpngate_gateway": {"enabled": True, "entries": [
            {"tag": "jp_pin", "port": 2054, "password": "pw"},
        ]}}
        entries = load_vpngate_entries(meta)
        self.assertEqual(entries[0]["tag"], "jp_pin")
        self.assertIsNone(load_vpngate_entries({}))
        with self.assertRaises(ValueError):
            load_vpngate_entries({"vpngate_gateway": {"enabled": True, "entries": [
                {"tag": "nope", "password": "pw"}]}})


class TelemetrySlugTest(unittest.TestCase):
    def test_normalize_variant(self):
        self.assertEqual(normalize_slug("u_owner__jp_pin"), "u_owner")
        self.assertEqual(normalize_slug("u_owner"), "u_owner")

    def test_extract_from_rule(self):
        conn = {"chains": ["vpngate-jp_pin"], "rule": "auth_user=u_owner__jp_pin => route"}
        self.assertEqual(extract_slug_from_connection(conn), "u_owner")


if __name__ == "__main__":
    unittest.main()


class AllowedSlugsTest(unittest.TestCase):
    def test_render_restricted(self):
        meta = {**META, "vpngate_gateway": {"enabled": True, "allowed_slugs": ["u_owner"]}}
        self.assertEqual(vpngate_variants(meta, {**STATE, "slug": "u_other"}), [])
        self.assertEqual(len(vpngate_variants(meta, {**STATE, "slug": "u_owner"})), 3)

    def test_sync_restricted(self):
        other = {**USER, "slug": "u_other", "vless_uuid": "99999999-8888-7777-6666-555555555555"}
        cfg = build_singbox_config(
            BASE_CFG, [USER, other], clash_api_secret="s",
            vpngate_entries=ENTRIES, vpngate_allowed_slugs=["u_owner"],
        )
        names = [u["name"] for u in cfg["inbounds"][0]["users"]]
        self.assertIn("u_owner__jp_pin", names)
        self.assertNotIn("u_other__jp_pin", names)
