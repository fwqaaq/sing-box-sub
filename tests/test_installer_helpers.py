#!/usr/bin/env python3
"""Tests for subctl CLI workflow, deploy templates, and installer script flags."""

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


class InstallerAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="sb_cli_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_base_template_renders_valid_singbox_config(self) -> None:
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", "/tmp/sb_tmpl_k.pem", "-out", "/tmp/sb_tmpl_c.pem",
                "-days", "1", "-subj", "/CN=tmpl.example.com",
            ],
            check=True,
            capture_output=True,
        )
        try:
            kp = subprocess.check_output(["/usr/bin/sing-box", "generate", "reality-keypair"], text=True)
            priv = [l.split(": ")[1].strip() for l in kp.splitlines() if l.startswith("PrivateKey:")][0]
            tmpl = (ROOT_DIR / "deploy/singbox/base.json.tmpl").read_text(encoding="utf-8")
            rendered = (
                tmpl.replace("{{REALITY_PORT}}", "443")
                .replace("{{REALITY_SNI}}", "addons.mozilla.org")
                .replace("{{REALITY_PRIVATE_KEY}}", priv)
                .replace("{{REALITY_SHORT_ID}}", "abcd1234")
                .replace("{{HY2_OBFS_PASSWORD}}", "obfs_secret")
                .replace("{{DOMAIN}}", "tmpl.example.com")
                .replace("{{ANYTLS_PORT}}", "8444")
                .replace("{{WS_PORT}}", "18444")
                .replace("{{WS_PATH}}", "/ws-test")
                .replace("/etc/sing-box/certs/fullchain.pem", "/tmp/sb_tmpl_c.pem")
                .replace("/etc/sing-box/certs/privkey.pem", "/tmp/sb_tmpl_k.pem")
            )
            cfg_path = self.tmpdir / "base.json"
            cfg_path.write_text(rendered, encoding="utf-8")
            chk = subprocess.run(["/usr/bin/sing-box", "check", "-c", str(cfg_path)], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, chk.stderr)
        finally:
            for p in ("/tmp/sb_tmpl_k.pem", "/tmp/sb_tmpl_c.pem"):
                Path(p).unlink(missing_ok=True)

    def test_subctl_init_and_user_crud_no_reload(self) -> None:
        base_tmpl = (ROOT_DIR / "deploy/singbox/base.json.tmpl").read_text(encoding="utf-8")
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", str(self.tmpdir / "k.pem"), "-out", str(self.tmpdir / "c.pem"),
                "-days", "1", "-subj", "/CN=cli.example.com",
            ],
            check=True,
            capture_output=True,
        )
        kp = subprocess.check_output(["/usr/bin/sing-box", "generate", "reality-keypair"], text=True)
        priv = [l.split(": ")[1].strip() for l in kp.splitlines() if l.startswith("PrivateKey:")][0]
        pub = [l.split(": ")[1].strip() for l in kp.splitlines() if l.startswith("PublicKey:")][0]
        base_cfg_txt = (
            base_tmpl.replace("{{REALITY_PORT}}", "443")
            .replace("{{REALITY_SNI}}", "addons.mozilla.org")
            .replace("{{REALITY_PRIVATE_KEY}}", priv)
            .replace("{{REALITY_SHORT_ID}}", "1234abcd")
            .replace("{{HY2_OBFS_PASSWORD}}", "obfs123")
            .replace("{{DOMAIN}}", "cli.example.com")
            .replace("{{ANYTLS_PORT}}", "8444")
            .replace("{{WS_PORT}}", "18444")
            .replace("{{WS_PATH}}", "/ws-cli")
            .replace("/etc/sing-box/certs/fullchain.pem", str(self.tmpdir / "c.pem"))
            .replace("/etc/sing-box/certs/privkey.pem", str(self.tmpdir / "k.pem"))
        )
        data_dir = self.tmpdir / "data"
        data_dir.mkdir(parents=True)
        base_path = data_dir / "singbox.base.json"
        base_path.write_text(base_cfg_txt, encoding="utf-8")

        meta_path = self.tmpdir / "meta.json"
        sb_out = self.tmpdir / "singbox.json"
        meta_path.write_text(
            json.dumps({
                "domain": "cli.example.com",
                "public_ip": "203.0.113.10",
                "reality_public_key": pub,
                "hy2_ports": "20000-40000",
                "hy2_hop_interval": "30s",
                "sub_token": "OWN_CLI_TOK",
                "profile_name": "Oracle-JP",
                "singbox_config_path": str(sb_out),
                "singbox_base_path": str(base_path),
                "data_dir": str(data_dir),
                "db_path": str(data_dir / "sub.db"),
                "listen_host": "127.0.0.1",
                "listen_port": 18443,
                "cf_port": 8443,
            }),
            encoding="utf-8",
        )

        subctl = str(ROOT_DIR / "backend/subctl.py")
        out = subprocess.check_output(
            [sys.executable, subctl, "--meta", str(meta_path), "init", "--password", "CliPass123!", "--direct", "--no-reload"],
            text=True,
        )
        init_res = json.loads(out)
        self.assertTrue(init_res["ok"])
        self.assertEqual(init_res["owner_slug"], "u_owner")
        self.assertTrue(sb_out.exists())

        users = json.loads(
            subprocess.check_output(
                [sys.executable, subctl, "--meta", str(meta_path), "user", "list", "--json"],
                text=True,
            )
        )
        self.assertEqual(len(users), 1)

        # Idempotent re-init keeps owner token untouched
        out2 = subprocess.check_output(
            [sys.executable, subctl, "--meta", str(meta_path), "init", "--direct", "--no-reload"],
            text=True,
        )
        self.assertEqual(json.loads(out2)["owner_sub_url"], init_res["owner_sub_url"])

    def test_install_dry_run_accepts_non_interactive_flags(self) -> None:
        res = subprocess.run(
            [
                "bash",
                str(ROOT_DIR / "install.sh"),
                "--dry-run",
                "--non-interactive",
                "--domain",
                "sub.example.com",
                "--public-ip",
                "198.51.100.5",
                "--cf-port",
                "443",
                "--admin-path",
                "panel",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DRY_RUN_OK", res.stdout)
        self.assertIn("cf_port=443", res.stdout)

    def test_install_dry_run_with_vpngate_flag(self) -> None:
        res = subprocess.run(
            [
                "bash", str(ROOT_DIR / "install.sh"),
                "--dry-run", "--non-interactive", "--with-vpngate",
                "--domain", "sub.example.com", "--public-ip", "198.51.100.5",
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("with_vpngate=1", res.stdout)

    def test_install_vpngate_dry_run(self) -> None:
        res = subprocess.run(
            [
                "bash", str(ROOT_DIR / "scripts/install-vpngate.sh"),
                "--dry-run", "--install-dir", str(self.tmpdir),
                "--public-ip", "198.51.100.5", "--service-user", "ubuntu",
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DRY_RUN_OK vpngate", res.stdout)
        self.assertIn("runtime=", res.stdout)

    def test_gateway_assets_present(self) -> None:
        for rel in (
            "gateway/Dockerfile", "gateway/entrypoint.sh", "gateway/docker-compose.yml",
            "gateway/scripts/harvest.py", "gateway/scripts/build_clash.py",
            "gateway/LICENSE.upstream", "scripts/install-vpngate.sh",
        ):
            self.assertTrue((ROOT_DIR / rel).is_file(), rel)
        compose = (ROOT_DIR / "gateway/docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("127.0.0.1:2053:2053", compose)


if __name__ == "__main__":
    unittest.main()
