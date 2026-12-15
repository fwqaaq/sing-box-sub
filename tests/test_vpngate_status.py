"""Admin panel VPN Gate status parsing."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.vpngate_status import build_vpngate_status, parse_harvest_log

LOG = """[2026-12-13 18:48:22] PINNED SWITCH [JP]: 115.179.206.241 -> 133.202.216.111, reason: delisted
[2026-12-13 18:50:41] harvest done[JP]: candidates=34 alive=14 ip_pass=33 admitted=13 unknown_demoted=0 pool=8 pinned=133.202.216.111
[2026-12-13 18:50:41] harvest done[KR]: candidates=28 alive=8 ip_pass=28 admitted=8 unknown_demoted=0 pool=8 pinned=121.172.192.131
[2026-12-13 18:50:41] harvest done: countries=JP,KR activated=True
"""


class ParseHarvestLogTest(unittest.TestCase):
    def test_parse(self):
        parsed = parse_harvest_log(LOG)
        self.assertEqual(parsed["countries"]["JP"]["pool"], 8)
        self.assertEqual(parsed["countries"]["KR"]["alive"], 8)
        self.assertEqual(parsed["last_harvest_at"], "2026-12-13 18:50:41")
        self.assertEqual(parsed["switches"][0]["new_ip"], "133.202.216.111")
        self.assertEqual(parsed["switches"][0]["reason"], "delisted")


class BuildStatusTest(unittest.TestCase):
    def test_disabled(self):
        self.assertEqual(build_vpngate_status({}), {"enabled": False})

    def test_enabled_reads_state_and_log(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "harvest_state.json").write_text(json.dumps({
                "pinned_by_country": {
                    "JP": {"ip": "133.202.216.111", "hostname": "vpn857992852", "since": 1797187699},
                }
            }))
            Path(td, "harvest.log").write_text(LOG)
            meta = {"vpngate_gateway": {"enabled": True, "status_dir": td}}
            with patch("backend.vpngate_status.lookup_isp", return_value={"isp": "BIGLOBE"}):
                status = build_vpngate_status(meta)
            self.assertTrue(status["enabled"])
            self.assertEqual(status["pinned"]["JP"][0]["isp"]["isp"], "BIGLOBE")
            self.assertEqual(status["countries"]["KR"]["pinned_ip"], "121.172.192.131")


if __name__ == "__main__":
    unittest.main()
