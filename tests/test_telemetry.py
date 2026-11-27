#!/usr/bin/env python3
"""Unit tests for wall-clock telemetry accumulation, log parsing, and quota/expiry enforcement."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.db import SubscriptionDB
from backend.telemetry import ClashApiClient, TelemetryCollector


class MockClash(ClashApiClient):
    def __init__(self) -> None:
        super().__init__("http://127.0.0.1:19090", "sec")
        self.conns: list[dict] = []
        self.kicked: list[str] = []

    def get_connections(self) -> dict:
        return {"connections": list(self.conns)}

    def kick_user_connections(self, slug: str) -> int:
        before = len(self.conns)
        self.conns = [c for c in self.conns if f"direct-{slug}" not in (c.get("chains") or [])]
        self.kicked.append(slug)
        return before - len(self.conns)


class TelemetryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="sb_telem_"))
        self.db = SubscriptionDB(self.tmpdir / "sub.db")
        self.owner = self.db.upsert_owner(
            sub_token="OWN_TOK",
            vless_uuid="11111111-1111-4111-8111-111111111111",
            hy2_password="hpw",
            anytls_password="apw",
        )
        self.friend = self.db.create_friend(
            display_name="FriendA",
            ttl_days=10,
            start_on_first_use=True,
            traffic_limit_bytes=5000,
        )
        self.clash = MockClash()
        self.enforced_batches: list[list[dict]] = []
        self.collector = TelemetryCollector(
            db=self.db,
            clash=self.clash,
            on_enforce_disable=lambda users: self.enforced_batches.append(users),
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_concurrent_sockets_count_single_wallclock_second(self) -> None:
        ts = 1_800_000_000
        self.clash.conns = [
            {"id": "c1", "chains": [f"direct-{self.friend['slug']}"], "upload": 300, "download": 700, "metadata": {"type": "hysteria2/hy2-in"}},
            {"id": "c2", "chains": [f"direct-{self.friend['slug']}"], "upload": 200, "download": 800, "metadata": {"type": "vless/vless-ws-in"}},
            {"id": "c3", "chains": ["direct-u_owner"], "upload": 100, "download": 400, "metadata": {"type": "anytls/anytls-in"}},
        ]
        self.collector.ingest_connections_snapshot(self.clash.get_connections(), ts=ts)
        # Inbound packet log in the same second should NOT create a second active_seconds tick
        self.collector.ingest_log_line(
            f"INFO[0000] [123 0ms] inbound/hysteria2[hy2-in]: [{self.friend['slug']}] inbound packet connection to 1.1.1.1:443",
            ts=ts,
        )
        self.collector.flush_now()

        f = self.db.get_user_by_id(self.friend["id"])
        self.assertEqual(f["upload_bytes"], 500)
        self.assertEqual(f["download_bytes"], 1500)
        self.assertEqual(f["active_seconds"], 1)
        self.assertEqual(f["first_used_at"], ts)
        self.assertEqual(f["expires_at"], ts + 10 * 86400)
        # Fallback counted 2 new connections + 1 WS log line because _logs_connected is False in unit test,
        # OR verify HWM update on tick+1 adds only delta:
        self.clash.conns[0]["upload"] = 800
        self.clash.conns[0]["download"] = 1200
        self.collector.ingest_connections_snapshot(self.clash.get_connections(), ts=ts + 1)
        self.collector.flush_now()
        f2 = self.db.get_user_by_id(self.friend["id"])
        self.assertEqual(f2["upload_bytes"], 1000)
        self.assertEqual(f2["download_bytes"], 2000)
        self.assertEqual(f2["active_seconds"], 2)

    def test_quota_and_expiry_enforcement_kicks_connections(self) -> None:
        self.clash.conns = [
            {"id": "cx", "chains": [f"direct-{self.friend['slug']}"], "upload": 3000, "download": 3000},
        ]
        self.collector.ingest_connections_snapshot(self.clash.get_connections(), ts=1_800_000_000)
        self.collector.flush_now()
        disabled = self.collector.enforce_limits_once()
        self.assertEqual(len(disabled), 1)
        self.assertEqual(disabled[0]["status"], "quota_exceeded")
        self.assertIn(self.friend["slug"], self.clash.kicked)
        self.assertEqual(len(self.clash.conns), 0)
        self.assertEqual(len(self.enforced_batches), 1)


if __name__ == "__main__":
    unittest.main()
