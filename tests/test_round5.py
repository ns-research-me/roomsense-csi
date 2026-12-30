"""Round 5: self-monitoring, config audit trail, physical replay/clone controls."""
from __future__ import annotations
from dataclasses import replace
import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from csi.esp32_receiver import FrameParseError, encode_frame, parse_frame
from csi.rooms import Device, RoomMonitor
from csi.selfmonitor import AuditTrail, ConfigWatcher, SelfMonitor, file_sha256
from csi.simulator import CSISimulator, Scenario
import rooms as rooms_cli
from tests.test_security import KEY, KEY2

ROOT = Path(__file__).resolve().parents[1]


def live_snapshot(state="empty", fps=20.0):
    return {"devices": [{"id": "CSI-01", "name": "Sofa", "room": "Living",
                         "state": state, "connection_state": "connected_live",
                         "frames_per_second": fps, "score": 0.1}]}


class TestSelfMonitor(unittest.TestCase):
    def test_detector_silence_warning_and_recovery(self):
        emitted = []
        sm = SelfMonitor(silence_threshold_s=3600.0,
                         on_warning=lambda k, m: emitted.append((k, m)))
        h = sm.check(live_snapshot("empty", 20.0), 1000.0)
        self.assertEqual(h["status"], "ok")
        h = sm.check(live_snapshot("empty", 20.0), 4600.0)
        self.assertEqual(h["status"], "warning")
        self.assertIn("detector_silent", h["warnings"])
        self.assertEqual([k for k, _ in emitted], ["detector_silent"])
        # Persistent warning does not spam callback again.
        sm.check(live_snapshot("empty", 20.0), 4700.0)
        self.assertEqual(len(emitted), 1)
        # A real detection state resets the silence clock/warning.
        h = sm.check(live_snapshot("movement", 20.0), 4800.0)
        self.assertEqual(h["status"], "ok")
        h = sm.check(live_snapshot("empty", 20.0), 8400.0)
        self.assertIn("detector_silent", h["warnings"])
        self.assertEqual(len([k for k, _ in emitted if k == "detector_silent"]), 2)
        self.assertEqual(h["metrics"]["live_devices"], 1)

    def test_low_frame_rate_state_churn_and_alert_volume(self):
        warnings = []
        sm = SelfMonitor(churn_limit=2, churn_window_s=60, alert_limit=2,
                         alert_window_s=60, on_warning=lambda k, m: warnings.append(k))
        h = sm.check(live_snapshot("empty", 0.2), 100.0)
        self.assertIn("low_frame_rate", h["warnings"])
        # Feed alternating states to exceed churn limit.
        now = 101.0
        for i in range(6):
            sm.check(live_snapshot("movement" if i % 2 else "empty", 20.0), now)
            now += 1.0
        h = sm.check(live_snapshot("empty", 20.0), now)
        self.assertIn("state_churn", h["warnings"])
        for i in range(5):
            sm.note_alert(now + i)
        h = sm.check(live_snapshot("empty", 20.0), now + 12)
        self.assertIn("alert_volume_spike", h["warnings"])
        self.assertIn("alert_volume_spike", warnings)
        json.dumps(h, allow_nan=False)

    def test_warning_callback_failure_does_not_break_monitor(self):
        def boom(kind, message):
            raise RuntimeError("callback down")
        sm = SelfMonitor(silence_threshold_s=1.0, on_warning=boom)
        sm.check(live_snapshot("empty", 1.0), 10.0)
        h = sm.check(live_snapshot("empty", 1.0), 20.0)
        self.assertIn("detector_silent", h["warnings"])


class TestAuditTrail(unittest.TestCase):
    def test_audit_records_are_jsonl_utc_and_secret_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.log"
            trail = AuditTrail(path)
            trail.record("receiver_start", mode="esp32", rooms_sha256="a" * 64,
                         devices=2, alert_config_file="env/disabled")
            trail.record("receiver_start", mode="esp32", rooms_sha256="b" * 64, devices=2)
            lines = [json.loads(x) for x in path.read_text(encoding="utf8").splitlines()]
            self.assertEqual(len(lines), 2)
            self.assertEqual(len(trail.entries()), 2)
            self.assertTrue(lines[0]["ts_utc"].endswith("+00:00"))
            self.assertEqual(lines[0]["mode"], "esp32")
            self.assertNotIn("telegram_bot_token", lines[0])

    def test_config_watcher_audits_external_edit_and_never_hot_reloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            rooms = Path(tmp) / "rooms.json"
            alerts = Path(tmp) / "alerts.json"
            rooms.write_text('[{"id":"CSI-01","name":"Sofa","room":"Living"}]', encoding="utf8")
            alerts.write_text('{"telegram_bot_token":"tok","telegram_chat_id":"1"}', encoding="utf8")
            trail = AuditTrail(Path(tmp) / "audit.log")
            watcher = ConfigWatcher(trail, {"rooms.json": rooms, "alerts.json": alerts})
            self.assertEqual(watcher.poll(), [])
            old = file_sha256(rooms)
            rooms.write_text('[{"id":"CSI-01","name":"Changed","room":"Attic"}]', encoding="utf8")
            self.assertEqual(watcher.poll(), ["rooms.json"])
            self.assertEqual(watcher.poll(), [])  # change logged once
            entries = [e for e in trail.entries() if e["event"] == "config_file_changed_external"]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["file"], "rooms.json")
            self.assertNotEqual(entries[0]["sha256"], old)
            rooms.unlink()
            self.assertEqual(watcher.poll(), ["rooms.json"])
            self.assertIsNone(trail.entries()[-1]["sha256"])

    def test_audit_write_failure_is_swallowed_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            trail = AuditTrail(Path(tmp))  # directory path -> append OSError
            entry = trail.record("receiver_start", mode="simulated")
            self.assertEqual(entry["event"], "receiver_start")


class TestHealthInSnapshot(unittest.TestCase):
    def test_http_snapshot_includes_self_monitor_health(self):
        class FakeMonitor:
            def snapshot(self, now):
                return live_snapshot("empty", 0.1)
        sm = SelfMonitor(silence_threshold_s=3600.0)
        server = rooms_cli.LocalHTTPServer(("127.0.0.1", 0),
                                           rooms_cli.handler_for(FakeMonitor(), b"<html></html>", sm))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            conn.request("GET", "/snapshot.json", headers={"Host": f"127.0.0.1:{server.server_port}"})
            resp = conn.getresponse(); body = json.loads(resp.read()); conn.close()
            self.assertEqual(resp.status, 200)
            self.assertEqual(body["health"]["status"], "warning")
            self.assertIn("low_frame_rate", body["health"]["warnings"])
        finally:
            server.shutdown(); server.server_close()


class TestPhysicalReplayCloneControls(unittest.TestCase):
    def setUp(self):
        self.sim = CSISimulator(seed=42)
        self.genuine = replace(self.sim.generate(Scenario.EMPTY_ROOM)[0],
                               source="esp32", device_id="CSI-01")

    def test_rogue_clone_without_or_wrong_key_and_wrong_peer_rejected(self):
        unsigned = encode_frame(self.genuine)
        wrong_key = encode_frame(self.genuine, KEY2)
        good = encode_frame(self.genuine, KEY)
        for raw in (unsigned, wrong_key):
            with self.assertRaises(FrameParseError):
                parse_frame(raw, auth_keys={"CSI-01": KEY}, require_auth=True)
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "esp32",
                              expected_peers={"CSI-01": "192.168.1.50"})
        # Signed clone from a different IP cannot claim DEVICE_ID before board.
        self.assertFalse(monitor.feed(parse_frame(good), "192.168.1.99", 0.0))
        self.assertTrue(monitor.feed(parse_frame(good), "192.168.1.50", 0.0))
        # Recorded genuine frame replayed by clone from another IP still rejected.
        self.assertFalse(monitor.feed(parse_frame(good), "192.168.1.99", 0.05))
        self.assertEqual(monitor.snapshot(0.1)["devices"][0]["frames"], 1)

    def test_replayed_genuine_frames_need_strictly_new_timestamps(self):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "esp32",
                              expected_peers={"CSI-01": "192.168.1.50"})
        frames = self.sim.generate(Scenario.EMPTY_ROOM, duration_s=2.0)
        good = [encode_frame(replace(f, source="esp32", device_id="CSI-01"), KEY)
                for f in frames[:20]]
        for i, raw in enumerate(good):
            self.assertTrue(monitor.feed(parse_frame(raw), "192.168.1.50", i / 20))
        # Replaying the same sequence (old/equal timestamps) is rejected while
        # the sensor is not expired.  Documented residual: once local now hits
        # the 5 s heartbeat timeout from last_seen, expire() clears
        # last_timestamp for reboot support, so a replay from the *pinned* peer
        # can re-feed the monitor (a different-IP clone is blocked by peer pin).
        results = [monitor.feed(parse_frame(raw), "192.168.1.50", 5.0 + i / 20)
                   for i, raw in enumerate(good)]
        self.assertEqual(results[:19], [False] * 19)
        self.assertEqual(results[19:], [True])
        self.assertEqual(monitor.snapshot(6.0)["devices"][0]["frames"], 21)

    def test_altered_schema_or_source_from_flashed_image_rejected(self):
        # Tampered image that adds/mutates signed fields breaks HMAC; unsigned
        # altered schema with bad fields is rejected by strict validation.
        raw = encode_frame(self.genuine, KEY)
        mutated = raw.replace(b'"source":"esp32"', b'"source":"simulated"', 1)
        with self.assertRaises(FrameParseError):
            parse_frame(mutated, auth_keys={"CSI-01": KEY}, require_auth=True)
        with self.assertRaises(FrameParseError):
            parse_frame(json.dumps({**self.genuine.to_dict(), "source": "modified-firmware"}))
        docs = (ROOT / "docs" / "PHYSICAL_NETWORK_HUMAN_THREATS.md").read_text(encoding="utf8")
        for term in ("firmware tampering", "rogue/clone", "frame replay",
                     "PlatformIO", "OTA", "ARP", "VLAN", "phishing", "retention"):
            self.assertIn(term.lower(), docs.lower())


if __name__ == "__main__":
    unittest.main()
