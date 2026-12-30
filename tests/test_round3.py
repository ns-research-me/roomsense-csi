"""Round 3 multi-lens bug regressions, expanded fuzz dimensions and docs-as-code checks."""
from __future__ import annotations

import contextlib
from dataclasses import replace
import io
import json
import math
from pathlib import Path
import sys
import unittest
from unittest import mock

from hypothesis import HealthCheck, given, settings, strategies as st

from csi.alerts import AlertConfig, AlertConfigError, AlertNotifier
from csi.auth import load_auth_keys, AuthConfigError
from csi.connection import CONNECTION_STATES, ConnectionTracker
from csi.detector import (CSIDetector, INTRUSION_SHIFTED_MARGIN, sliding_windows)
from csi.processing import extract_features
from csi.rooms import Device, RoomMonitor, devices_from_json
from csi.simulator import CSISimulator, Scenario
import build_offline as bo
import demo
import rooms as rooms_cli

ROOT = Path(__file__).resolve().parents[1]
UNICODE_CASES = [
    ("Café 传感器", True), ("🚪 Front", True), ("<img src=x onerror=alert(1)>", True),
    ("A" + "🚪" * 47, True), ("A" + "🚪" * 48, False),
    ("a\u00a0b", False), ("a\u2028b", False), ("a\u2029b", False),
    ("a\u3000b", False), ("a\u200bb", False), ("👩\u200d💻", False), ("a\tb", False),
    ("   Sofa   ", True),
]


class TestRound3LogicAndConfig(unittest.TestCase):
    def test_unicode_name_validation_python_side_matches_js_cases(self):
        # dashboard/tests/validation.test.ts asserts the same fixture; server
        # strips/checks 1..48 Unicode code points and isprintable().
        for index, (label, accepted) in enumerate(UNICODE_CASES):
            with self.subTest(i=index):
                try:
                    rows = devices_from_json([{"id": "CSI-01", "name": label, "room": "Office"}])
                    ok = len(rows) == 1
                except ValueError:
                    ok = False
                self.assertEqual(ok, accepted, repr(label))

    def test_clock_jumps_do_not_break_fps_or_state_machine(self):
        tracker = ConnectionTracker()
        tracker.start(0.0)
        for i in range(201):
            tracker.note_frame(i * 0.05)
        normal = tracker.frames_per_second(10.0)
        self.assertAlmostEqual(normal, 20.0, delta=0.6)
        # Backwards jump to 6.0: retained arrivals are 5.05..10.0; only frames
        # <= now may count (5.05..6.0 = 20 frames / 5 s = 4 fps).  Counting
        # future frames would report 20 fps (5x inflated).
        back = tracker.frames_per_second(6.0)
        self.assertIsNotNone(back)
        self.assertGreaterEqual(back, 0.0)
        self.assertLessEqual(back, 8.0)
        self.assertIsNone(tracker.frames_per_second(-1.0))
        # Empty / backward state evaluation must not raise or invent states.
        for now in (-5.0, 0.5, 8.0, 10.0):
            tracker.evaluate(now, calibrated=True, window_ready=True)
            self.assertIn(tracker.state, CONNECTION_STATES)
            data = tracker.describe(now)
            json.dumps(data, allow_nan=False)
            self.assertGreaterEqual(data["time_in_state_s"], 0.0)
            if data["last_frame_age_s"] is not None:
                self.assertGreaterEqual(data["last_frame_age_s"], 0.0)
        # Forward jump beyond heartbeat -> disconnected, then reconnect.
        tracker.evaluate(30.0, calibrated=True, window_ready=True)
        self.assertEqual(tracker.state, "disconnected")
        self.assertTrue(tracker.note_frame(30.0))
        self.assertEqual(tracker.state, "connecting")

    def test_event_and_alert_diagnostics_for_3am_debugging(self):
        frames = CSISimulator(seed=42).generate(Scenario.EMPTY_ROOM, duration_s=10.0)
        intrusion = CSISimulator(seed=42).generate(Scenario.INTRUSION,
                                                   duration_s=5.0, start_time=10.0,
                                                   seed_offset=1)
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "esp32")
        for i, f in enumerate(frames + intrusion):
            monitor.feed(replace(f, device_id="CSI-01", source="esp32"), "peer", i / 20)
        snap = monitor.snapshot(16.0)
        json.dumps(snap, allow_nan=False)
        alert_event = next(e for e in snap["events"] if e["state"] == "intrusion_alert")
        diag = alert_event["diagnostics"]
        for key in ("step_change", "motion_energy", "relative_variance",
                    "rssi_shift_db", "mean_shift", "anomaly_score", "board_timestamp"):
            self.assertIn(key, diag)
            self.assertTrue(isinstance(diag[key], (int, float)) and math.isfinite(diag[key]))
        text = rooms_cli._diagnostic_message(diag)
        self.assertTrue(text.startswith("Diagnostics: step="))
        self.assertIn("motion=", text)
        self.assertNotIn("\n", text)
        # Bad/non-finite diagnostics never leak into alert text.
        self.assertEqual(rooms_cli._diagnostic_message({"step_change": float("nan"),
                                                        "motion_energy": "x"}), "")
        sent = []
        notifier = AlertNotifier(AlertConfig(telegram_bot_token="tok", telegram_chat_id="1",
                                             cooldown_seconds=0),
                                 senders=[lambda s, b: sent.append((s, b))], background=False)
        notifier.notify(rooms_cli._alert_state_for_event(alert_event),
                        device_id="CSI-01", room="Living", message=text, now=0)
        self.assertIn("Diagnostics: step=", sent[0][1])

    def test_bind_failures_are_clean_not_tracebacks(self):
        with mock.patch.object(rooms_cli, "LocalHTTPServer", side_effect=OSError(98, "Address in use")):
            with mock.patch.object(sys, "argv", ["rooms.py", "--simulate", "--port", "8765"]):
                err = io.StringIO()
                with self.assertRaises(SystemExit) as ctx, contextlib.redirect_stderr(err):
                    rooms_cli.main()
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("cannot bind 127.0.0.1:8765", err.getvalue())
        with mock.patch.object(demo, "UDPReceiver", side_effect=OSError(98, "Address in use")):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = demo.run_udp(5500, auth_keys=None, require_auth=False)
        self.assertEqual(code, 1)
        self.assertIn("Could not receive UDP frames on port 5500", err.getvalue())

    def test_alert_fatigue_cannot_block_real_intrusion_alert(self):
        import threading
        gate = threading.Event()
        seen = []
        intrusion_seen = threading.Event()

        def sender(subject, body):
            gate.wait(2.0)
            seen.append(subject)
            if "intrusion_alert" in subject:
                intrusion_seen.set()

        notifier = AlertNotifier(
            AlertConfig(telegram_bot_token="tok", telegram_chat_id="1",
                        cooldown_seconds=0, states=("movement", "intrusion_alert")),
            senders=[sender], background=True)
        with contextlib.redirect_stdout(io.StringIO()):
            # Flood lower-severity movement alerts until the bounded buffer is full.
            for i in range(40):
                notifier.notify("movement", device_id=f"D{i}", now=i)
            accepted = notifier.notify("intrusion_alert", device_id="REAL", now=100)
        self.assertTrue(accepted)  # evicts a queued movement alert, never drops
        gate.set()
        self.assertTrue(intrusion_seen.wait(3.0), seen)
        self.assertTrue(any("intrusion_alert" in s for s in seen))

    def test_csp_and_threshold_constants_stay_in_sync(self):
        # Offline meta CSP shares the base policy; frame-ancestors is only
        # enforceable via HTTP header (meta CSP ignores it), so the header CSP
        # must be exactly the base + that one directive (no silent drift).
        self.assertEqual(rooms_cli.CSP, bo.CSP + "; frame-ancestors 'none'")
        self.assertEqual(INTRUSION_SHIFTED_MARGIN, 0.03)
        ts = (ROOT / "dashboard" / "src" / "sim" / "detector.ts").read_text(encoding="utf8")
        for name in ("deviceRssiRise", "deviceStaticOffset", "referenceDt",
                     "scoreStaticWeight", "scoreMotionWeight"):
            self.assertIn(name, ts)
        self.assertNotIn("this.rssiRise >= 3.5", ts)
        self.assertNotIn("step / 0.05", ts)

    def test_power_loss_config_corruption_duplicate_ids_and_env_types(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "rooms.json"
            valid = '[{"id":"CSI-01","name":"Sofa","room":"Living"}]'
            p.write_text(valid[:20], encoding="utf8")  # truncated mid-write
            with self.assertRaises(ValueError):
                rooms_cli._load_rooms(p)
            p.write_text(valid, encoding="utf8")  # operator recovery
            self.assertEqual(len(rooms_cli._load_rooms(p)), 1)
        with self.assertRaises(ValueError):
            devices_from_json([{"id": "CSI-01", "name": "a", "room": "r"},
                               {"id": "CSI-01", "name": "b", "room": "r"}])
        with self.assertRaises(ValueError):
            RoomMonitor([Device("CSI-01", "a", "r"), Device("CSI-01", "b", "r")], "esp32")
        for env in ({"CSI_ALERT_CONFIG": 123},
                    {"CSI_ALERT_CONFIG": ["/tmp/a"]}):
            with self.assertRaises(AlertConfigError):
                AlertConfig.from_env(env)

    def test_docs_as_code_drift_fixed(self):
        env_example = (ROOT / ".env.example").read_text(encoding="utf8")
        for name in ("CSI_ALERT_TELEGRAM_BOT_TOKEN", "CSI_ALERT_TELEGRAM_CHAT_ID",
                     "CSI_ALERT_SMTP_HOST", "CSI_ALERT_SMTP_PORT",
                     "CSI_ALERT_SMTP_USERNAME", "CSI_ALERT_SMTP_PASSWORD",
                     "CSI_ALERT_SMTP_FROM", "CSI_ALERT_SMTP_TO",
                     "CSI_ALERT_SMTP_STARTTLS", "CSI_ALERT_COOLDOWN_SECONDS",
                     "CSI_ALERT_STATES", "CSI_ALERT_CONFIG", "CSI_FRAME_AUTH_KEYS_FILE"):
            self.assertIn(name, env_example)
        cfg = AlertConfig.from_env({"CSI_ALERT_CONFIG": str(ROOT / "alerts.example.json")})
        self.assertTrue(cfg.smtp_starttls)
        self.assertEqual(cfg.cooldown_seconds, 300.0)
        self.assertEqual(cfg.states, ("intrusion_alert", "device_anomaly"))
        example = json.loads((ROOT / "alerts.example.json").read_text(encoding="utf8"))
        self.assertTrue(example["smtp_starttls"])
        readme = (ROOT / "README.md").read_text(encoding="utf8")
        self.assertIn("https://github.com/ns-research-me/roomsense-csi.git", readme)
        self.assertNotIn("Nibalslim/roomsense-csi", readme)
        self.assertNotIn("dashboard/screenshot-", readme)
        pc = (ROOT / "pyproject.toml").read_text(encoding="utf8")
        self.assertIn('requires-python = ">=3.12"', pc)
        self.assertIn("Python 3.12+", readme)
        # State-machine names documented match connection.py constants.
        for state in CONNECTION_STATES:
            self.assertIn(state, (ROOT / "SECURITY.md").read_text(encoding="utf8") + readme
                          + (ROOT / "dashboard" / "src" / "components" / "connection.tsx").read_text(encoding="utf8"))


class TestRound3ExpandedFuzz(unittest.TestCase):
    @settings(max_examples=80, deadline=None, database=None, derandomize=True,
              suppress_health_check=[HealthCheck.too_slow])
    @given(env=st.dictionaries(
        st.sampled_from(["CSI_ALERT_CONFIG", "CSI_ALERT_TELEGRAM_BOT_TOKEN",
                         "CSI_ALERT_SMTP_PORT", "CSI_ALERT_COOLDOWN_SECONDS",
                         "CSI_ALERT_STATES", "CSI_ALERT_SMTP_STARTTLS",
                         "CSI_ALERT_SMTP_TO", "UNKNOWN"]),
        st.one_of(st.none(), st.booleans(), st.integers(-10**9, 10**9),
                  st.floats(allow_nan=True, allow_infinity=True),
                  st.text(max_size=60), st.lists(st.text(max_size=10), max_size=4)),
        max_size=6))
    def test_alert_env_schema_fuzz_only_returns_config_or_alert_config_error(self, env):
        try:
            cfg = AlertConfig.from_env(env)
            self.assertIsInstance(cfg, AlertConfig)
        except AlertConfigError:
            pass

    def test_load_5x_nominal_four_rooms_and_ingress_limiter(self):
        devices = [Device(f"CSI-0{i}", f"S{i}", f"R{i}") for i in range(1, 5)]
        monitor = RoomMonitor(devices, "simulated")
        streams = [CSISimulator(seed=10 + i, sample_rate_hz=100).generate(
            Scenario.EMPTY_ROOM, duration_s=10.0) for i in range(4)]  # 100 Hz = 5x nominal
        self.assertEqual(len(streams[0]), 1000)
        for block in range(1000):
            now = block / 100.0
            for d, frames in zip(devices, streams):
                self.assertTrue(monitor.feed(replace(frames[block], device_id=d.id,
                                                     source="simulated"), "peer", now))
        snap = monitor.snapshot(10.0)
        json.dumps(snap, allow_nan=False)
        self.assertEqual([d["frames"] for d in snap["devices"]], [1000] * 4)
        self.assertEqual(snap["rejected"], 0)
        lim = rooms_cli.IngressLimiter()
        allowed = 0
        for i in range(500):  # 100 Hz for 5 s
            allowed += lim.allow("CSI-01", "peer", i / 100.0)
        self.assertEqual(allowed, 500)

    def test_semantic_rf_bursts_narrowband_loss_and_drift_stay_finite(self):
        sim = CSISimulator(seed=7)
        cal = sim.generate(Scenario.EMPTY_ROOM, duration_s=10.0)
        base = sim.generate(Scenario.INTRUSION, duration_s=5.0, start_time=10.0,
                            seed_offset=1)
        variants = []
        # Noise/multipath burst on amplitudes, bursty sampling (drop every 5th), drift.
        noise = []
        for i, f in enumerate(base):
            if i % 5 == 4:
                continue
            amps = f.amplitudes.copy()
            if 20 <= i < 70:
                amps = amps * (1.0 + 0.12 * math.sin(i * 0.9))
            noise.append(replace(f, amplitudes=amps,
                                 timestamp=f.timestamp * 1.01 + 0.003 * math.sin(i)))
        variants.append(("noisy_bursty_drift", noise))
        narrow = []
        for f in base:
            amps = f.amplitudes.copy()
            amps[20:32] *= 0.7
            narrow.append(replace(f, amplitudes=amps))
        variants.append(("narrowband", narrow))
        for name, frames in variants:
            det = CSIDetector()
            det.calibrate(cal)
            for w in sliding_windows(frames, 100, 10):
                r = det.classify_window(list(w))
                self.assertIn(r.classification.value,
                              {"empty", "presence_still", "movement",
                               "intrusion_alert", "device_anomaly"}, name)
                self.assertTrue(math.isfinite(r.anomaly_score), name)
                json.dumps(r.to_dict(), allow_nan=False)
                f = r.features
                self.assertTrue(math.isfinite(f.step_change + f.motion_energy
                                              + f.relative_variance + f.phase_std))


if __name__ == "__main__":
    unittest.main()
