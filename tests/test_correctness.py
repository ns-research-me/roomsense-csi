"""Round 2 non-security bug regressions: logic, numeric, resources, concurrency."""
from __future__ import annotations

from contextlib import redirect_stderr
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import threading
import unittest
from unittest import mock

import numpy as np

from csi.alerts import AlertConfig, AlertNotifier
from csi.connection import CONNECTION_STATES, ConnectionTracker
from csi.detector import (MAX_RETAINED_EVENTS, WINDOW_FRAMES, CSIDetector,
                          sliding_windows)
from csi.processing import extract_features, sanitize_phase
from csi.rooms import Device, RoomMonitor, devices_from_json
from csi.simulator import CSIFrame, CSISimulator, Scenario
import demo
import rooms
from rooms import ConsoleReporter

ROOT = Path(__file__).resolve().parents[1]


def empty_frames(seed=42, n=400):
    return CSISimulator(seed=seed).generate(Scenario.EMPTY_ROOM,
                                            duration_s=n / 20.0)


class TestConnectionLogicEdges(unittest.TestCase):
    def test_reconnect_mid_calibration_and_recalibrate(self):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "simulated",
                              started_at=0.0)
        frames = empty_frames()
        for i in range(100):
            self.assertTrue(monitor.feed(
                replace(frames[i], device_id="CSI-01", source="simulated"),
                "peer", i / 20))
        row = monitor.snapshot(4.95)["devices"][0]
        self.assertEqual(row["connection_state"], "calibrating")
        self.assertFalse(row["calibrated"])
        # Silence past heartbeat: offline clears partial calibration, not baseline.
        row = monitor.snapshot(11.0)["devices"][0]
        self.assertEqual(row["connection_state"], "disconnected")
        self.assertEqual(row["state"], "offline")
        self.assertEqual(row["buffered"], 0)
        self.assertFalse(row["calibrated"])
        # Board reboots: its timestamp restarts at 0 and must be accepted.
        for i in range(201):
            self.assertTrue(monitor.feed(
                replace(frames[i], device_id="CSI-01", source="simulated"),
                "peer", 11.0 + i / 20), i)
        snap = monitor.snapshot(21.0)
        row = snap["devices"][0]
        self.assertEqual(row["connection_state"], "connected_live")
        self.assertTrue(row["calibrated"])
        self.assertEqual(row["reconnects"], 1)
        conn = [(e["previous_state"], e["connection_state"]) for e in snap["events"]
                if e["kind"] == "connection"]
        self.assertIn(("calibrating", "disconnected"), conn)
        self.assertIn(("disconnected", "connecting"), conn)
        self.assertIn(("connecting", "calibrating"), conn)
        self.assertIn(("calibrating", "connected_live"), conn)

    def test_degraded_gap_keeps_window_and_recovers(self):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "simulated",
                              started_at=0.0)
        frames = empty_frames()
        for i in range(220):
            monitor.feed(replace(frames[i], device_id="CSI-01", source="simulated"),
                         "peer", i / 20)
        self.assertEqual(monitor.snapshot(10.95)["devices"][0]["connection_state"],
                         "connected_live")
        row = monitor.snapshot(13.95)["devices"][0]  # 3 s gap: degraded, not offline
        self.assertEqual(row["connection_state"], "degraded")
        self.assertNotEqual(row["state"], "offline")
        # Return with a post-gap timestamp: live again without recalibration.
        for j in range(20):
            f = replace(frames[(220 + j) % 400], timestamp=14.0 + j / 20,
                        device_id="CSI-01", source="simulated")
            self.assertTrue(monitor.feed(f, "peer", 14.0 + j / 20))
        self.assertEqual(monitor.snapshot(15.1)["devices"][0]["connection_state"],
                         "connected_live")
        self.assertEqual(monitor.snapshot(15.1)["devices"][0]["reconnects"], 0)

    def test_state_machine_fuzz_always_known_and_bounded_arrivals(self):
        tracker = ConnectionTracker()
        tracker.start(0.0)
        seen = {tracker.state}
        for i in range(6000):  # burst at one timestamp must not grow arrivals
            tracker.note_frame(0.0)
        self.assertLessEqual(len(tracker.arrivals), 4096)
        for step in range(200):
            now = step * 0.7
            if step % 5 == 0:
                tracker.note_frame(now)
            tracker.evaluate(now, calibrated=step > 100, window_ready=step > 110)
            seen.add(tracker.state)
            self.assertIn(tracker.state, CONNECTION_STATES)
        self.assertTrue(seen.issubset(set(CONNECTION_STATES)))

    def test_exact_device_id_routing_and_case_sensitivity(self):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "simulated")
        f = replace(empty_frames(1)[0], device_id="CSI-01", source="simulated")
        self.assertTrue(monitor.feed(f, "p", 0.0))
        self.assertFalse(monitor.feed(replace(f, device_id="csi-01", timestamp=0.1),
                                      "p", 0.1))
        # Invalid IDs are rejected at frame construction / wire parse time.
        for bad in ("CSI-01 ", "CSI-01\n", "CSI 01"):
            with self.assertRaises(ValueError):
                replace(f, device_id=bad, timestamp=0.1)
        with self.assertRaises(ValueError):
            devices_from_json([{"id": "CSI-01", "name": "a", "room": "r"},
                               {"id": "csi-01", "name": "b", "room": "r"}])
        for bad in ("CSI-01\n", "CSI 01", "a" * 33, "CSI/01"):
            with self.assertRaises(ValueError):
                devices_from_json([{"id": bad, "name": "a", "room": "r"}])


class TestNumericAndWindowing(unittest.TestCase):
    def test_sliding_windows_exact_boundaries(self):
        frames = list(range(130))
        wins = list(sliding_windows(frames, 100, 10))
        self.assertEqual([w[-1] for w in wins], [99, 109, 119, 129])
        self.assertEqual(len(wins[0]), 100)
        self.assertEqual(list(sliding_windows(frames[:99], 100, 10)), [])
        for bad in ((3, 10), (100, 0), (100, 101), (4, 5)):
            with self.assertRaises(ValueError):
                list(sliding_windows(frames, *bad))
        # Boundary: window=4, step=4 is the smallest valid configuration.
        self.assertEqual(len(list(sliding_windows(frames[:8], 4, 4))), 2)

    def test_zero_variance_baseline_and_direct_baseline_corruption(self):
        const = [CSIFrame(i / 20, [5.0, 7.0], [0.0, 0.0], -45.0) for i in range(20)]
        det = CSIDetector()
        base = det.calibrate(const)
        self.assertTrue(np.all(base.std_amplitude > 0))
        result = det.classify_window(const)
        self.assertTrue(np.isfinite(result.anomaly_score))
        # Even a directly mutated zero/NaN sigma cannot divide by zero.
        base.std_amplitude = np.array([0.0, np.nan])
        result = det.classify_window(const)
        self.assertTrue(np.isfinite(result.anomaly_score))

    def test_empty_short_and_duplicate_clock_inputs(self):
        with self.assertRaises(ValueError):
            extract_features([])
        one = CSIFrame(1.0, [1.0, 2.0], [0.0, 0.0], -45.0)
        feats = extract_features([one])
        self.assertEqual(feats.sample_rate_hz, 0.0)
        self.assertEqual(feats.dominant_frequency_hz, 0.0)
        dup = [CSIFrame(1.0, [1.0, 2.0], [0.0, 0.0], -45.0) for _ in range(10)]
        feats = extract_features(dup)
        self.assertTrue(np.isfinite(feats.motion_energy))
        self.assertEqual(feats.relative_variance, 0.0)
        self.assertTrue(np.isfinite(sanitize_phase([[0.1]]).item()))

    def test_negative_and_zero_rssi_are_valid(self):
        for rssi in (0, -1, -100):
            f = CSIFrame(0.0, [1.0, 2.0], [0.0, 0.0], rssi)
            self.assertEqual(f.rssi, float(rssi))
        with self.assertRaises(ValueError):
            CSIFrame(0.0, [1.0], [0.0], -1001.0)
        sim = CSISimulator(seed=3)
        det = CSIDetector()
        det.calibrate(sim.generate(Scenario.EMPTY_ROOM)[:200])
        res = det.classify_window(sim.generate(Scenario.EMPTY_ROOM, seed_offset=2)[:100])
        self.assertTrue(np.isfinite(res.anomaly_score))
        self.assertTrue(0.0 <= res.confidence <= 1.0)

    def test_simulator_constructor_and_cli_argument_validation(self):
        for kwargs in ({"n_subcarriers": 0}, {"n_subcarriers": 257},
                       {"n_subcarriers": True}, {"sample_rate_hz": 0},
                       {"sample_rate_hz": float("nan")}, {"noise_sigma": -1}):
            with self.assertRaises(ValueError):
                CSISimulator(**kwargs)
        sim = CSISimulator(seed=1)
        for bad in (0, -1, float("nan"), float("inf"), 3601):
            with self.assertRaises(ValueError):
                sim.generate(Scenario.EMPTY_ROOM, duration_s=bad)
        with self.assertRaises(ValueError):
            sim.generate(Scenario.EMPTY_ROOM, seed_offset=-1)
        for raw in ("nan", "inf", "0", "-1", "3601", "abc"):
            with self.assertRaises(SystemExit) as ctx, redirect_stderr(io.StringIO()):
                demo.main(["--duration", raw])
            self.assertEqual(ctx.exception.code, 2)

    def test_narrowband_static_shift_does_not_mask_entry_alert(self):
        sim = CSISimulator(seed=42)
        det = CSIDetector()
        det.calibrate(sim.generate(Scenario.EMPTY_ROOM, duration_s=10.0))
        frames = sim.generate(Scenario.INTRUSION, duration_s=10.0,
                              start_time=20.0, seed_offset=1)
        shifted = []
        for f in frames:
            amps = f.amplitudes.copy()
            amps[20:32] *= 0.7  # static narrowband attenuation before the entry
            shifted.append(replace(f, amplitudes=amps))
        results = [det.classify_window(list(w)) for w in sliding_windows(shifted, 100, 10)]
        self.assertTrue(any(r.classification.value == "intrusion_alert" for r in results))
        # A normal exit (window ends near baseline) must still not alert.
        exit_frames = (sim.generate(Scenario.WALKING, duration_s=2.5, seed_offset=1)
                       + sim.generate(Scenario.EMPTY_ROOM, duration_s=2.5,
                                      start_time=2.5, seed_offset=2))
        det2 = CSIDetector()
        det2.calibrate(sim.generate(Scenario.EMPTY_ROOM, duration_s=10.0))
        self.assertNotEqual(det2.classify_window(exit_frames).classification.value,
                            "intrusion_alert")

    def test_detector_event_history_is_capped(self):
        sim = CSISimulator(seed=42)
        det = CSIDetector()
        det.calibrate(sim.generate(Scenario.EMPTY_ROOM, duration_s=10))
        intrusion = sim.generate(Scenario.INTRUSION, seed_offset=1)
        for _ in range(MAX_RETAINED_EVENTS + 150):
            det.classify_window(intrusion)
        self.assertLessEqual(len(det.events), MAX_RETAINED_EVENTS)
        self.assertEqual(len(det.events), MAX_RETAINED_EVENTS)


class TestAlertLogicAndConcurrency(unittest.TestCase):
    def test_connection_state_selection(self):
        event = {"kind": "connection", "state": "offline",
                 "connection_state": "disconnected"}
        self.assertEqual(rooms._alert_state_for_event(event), "disconnected")
        self.assertEqual(rooms._alert_state_for_event(
            {"kind": "detection", "state": "offline"}), "offline")
        self.assertEqual(rooms._alert_state_for_event({"state": None}), "")
        sent = []
        notifier = AlertNotifier(
            AlertConfig(telegram_bot_token="tok", telegram_chat_id="1",
                        states=("disconnected",), cooldown_seconds=0),
            senders=[lambda s, b: sent.append((s, b))], background=False)
        self.assertTrue(notifier.notify(rooms._alert_state_for_event(event),
                                        device_id="CSI-01", now=0))
        self.assertFalse(notifier.notify("offline", device_id="CSI-01", now=1))
        self.assertEqual(len(sent), 1)

    def test_concurrent_notify_sends_exactly_once_per_cooldown(self):
        sent = []
        notifier = AlertNotifier(
            AlertConfig(telegram_bot_token="tok", telegram_chat_id="1",
                        cooldown_seconds=300),
            senders=[lambda s, b: sent.append((s, b))], background=False)
        results = []
        barrier = threading.Barrier(16)

        def worker():
            barrier.wait()
            results.append(notifier.notify("intrusion_alert", device_id="CSI-01", now=5))

        threads = [threading.Thread(target=worker) for _ in range(16)]
        for t in threads: t.start()
        for t in threads: t.join(5)
        self.assertEqual(sum(1 for r in results if r), 1)
        self.assertEqual(len(sent), 1)

    def test_concurrent_udp_serial_and_readers_same_room(self):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "esp32")
        frames = CSISimulator(seed=9).generate(Scenario.EMPTY_ROOM, duration_s=30)
        errors = []

        def feeder(peer, label):
            try:
                for i in range(240):
                    f = replace(frames[i], device_id="CSI-01", source="esp32")
                    monitor.feed(f, peer, i / 20)
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        def reader():
            try:
                for _ in range(200):
                    snap = monitor.snapshot(12.0)
                    json.dumps(snap, allow_nan=False)
                    for d in snap["devices"]:
                        self.assertIn(d["connection_state"], CONNECTION_STATES)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=feeder, args=("udp", "u")),
                   threading.Thread(target=feeder, args=("serial", "s")),
                   threading.Thread(target=reader)]
        for t in threads: t.start()
        for t in threads: t.join(10)
        self.assertEqual(errors, [])
        snap = monitor.snapshot(12.0)
        self.assertEqual(snap["devices"][0]["frames"], 240)
        self.assertGreater(snap["rejected"], 0)  # losing peer rejected cleanly

    def test_reporter_aggregate_fps_not_last_device(self):
        lines = []
        reporter = ConsoleReporter([Device("CSI-01", "Sofa", "Living")], True,
                                   emit=lines.append)
        snap = {"devices": [
            {"id": "CSI-01", "state": "empty", "connection_state": "connected_live",
             "frames": 1200, "buffered": 100, "frames_per_second": 20.0},
            {"id": "CSI-02", "state": "empty", "connection_state": "connected_live",
             "frames": 1300, "buffered": 100, "frames_per_second": 2.0},
        ], "calibration_frames": 200, "rejected": 0}
        self.assertIsNone(reporter.status_line(snap, 0.0))
        snap["devices"][0]["frames"] += 200
        snap["devices"][1]["frames"] += 20
        line = reporter.status_line(snap, 10.0)
        # Aggregate is 220/10 = 22 fps, not the last device's 2 fps.
        self.assertTrue(line.endswith("· 22 frames/s"), line)
        self.assertIn("2 fps", line)


class TestDashboardHardeningGuards(unittest.TestCase):
    def test_dashboard_bounds_and_prototype_safe_checks_present(self):
        conn = (ROOT / "dashboard" / "src" / "components" / "connection.tsx").read_text(encoding="utf8")
        self.assertIn("Object.hasOwn(CONNECTION_META", conn)
        receiver = (ROOT / "dashboard" / "src" / "components" / "Receiver.tsx").read_text(encoding="utf8")
        self.assertIn("parseSnapshot", receiver)
        self.assertIn("Object.hasOwn(detectionStates", receiver)
        sim_rooms = (ROOT / "dashboard" / "src" / "sim" / "rooms.ts").read_text(encoding="utf8")
        self.assertIn("MAX_DASHBOARD_DEVICES", sim_rooms)
        self.assertIn("all.length <= MAX_DASHBOARD_DEVICES", sim_rooms)
        self.assertIn("return all.map((d: Device) => ({ id: d.id, name: d.name, room: d.room }))",
                      sim_rooms)
        replay = (ROOT / "dashboard" / "src" / "components" / "ReplayPanel.tsx").read_text(encoding="utf8")
        self.assertIn(".slice(-120)", replay)


if __name__ == "__main__":
    unittest.main()
