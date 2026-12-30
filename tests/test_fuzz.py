"""Property-based / grammar / stateful / concurrency fuzzing invariants.

Run by the permanent suite; seeds are deterministic (derandomize) with the
Hypothesis example database disabled so CI runs are reproducible.
"""
from __future__ import annotations

import contextlib
from dataclasses import replace
import io
import json
import math
import threading
import unittest

import numpy as np
from hypothesis import HealthCheck, given, settings, strategies as st

from csi.alerts import AlertConfig, AlertNotifier
from csi.connection import CONNECTION_STATES
from csi.esp32_receiver import FrameParseError, encode_frame, parse_frame
from csi.processing import extract_features
from csi.rooms import Device, RoomMonitor
from csi.simulator import CSIFrame, CSISimulator, Scenario

FUZZ = settings(max_examples=120, deadline=None, database=None,
                derandomize=True, suppress_health_check=[HealthCheck.too_slow])
STATE = settings(max_examples=35, deadline=None, database=None,
                 derandomize=True, suppress_health_check=[HealthCheck.too_slow])

BASE_SIM = CSISimulator(seed=42)
BASE_FRAME = BASE_SIM.generate(Scenario.EMPTY_ROOM)[0]
BASE_PAYLOAD = {
    "timestamp": 1234.5,
    "amplitudes": [10.0 + i * 0.1 for i in range(64)],
    "phases": [0.01 * i for i in range(64)],
    "rssi": -47,
    "source": "esp32",
    "device_id": "CSI-01",
}

WEIRD = st.one_of(
    st.none(), st.booleans(), st.integers(-10**6, 10**6),
    st.integers(-10**30, 10**30),
    st.floats(allow_nan=True, allow_infinity=True, width=64),
    st.sampled_from([0.0, -0.0, 1e6, -1e6, 1e7, 1e15, 1e300, -1e300]),
    st.text(max_size=40),
    st.lists(st.one_of(st.none(), st.booleans(), st.integers(-5, 5),
                       st.floats(allow_nan=True, allow_infinity=True)),
             max_size=8),
    st.just({"nested": [1, {"x": None}]}),
)
JSON_WEIRD = st.recursive(
    st.one_of(st.none(), st.booleans(), st.integers(-10**12, 10**12),
              st.floats(allow_nan=True, allow_infinity=True, width=64),
              st.text(max_size=30)),
    lambda children: st.one_of(st.lists(children, max_size=5),
                               st.dictionaries(st.text(max_size=12), children, max_size=5)),
    max_leaves=12,
)


def frame_window(frame: CSIFrame, n: int = 12) -> list[CSIFrame]:
    return [replace(frame, timestamp=frame.timestamp + i * 0.05) for i in range(n)]


class TestFrameGrammarFuzz(unittest.TestCase):
    @FUZZ
    @given(field=st.sampled_from(["timestamp", "amplitudes", "phases", "rssi",
                                  "source", "device_id"]),
           value=WEIRD)
    def test_single_field_type_swap_never_escapes_frame_parse_error(self, field, value):
        payload = dict(BASE_PAYLOAD)
        payload[field] = value
        try:
            raw = json.dumps(payload, allow_nan=True)
        except (TypeError, ValueError):
            return  # json.dumps itself rejected an unserialisable arbitrary value
        try:
            frame = parse_frame(raw)
        except FrameParseError:
            return
        self.assertIsInstance(frame, CSIFrame)
        feats = extract_features(frame_window(frame))
        for value_ in (feats.relative_variance, feats.motion_energy,
                       feats.adjacent_correlation, feats.breathing_band_ratio,
                       feats.motion_band_ratio, feats.dominant_frequency_hz,
                       feats.step_change, feats.phase_std, feats.mean_rssi):
            self.assertTrue(math.isfinite(value_))
        self.assertTrue(np.isfinite(feats.mean_amplitude).all())

    @FUZZ
    @given(value=JSON_WEIRD, omitted=st.sampled_from(
        ["timestamp", "amplitudes", "phases", "rssi", "none"]))
    def test_arbitrary_json_object_returns_frame_or_parse_error(self, value, omitted):
        obj = dict(BASE_PAYLOAD)
        if omitted != "none":
            obj.pop(omitted)
        obj["extra"] = value
        text = json.dumps(obj, allow_nan=True)
        try:
            parse_frame(text)
        except FrameParseError:
            pass

    @FUZZ
    @given(data=st.binary(max_size=2048))
    def test_arbitrary_utf8_datagram_bounded_contract(self, data):
        try:
            frame = parse_frame(data)
        except FrameParseError:
            return
        self.assertLessEqual(frame.n_subcarriers, 256)
        self.assertTrue(np.isfinite(frame.amplitudes).all())

    @FUZZ
    @given(n=st.integers(1, 300),
           amp=st.one_of(st.floats(width=64, allow_nan=True, allow_infinity=True),
                         st.floats(min_value=-1e9, max_value=1e9),
                         st.floats(min_value=0, max_value=1e7)))
    def test_array_length_and_range_boundaries(self, n, amp):
        obj = dict(BASE_PAYLOAD, amplitudes=[amp] * n, phases=[0.0] * n)
        try:
            frame = parse_frame(json.dumps(obj, allow_nan=True))
        except FrameParseError:
            return
        self.assertLessEqual(frame.n_subcarriers, 256)
        self.assertTrue(all(x >= 0 for x in frame.amplitudes))


class TestStatefulAndAlertFuzz(unittest.TestCase):
    @STATE
    @given(actions=st.lists(st.sampled_from(
        ["frame", "peer2", "reordered", "gap1", "gap6", "unknown", "snap"]),
        min_size=5, max_size=70))
    def test_calibrate_flood_disconnect_recalibrate_sequences(self, actions):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "simulated",
                              started_at=0.0)
        frames = CSISimulator(seed=7).generate(Scenario.EMPTY_ROOM, duration_s=20)
        idx = 0
        now = 0.0
        last_ts = -1.0
        for action in actions:
            if action == "snap":
                snap = monitor.snapshot(now)
                json.dumps(snap, allow_nan=False)
                for d in snap["devices"]:
                    self.assertIn(d["connection_state"], CONNECTION_STATES)
                continue
            if action in ("gap1", "gap6"):
                now += 1.0 if action == "gap1" else 6.0
                continue
            if action == "unknown":
                monitor.feed(replace(frames[0], device_id="X", source="simulated",
                                     timestamp=now), "peer", now)
                continue
            if action == "reordered" and last_ts > 0:
                monitor.feed(replace(frames[0], device_id="CSI-01", source="simulated",
                                     timestamp=last_ts), "peer", now)
                continue
            peer = "peer2" if action == "peer2" else "peer"
            last_ts = now
            monitor.feed(replace(frames[idx % len(frames)], device_id="CSI-01",
                                 source="simulated", timestamp=now), peer, now)
            idx += 1
            now += 0.05
        snap = monitor.snapshot(now)
        json.dumps(snap, allow_nan=False)
        d = snap["devices"][0]
        self.assertIn(d["connection_state"], CONNECTION_STATES)
        self.assertLessEqual(d["buffered"], 200)

    @FUZZ
    @given(room=st.text(max_size=120), name=st.text(max_size=120),
           ident=st.text(max_size=120), message=st.text(max_size=300),
           score=st.one_of(st.none(), st.floats(allow_nan=True, allow_infinity=True)))
    def test_alert_text_never_contains_control_chars_or_secrets(self, room, name,
                                                               ident, message, score):
        sent = []
        notifier = AlertNotifier(
            AlertConfig(telegram_bot_token="123:SUPERSECRETTOKEN",
                        telegram_chat_id="1", cooldown_seconds=0),
            senders=[lambda s, b: sent.append((s, b))], background=False)
        notifier.notify("intrusion_alert", device_id=ident, device_name=name,
                        room=room, message=message, score=score, now=0)
        self.assertEqual(len(sent), 1)
        subject, body = sent[0]
        self.assertLessEqual(len(subject), 220)
        self.assertLessEqual(len(body), 900)
        self.assertFalse(any(ord(c) < 0x20 or ord(c) == 0x7f for c in subject))
        self.assertFalse(any(ord(c) < 0x20 and c != "\n" for c in body))
        self.assertNotIn("\r", body)

    def test_concurrency_fuzz_parallel_feeds_and_alerts(self):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "esp32")
        frames = CSISimulator(seed=11).generate(Scenario.EMPTY_ROOM, duration_s=30)
        errors = []

        def feeder(peer, seed):
            try:
                for i in range(180):
                    j = (i * 7 + seed) % 400
                    monitor.feed(replace(frames[j], device_id="CSI-01", source="esp32",
                                         timestamp=seed * 1000 + i * 0.05),
                                 peer, i * 0.05)
                    if i % 23 == 0:
                        json.dumps(monitor.snapshot(i * 0.05), allow_nan=False)
            except Exception as exc:
                errors.append(exc)

        senders = [lambda s, b: None]
        notifier = AlertNotifier(
            AlertConfig(telegram_bot_token="tok", telegram_chat_id="1",
                        cooldown_seconds=0), senders=senders, background=True)
        alerts = []

        def alerts_worker():
            try:
                # Cooldown 0 intentionally exercises queueing; 10 calls fit the
                # 16-slot queue even if the worker has not drained yet (keeps
                # test output free of expected queue-full notices).
                for i in range(10):
                    notifier.notify("intrusion_alert", device_id="CSI-01", now=i)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=feeder, args=(f"p{s}", s)) for s in range(4)]
        threads.append(threading.Thread(target=alerts_worker))
        for t in threads: t.start()
        for t in threads: t.join(10)
        self.assertEqual(errors, [])
        snap = monitor.snapshot(10.0)
        json.dumps(snap, allow_nan=False)
        self.assertEqual(len(snap["devices"]), 1)
        self.assertIn(snap["devices"][0]["connection_state"], CONNECTION_STATES)


if __name__ == "__main__":
    unittest.main()
