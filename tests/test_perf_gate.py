"""Round 5 performance gate: catch algorithmic/sleep regressions in PRs.

Thresholds are deliberately generous vs the ~1.2 ms window cost and ~7.5k
fps ingest baseline on the reference host (5x headroom for slow CI runners)
but a seeded sleep/extra-work regression blows them immediately.
"""
from __future__ import annotations
from dataclasses import replace
import time
import unittest

from csi.detector import CSIDetector, WINDOW_FRAMES
from csi.processing import extract_features
from csi.rooms import Device, RoomMonitor
from csi.simulator import CSISimulator, Scenario

WINDOW_BUDGET_MS = 8.0       # baseline ~1.0-1.2 ms
INGEST_MIN_FPS = 1500.0      # baseline ~7500 fps; target >=20 Hz/room with margin


class TestPerformanceGate(unittest.TestCase):
    def test_window_feature_and_classification_latency_budget(self):
        sim = CSISimulator(seed=42)
        cal = sim.generate(Scenario.EMPTY_ROOM, duration_s=10.0)
        window = sim.generate(Scenario.INTRUSION, seed_offset=1)
        det = CSIDetector()
        det.calibrate(cal)
        for _ in range(3):  # warm-up
            extract_features(window); det.classify_window(window)
        extract_times, classify_times = [], []
        for _ in range(15):
            t0 = time.perf_counter(); extract_features(window)
            extract_times.append((time.perf_counter() - t0) * 1000)
            t0 = time.perf_counter(); det.classify_window(window)
            classify_times.append((time.perf_counter() - t0) * 1000)
        extract_times.sort(); classify_times.sort()
        extract_median = extract_times[len(extract_times) // 2]
        classify_median = classify_times[len(classify_times) // 2]
        self.assertLess(extract_median, WINDOW_BUDGET_MS,
                        f"extract_features median {extract_median:.2f} ms")
        self.assertLess(classify_median, WINDOW_BUDGET_MS,
                        f"classify_window median {classify_median:.2f} ms")

    def test_monitor_ingest_sustained_throughput_budget(self):
        devices = [Device(f"CSI-0{i}", f"S{i}", f"R{i}") for i in range(1, 5)]
        streams = [CSISimulator(seed=50 + i).generate(Scenario.EMPTY_ROOM, duration_s=20.0)
                   for i in range(4)]
        monitor = RoomMonitor(devices, "simulated")
        n = 400  # 4 rooms x 400 frames = 1600 frames; 20 windows/room classification
        t0 = time.perf_counter()
        for i in range(n):
            for d, frames in zip(devices, streams):
                self.assertTrue(monitor.feed(replace(frames[i], device_id=d.id,
                                                     source="simulated"), "perf", i / 20))
        elapsed = time.perf_counter() - t0
        fps = (n * len(devices)) / elapsed
        self.assertGreater(fps, INGEST_MIN_FPS,
                           f"monitor ingest {fps:.0f} fps below {INGEST_MIN_FPS:.0f} gate")
        self.assertLessEqual(len(monitor.snapshot(n / 20.0)["devices"]), 4)


if __name__ == "__main__":
    unittest.main()
