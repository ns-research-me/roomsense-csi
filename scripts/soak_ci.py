"""Wall-clock CI soak for RoomSense CSI (weekly scheduled workflow: 60 min).

Runs the real RoomMonitor pipeline in real time at 20 Hz x 4 rooms (80 fps
aggregate), cycling empty -> presence -> walking -> intrusion -> device
anomaly, with periodic JSON snapshots.  Measures current RSS and open file
descriptors from /proc on Linux (falls back to tracemalloc) after a warm-up
checkpoint and fails (exit 1) on non-finite snapshots, undefined states,
exceptions, or leak thresholds: RSS growth > 20 MB or fd growth > 5 after warmup.

Usage: python scripts/soak_ci.py [--minutes 60] [--rooms 4] [--rate 20] [--out file]
"""
from __future__ import annotations
import argparse
from dataclasses import replace
import gc
import json
import os
from pathlib import Path
import sys
import time
import tracemalloc

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from csi.rooms import Device, RoomMonitor  # noqa: E402
from csi.simulator import CSISimulator, Scenario  # noqa: E402

CYCLE_SECONDS = 50
SCENARIOS = [Scenario.EMPTY_ROOM, Scenario.PERSON_STILL, Scenario.WALKING,
             Scenario.INTRUSION, Scenario.DEVICE_ANOMALY]
DETECTION_STATES = {"waiting", "calibrating", "warming_up", "empty",
                    "presence_still", "movement", "intrusion_alert",
                    "device_anomaly", "offline"}
VALID_CONN = {"not_connected", "connecting", "calibrating", "connected_live",
              "degraded", "disconnected"}


def sample_memory():
    gc.collect()
    rss = None
    fds = None
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1]) / 1024.0
                break
    except OSError:
        pass
    try:
        fds = len(os.listdir("/proc/self/fd"))
    except OSError:
        pass
    if rss is None:
        current, _peak = tracemalloc.get_traced_memory()
        rss = current / (1024 * 1024)
    return {"rss_mb": round(rss, 2), "fds": fds}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=60.0)
    ap.add_argument("--rooms", type=int, default=4)
    ap.add_argument("--rate", type=int, default=20)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    tracemalloc.start()
    duration = args.minutes * 60.0
    devices = [Device(f"CSI-{i+1:02d}", f"CI sensor {i+1}", f"CI room {i+1}")
               for i in range(args.rooms)]
    sims = [CSISimulator(seed=300 + i) for i in range(args.rooms)]
    blocks = [[sim.generate(sc, duration_s=10.0, start_time=0.0, seed_offset=idx + 1)
               for idx, sc in enumerate(SCENARIOS)] for sim in sims]
    monitor = RoomMonitor(devices, "simulated", started_at=0.0)
    frames_cycle = CYCLE_SECONDS * args.rate
    warm = None
    checkpoints = []
    errors = []
    tick = 0
    frames = 0
    start = time.monotonic()
    next_snapshot = start
    snapshot_interval = min(60.0, max(2.0, duration / 10.0))
    while True:
        target = start + tick / args.rate
        now = time.monotonic()
        if now - start >= duration:
            break
        if target > now:
            time.sleep(min(target - now, 0.25))
            continue
        if now - target > 1.0:  # machine paused/slow: skip missed ticks monotonically
            tick = max(tick + 1, int((now - start) * args.rate))
            continue
        elapsed = now - start
        idx = tick % frames_cycle
        cycle = tick // frames_cycle
        seg = min(len(SCENARIOS) - 1, idx // (10 * args.rate))
        within = idx % (10 * args.rate)
        sim_now = tick / args.rate  # strictly increasing simulated timeline
        for r in range(args.rooms):
            src = blocks[r][seg][within % len(blocks[r][seg])]
            try:
                ok = monitor.feed(replace(src, timestamp=sim_now, device_id=devices[r].id,
                                          source="simulated"), "ci", sim_now)
                if not ok:
                    errors.append(f"feed rejected {devices[r].id}")
                frames += 1
            except Exception as exc:
                errors.append(f"{type(exc).__name__}: {exc}")
        tick += 1
        if now >= next_snapshot:
            snap = monitor.snapshot(sim_now)
            try:
                json.dumps(snap, allow_nan=False)
            except (TypeError, ValueError) as exc:
                errors.append(f"snapshot not finite: {exc}")
            for d in snap["devices"]:
                if d["state"] not in DETECTION_STATES or d["connection_state"] not in VALID_CONN:
                    errors.append(f"undefined state {d['state']}/{d['connection_state']}")
            cp = sample_memory()
            cp.update({"elapsed_s": round(elapsed, 2), "frames": frames,
                       "fps": round(frames / max(elapsed, 1e-9), 1)})
            checkpoints.append(cp)
            if warm is None and elapsed >= min(duration * 0.1, 30.0):
                warm = cp
            next_snapshot = now + snapshot_interval
    final = sample_memory()
    if warm is None:
        warm = checkpoints[0] if checkpoints else final
    rss_growth = round(final["rss_mb"] - warm["rss_mb"], 2)
    fd_growth = (final["fds"] - warm["fds"]) if (final["fds"] is not None and warm["fds"] is not None) else None
    leak_ok = rss_growth <= 20.0 and (fd_growth is None or fd_growth <= 5)
    result = {"mode": "wall-clock CI soak", "requested_minutes": args.minutes,
              "actual_seconds": round(time.monotonic() - start, 2),
              "rooms": args.rooms, "rate_hz": args.rate, "frames": frames,
              "avg_fps": round(frames / max(time.monotonic() - start, 1e-9), 1),
              "warm": warm, "final": final, "rss_growth_mb": rss_growth,
              "fd_growth": fd_growth, "leak_ok": leak_ok,
              "errors": errors[:20], "error_free": not errors,
              "checkpoints": checkpoints, "passed": leak_ok and not errors}
    out = json.dumps(result, indent=2)
    if args.out:
        Path(args.out).write_text(out, encoding="utf8")
    print(out[-3000:])
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
