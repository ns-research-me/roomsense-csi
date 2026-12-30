#!/usr/bin/env python3
"""CLI demo for the RoomSense CSI.

SIMULATED DATA: by default every frame comes from the simulator in
``csi/simulator.py`` -- no WiFi hardware is read and no real room is being
monitored.  Output is labeled [SIMULATED] throughout.  Use ``--udp-port``
to instead consume real frames from an ESP32 running
``firmware/esp32_csi.ino`` (untested without hardware; see firmware/README.md).

Examples:
    python3 demo.py                      # full simulated timeline
    python3 demo.py --scenario intrusion
    python3 demo.py --scenario walking --seed 7 --duration 10
    python3 demo.py --udp-port 5500      # real ESP32 frames over UDP
"""

from __future__ import annotations

import argparse
import math
from pathlib import Path
import sys
from itertools import chain, islice

from csi import CSIDetector, CSISimulator, Scenario
from csi.alerts import AlertConfig, AlertConfigError, AlertNotifier
from csi.auth import AuthConfigError, resolve_auth_config
from csi.detector import STEP_FRAMES, WINDOW_FRAMES, sliding_windows
from csi.esp32_receiver import UDPReceiver

ROOT = Path(__file__).resolve().parent
# Disabled unless configured via environment (see README "Alert notifications").
# Loaded lazily so importing demo/tests never depends on the caller's env.
_NOTIFIER: AlertNotifier | None = None


def _get_notifier() -> AlertNotifier:
    global _NOTIFIER
    if _NOTIFIER is None:
        try:
            _NOTIFIER = AlertNotifier.from_env()
        except AlertConfigError as err:
            print(f"Alert notifications disabled: invalid configuration ({err}).",
                  flush=True)
            _NOTIFIER = AlertNotifier(AlertConfig())
    return _NOTIFIER

TIMELINE = [
    Scenario.EMPTY_ROOM,
    Scenario.PERSON_STILL,
    Scenario.WALKING,
    Scenario.INTRUSION,
    Scenario.DEVICE_ANOMALY,
    Scenario.EMPTY_ROOM,
]


def print_result(label: str, result) -> None:
    f = result.features
    print(
        f"  [{result.source.upper()}] {label:<16s} -> {result.classification.value:<16s} "
        f"score={result.anomaly_score:6.2f} shift={result.mean_shift:.3f} "
        f"rel_var={f.relative_variance:.5f} step={f.step_change:.3f} "
        f"rssi_shift={result.rssi_shift_db:+.1f} dB"
    )
    if result.event is not None:
        print(f"      EVENT: {result.event.message}")
        _get_notifier().notify(result.classification.value, source=result.source,
                               score=result.anomaly_score,
                               message=result.event.message)


def run_simulated(scenarios: list[Scenario], seed: int, duration: float) -> int:
    print("=" * 72)
    print("[SIMULATED] RoomSense CSI demo -- simulated data only.")
    print("[SIMULATED] No hardware, no real room, no real detection results.")
    print("=" * 72)
    sim = CSISimulator(seed=seed)
    detector = CSIDetector()
    detector.calibrate(sim.generate(Scenario.EMPTY_ROOM, duration_s=10.0))
    print(f"[SIMULATED] Baseline calibrated on 10 s of empty-room simulation "
          f"(seed={seed}, 64 subcarriers, 20 Hz).\n")
    clock = 0.0
    for i, scenario in enumerate(scenarios):
        frames = sim.generate(scenario, duration_s=duration,
                              start_time=clock, seed_offset=i + 1)
        clock += duration
        print_result(scenario.value, detector.classify_window(frames))
    print(f"\n[SIMULATED] {len(detector.events)} event(s) emitted. "
          "All figures above describe the simulator, not a real space.")
    return 0


def run_udp(port: int, window_frames: int = WINDOW_FRAMES, *,
            auth_keys=None, require_auth: bool = False) -> int:
    step = min(STEP_FRAMES, window_frames)
    print(f"Listening for ESP32 CSI frames on UDP port {port} ...")
    print(f"First {2 * window_frames} frames are used as the baseline. Keep the room "
          "empty until calibration completes. Ctrl-C to stop.")
    detector = CSIDetector()
    try:
        with UDPReceiver(port=port, auth_keys=auth_keys,
                         require_auth=require_auth) as receiver:
            stream = receiver.monitoring_frames()
            baseline = list(islice(stream, window_frames * 2))
            if len(baseline) < window_frames * 2:
                print("Stream ended before calibration completed.", file=sys.stderr)
                return 1
            detector.calibrate(baseline)
            print(f"[{baseline[0].source.upper()}] Baseline calibrated. Monitoring...")
            # Seed the first window with the tail of the empty-room capture.
            frames = chain(baseline[len(baseline) - window_frames + step:], stream)
            for window in sliding_windows(frames, window_frames, step):
                print_result("UDP", detector.classify_window(window))
                detector.events.clear()  # Events have already been printed.
    except OSError as err:
        print(f"Could not receive UDP frames on port {port}: {err}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0


def _duration_seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("duration must be a number") from exc
    if not math.isfinite(value) or not 0 < value <= 3600:
        raise argparse.ArgumentTypeError("duration must be finite and in (0, 3600]")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scenario", choices=[s.value for s in Scenario],
                        help="run one simulated scenario (default: full timeline)")
    parser.add_argument("--seed", type=int, default=42,
                        help="simulator seed / room profile (default 42)")
    parser.add_argument("--duration", type=_duration_seconds, default=5.0,
                        help="seconds per simulated scenario window (default 5, max 3600)")
    parser.add_argument("--udp-port", type=int, default=None,
                        help="consume real ESP32 frames on this UDP port instead")
    parser.add_argument("--auth-keys", type=Path, default=None,
                        help="per-device HMAC key file (default: $CSI_FRAME_AUTH_KEYS_FILE or auth-keys.json)")
    parser.add_argument("--allow-unauthenticated-udp", action="store_true",
                        help="explicitly allow live frames without HMAC keys (trusted LAN only)")
    args = parser.parse_args(argv)

    if args.udp_port is not None:
        if not 1 <= args.udp_port <= 65535:
            parser.error("--udp-port must be in 1..65535")
        try:
            auth_config, require_auth = resolve_auth_config(
                args.auth_keys, args.allow_unauthenticated_udp, ROOT)
        except AuthConfigError as err:
            parser.error(str(err))
        return run_udp(args.udp_port, auth_keys=auth_config,
                       require_auth=require_auth)
    scenarios = [Scenario(args.scenario)] if args.scenario else TIMELINE
    return run_simulated(scenarios, seed=args.seed, duration=args.duration)


if __name__ == "__main__":
    sys.exit(main())
