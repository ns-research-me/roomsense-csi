"""Hardware graduation campaign capture / survey / replay tooling.

One command when physical ESP32 boards arrive::

    python scripts/hardware_campaign.py run --transport udp --port 5500 \
        --seconds 7200 --config rooms.json --keys auth-keys.json --out campaign.json

    python scripts/hardware_campaign.py run --transport serial --serial COM3 \
        --baud 115200 --seconds 7200 --config rooms.json --keys auth-keys.json \
        --out campaign.json

The command captures raw wire frames (base64 in JSONL, no secrets in clear
unless the board itself sends them), computes a capture-derived RF survey, and
replays the captured bytes through the production parser + RoomMonitor state
machine.  ``rehearse`` runs the same pipeline on simulated wire frames so the
tooling is exercised before hardware exists.  See
``docs/HARDWARE_GRADUATION_CAMPAIGN.md`` for the manual protocol/checklist.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
from dataclasses import replace
import json
import math
from pathlib import Path
import socket
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from csi.auth import load_auth_keys  # noqa: E402
from csi.esp32_receiver import FrameParseError, parse_frame  # noqa: E402
from csi.rooms import Device, RoomMonitor, devices_from_json  # noqa: E402
from csi.simulator import CSISimulator, Scenario  # noqa: E402


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def write_records(path: Path, records: list[dict]) -> None:
    with path.open("w", encoding="utf8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")


def read_records(path: Path) -> list[dict]:
    rows: list[dict] = []
    with path.open(encoding="utf8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                item = json.loads(line)
                if isinstance(item, dict) and isinstance(item.get("raw_b64"), str):
                    rows.append(item)
    return rows


def capture_udp(port: int, seconds: float, out: Path, host: str = "0.0.0.0",
                max_records: int = 500000) -> dict:
    records: list[dict] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.settimeout(0.5)
    deadline = time.monotonic() + max(0.0, seconds)
    try:
        while time.monotonic() < deadline and len(records) < max_records:
            try:
                data, peer = sock.recvfrom(65535)
            except socket.timeout:
                continue
            records.append({"t": round(time.time(), 6), "peer": f"{peer[0]}:{peer[1]}",
                            "raw_b64": _b64(data)})
    finally:
        sock.close()
    write_records(out, records)
    return {"transport": "udp", "records": len(records), "corpus": str(out)}


def capture_serial(port: str, baud: int, seconds: float, out: Path,
                   max_records: int = 500000) -> dict:
    try:
        import serial  # type: ignore
    except ImportError as exc:
        raise RuntimeError("pyserial is required for --transport serial") from exc
    records: list[dict] = []
    deadline = time.monotonic() + max(0.0, seconds)
    with serial.Serial(port, baudrate=baud, timeout=0.5) as stream:
        while time.monotonic() < deadline and len(records) < max_records:
            line = stream.readline()
            if not line:
                continue
            records.append({"t": round(time.time(), 6), "peer": port,
                            "raw_b64": _b64(line.strip())})
    write_records(out, records)
    return {"transport": "serial", "records": len(records), "corpus": str(out)}


def survey(corpus: Path, *, auth_keys: dict | None = None,
           require_auth: bool = False) -> dict:
    records = read_records(corpus)
    rssi: list[float] = []
    amp_means: list[float] = []
    amp_spatial_std: list[float] = []
    rejected = 0
    valid = 0
    for rec in records:
        try:
            frame = parse_frame(_unb64(rec["raw_b64"]), source="esp32",
                                auth_keys=auth_keys, require_auth=require_auth)
        except (FrameParseError, ValueError, KeyError):
            rejected += 1
            continue
        valid += 1
        rssi.append(float(frame.rssi))
        amps = frame.amplitudes
        amp_means.append(float(amps.mean()))
        amp_spatial_std.append(float(amps.std()))
    if not rssi:
        return {"records": len(records), "valid": 0, "rejected": rejected,
                "verdict": "no_valid_frames", "rssi_db": None,
                "amplitude_mean": None, "amplitude_spatial_std": None}
    rssi_mean = sum(rssi) / len(rssi)
    rssi_std = math.sqrt(sum((x - rssi_mean) ** 2 for x in rssi) / len(rssi))
    amp_std = sum(amp_spatial_std) / len(amp_spatial_std)
    verdict = "noisy" if (rssi_std >= 8.0 or max(rssi) - min(rssi) >= 16.0) else "quiet"
    return {
        "records": len(records), "valid": valid, "rejected": rejected,
        "verdict": verdict,
        "rssi_db": {"mean": round(rssi_mean, 2), "std": round(rssi_std, 2),
                    "min": round(min(rssi), 2), "max": round(max(rssi), 2)},
        "amplitude_mean": round(sum(amp_means) / len(amp_means), 4),
        "amplitude_spatial_std": round(amp_std, 4),
        "note": "heuristic capture-derived survey; follow the manual RF protocol",
    }


def _devices_for(frames: list, config: Path | None) -> list[Device]:
    if config is not None:
        rows = json.loads(config.read_text(encoding="utf8"))
        return devices_from_json(rows)
    ids = sorted({f.device_id for f in frames if f.device_id})
    if not ids:
        raise ValueError("no device IDs in capture and no --config supplied")
    return [Device(did, f"Sensor {did}", f"Room {i + 1}") for i, did in enumerate(ids)]


def replay(corpus: Path, *, config: Path | None = None,
           auth_keys: dict | None = None, require_auth: bool = False) -> dict:
    records = read_records(corpus)
    parsed = []
    rejected = 0
    for rec in records:
        try:
            frame = parse_frame(_unb64(rec["raw_b64"]), source="esp32",
                                auth_keys=auth_keys, require_auth=require_auth)
        except (FrameParseError, ValueError, KeyError):
            rejected += 1
            continue
        parsed.append((rec, frame))
    if not parsed:
        return {"records": len(records), "parsed": 0, "rejected": rejected,
                "accepted": 0, "finite_snapshot": True, "state_counts": {},
                "connection_state_counts": {}, "transitions": 0, "pass": False}
    devices = _devices_for([frame for _, frame in parsed], config)
    monitor = RoomMonitor(devices, source="esp32", started_at=0.0)
    first_t = float(records[0].get("t", 0.0))
    accepted = 0
    transitions = 0
    last_conn: dict[str, str] = {}
    for rec, frame in parsed:
        now = max(0.0, float(rec.get("t", first_t)) - first_t)
        if monitor.feed(frame, "capture", now):
            accepted += 1
        snap = monitor.snapshot(now)
        for dev in snap["devices"]:
            did = dev["id"]
            prev = last_conn.get(did)
            if prev is not None and prev != dev["connection_state"]:
                transitions += 1
            last_conn[did] = dev["connection_state"]
    final = monitor.snapshot(max(0.0, float(records[-1].get("t", first_t)) - first_t))
    try:
        json.dumps(final, allow_nan=False)
        finite = all(math.isfinite(float(d["score"])) for d in final["devices"]
                     if d.get("score") is not None)
    except (ValueError, TypeError):
        finite = False
    states = Counter(d["state"] for d in final["devices"])
    conns = Counter(d["connection_state"] for d in final["devices"])
    return {
        "records": len(records), "parsed": len(parsed), "rejected": rejected,
        "accepted": accepted, "monitor_rejected": monitor.rejected,
        "finite_snapshot": finite,
        "state_counts": dict(sorted(states.items())),
        "connection_state_counts": dict(sorted(conns.items())),
        "transitions": transitions,
        "final_reconnects": {d["id"]: d.get("reconnects", 0) for d in final["devices"]},
        "pass": finite and accepted > 0 and monitor.rejected == 0,
    }


def rehearse(out: Path, *, seconds: float = 2.0, device_id: str = "CSI-01") -> dict:
    sim = CSISimulator(seed=7, sample_rate_hz=20.0)
    records: list[dict] = []
    base_t = 1_700_000_000.0
    frame_index = 0
    duration = max(1.0, seconds)
    for scenario_index, scenario in enumerate(
            (Scenario.EMPTY_ROOM, Scenario.WALKING, Scenario.INTRUSION)):
        frames = sim.generate(scenario, duration_s=duration,
                              start_time=scenario_index * duration)
        for frame in frames:
            payload = {
                "timestamp": round(frame.timestamp, 4),
                "amplitudes": [round(float(x), 5) for x in frame.amplitudes],
                "phases": [round(float(x), 5) for x in frame.phases],
                "rssi": round(float(frame.rssi), 2),
                "source": "esp32",
                "device_id": device_id,
            }
            raw = json.dumps(payload, separators=(",", ":")).encode("utf8")
            records.append({
                "t": round(base_t + frame_index * 0.05, 6),
                "peer": "rehearsal",
                "raw_b64": _b64(raw),
            })
            frame_index += 1
    corpus = out.with_suffix(".corpus.jsonl")
    write_records(corpus, records)
    replay_result = replay(corpus)
    result = {
        "mode": "rehearsal",
        "corpus": str(corpus),
        "capture": {"records": len(records), "bytes": sum(len(_unb64(r["raw_b64"])) for r in records)},
        "survey": survey(corpus),
        "replay": replay_result,
        "pass": bool(replay_result.get("pass")),
        "note": "simulated wire frames; validates tooling only, not RF performance",
    }
    out.write_text(json.dumps(result, indent=2), encoding="utf8")
    return result


def run_campaign(args) -> dict:
    out = args.out
    corpus = out.with_suffix(".corpus.jsonl")
    auth = load_auth_keys(args.keys) if args.keys else None
    if args.transport == "udp":
        capture = capture_udp(args.port, args.seconds, corpus, host=args.host)
    else:
        capture = capture_serial(args.serial, args.baud, args.seconds, corpus)
    keys = auth if auth else None
    result = {
        "mode": "hardware" if not args.rehearse else "rehearsal",
        "corpus": str(corpus),
        "capture": capture,
        "survey": survey(corpus, auth_keys=keys, require_auth=bool(auth)),
        "replay": replay(corpus, config=args.config, auth_keys=keys,
                         require_auth=bool(auth)),
        "manual_protocol": [
            "complete RF survey quiet vs noisy channel",
            "re-tune thresholds from real captures and rerun verify/differential",
            "run physical adversarial list per docs/HARDWARE_GRADUATION_CAMPAIGN.md",
            "record pass/fail criteria and update risk register RR-01/RR-02",
        ],
    }
    result["pass"] = bool(result["replay"].get("pass"))
    out.write_text(json.dumps(result, indent=2), encoding="utf8")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hardware graduation campaign tooling")
    sub = parser.add_subparsers(dest="command", required=True)
    cap = sub.add_parser("capture", help="capture raw frames to a JSONL corpus")
    cap.add_argument("--transport", choices=("udp", "serial"), required=True)
    cap.add_argument("--host", default="0.0.0.0")
    cap.add_argument("--port", type=int, default=5500)
    cap.add_argument("--serial", default="")
    cap.add_argument("--baud", type=int, default=115200)
    cap.add_argument("--seconds", type=float, default=60.0)
    cap.add_argument("--out-corpus", type=Path, required=True)

    for name in ("survey", "replay"):
        p = sub.add_parser(name)
        p.add_argument("corpus", type=Path)
        if name == "replay":
            p.add_argument("--config", type=Path)
            p.add_argument("--keys", type=Path)
        p.add_argument("--out", type=Path)

    run = sub.add_parser("run", help="one-command capture -> survey -> replay")
    run.add_argument("--transport", choices=("udp", "serial"), default="udp")
    run.add_argument("--host", default="0.0.0.0")
    run.add_argument("--port", type=int, default=5500)
    run.add_argument("--serial", default="")
    run.add_argument("--baud", type=int, default=115200)
    run.add_argument("--seconds", type=float, default=7200.0)
    run.add_argument("--config", type=Path)
    run.add_argument("--keys", type=Path)
    run.add_argument("--rehearse", action="store_true")
    run.add_argument("--out", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.command == "capture":
        if args.transport == "udp":
            info = capture_udp(args.port, args.seconds, args.out_corpus, host=args.host)
        else:
            info = capture_serial(args.serial, args.baud, args.seconds, args.out_corpus)
        print(json.dumps(info, indent=2))
        return 0
    if args.command in ("survey", "replay"):
        if args.command == "survey":
            result = survey(args.corpus)
        else:
            keys = load_auth_keys(args.keys) if args.keys else None
            result = replay(args.corpus, config=args.config, auth_keys=keys,
                            require_auth=bool(keys))
        if args.out:
            args.out.write_text(json.dumps(result, indent=2), encoding="utf8")
        print(json.dumps(result, indent=2))
        return 0 if result.get("pass", True) else 1
    if args.rehearse:
        result = rehearse(args.out)
    else:
        result = run_campaign(args)
    print(json.dumps({"pass": result.get("pass"), "survey": result["survey"].get("verdict"),
                      "records": result["capture"].get("records")}, indent=2))
    return 0 if result.get("pass") else 1


if __name__ == "__main__":
    raise SystemExit(main())
