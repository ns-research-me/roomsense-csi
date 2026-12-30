"""Corpus-accumulating nightly fuzzer for RoomSense CSI frame ingestion.

- Loads committed seeds from tests/fuzz_corpus/*.json (base64 raw bytes).
- Mutates bytes/JSON structure with a seeded RNG, parses through the real
  parse_frame boundary, and feeds accepted frames through feature extraction
  and a calibrated detector window.
- Any unexpected exception or non-finite feature is a crash: writes a JSON
  crash report into fuzz_crashes/ and exits 1 (CI auto-files an issue).
- New coverage signatures are saved back into tests/fuzz_corpus/ (bounded by
  MAX_CORPUS), which CI commits so the corpus grows across nightly runs.

Usage: python scripts/nightly_fuzz.py [--iterations N] [--seed S]
"""
from __future__ import annotations
import argparse
import base64
from dataclasses import replace
import hashlib
import json
import math
from pathlib import Path
import random
import re
import sys
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import numpy as np  # noqa: E402

from csi.detector import CSIDetector, WINDOW_FRAMES  # noqa: E402
from csi.esp32_receiver import FrameParseError, parse_frame  # noqa: E402
from csi.processing import extract_features  # noqa: E402
from csi.simulator import CSISimulator, Scenario  # noqa: E402

MAX_CORPUS = 250
MUTATION_TOKENS = [
    b"null", b"true", b"false", b"NaN", b"Infinity", b"-Infinity", b"1e308",
    b"-1e308", b"1e6", b"1000000.001", b"-1", b"0", b'"1"', b"[]", b"{}",
    b'"\\u0000"', b'"\\ud800"', b'"auth"', b'"device_id"', b"1" * 400,
]


def load_corpus(corpus_dir: Path):
    entries = []
    for path in sorted(corpus_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf8"))
            raw = base64.b64decode(data["raw_b64"])
        except Exception:
            continue
        entries.append((path, data, raw))
    return entries


def mutate(raw: bytes, rng: random.Random) -> bytes:
    data = bytearray(raw)
    op = rng.randrange(9)
    if op == 0 and data:
        i = rng.randrange(len(data)); data[i] ^= 1 << rng.randrange(8)
    elif op == 1:
        i = rng.randrange(len(data) + 1)
        data[i:i] = rng.choice(MUTATION_TOKENS)
    elif op == 2 and data:
        i = rng.randrange(len(data)); j = min(len(data), i + rng.randrange(1, 16)); del data[i:j]
    elif op == 3:
        i = rng.randrange(len(data) + 1)
        data[i:i] = rng.choice([b",", b"}", b"]", b'"', b" ", b"\n", b"\x00", b"\xff", b"~"])
    elif op == 4 and data:
        data = data[:rng.randrange(len(data))]
    elif op == 5:
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                key = rng.choice(["timestamp", "amplitudes", "phases", "rssi", "source",
                                  "device_id", "extra", "auth"])
                choice = rng.randrange(6)
                if choice == 0:
                    obj.pop(key, None)
                elif choice == 1:
                    obj[key] = rng.choice([None, True, False, "x", [], {}, 1e308,
                                           float("nan"), -1, 10**30, "\u2028", "\x00"])
                elif choice == 2 and isinstance(obj.get("amplitudes"), list):
                    obj["amplitudes"] = obj["amplitudes"][:rng.randrange(0, len(obj["amplitudes"]) + 3)]
                elif choice == 3:
                    obj["device_id"] = rng.choice(["", "A" * 33, "bad id", "CSI-01", "é", None,
                                                   "A" * 32, "A"])
                elif choice == 4:
                    obj["source"] = rng.choice(["esp32", "simulated", "other", None, 1])
                else:
                    obj["rssi"] = rng.choice([-1000, 1000, -1001, 1001, 0, -0.0, 1e308, "x", True])
                data = bytearray(json.dumps(obj, allow_nan=True).encode())
        except Exception:
            pass
    elif op == 6 and data:
        # duplicate a random slice
        i = rng.randrange(len(data)); j = min(len(data), i + rng.randrange(1, 12))
        data[i:i] = data[i:j]
    elif op == 7 and data:
        # swap two bytes
        i, j = rng.randrange(len(data)), rng.randrange(len(data)); data[i], data[j] = data[j], data[i]
    elif op == 8:
        data = bytearray(json.dumps({
            "timestamp": rng.choice([0, 1e15, -0.0, 1e308, "1"]),
            "amplitudes": [rng.choice([0.0, 1.0, 1e6, -1.0, True, "1", None])] * rng.choice([1, 2, 64, 256, 257]),
            "phases": [0.0] * 2, "rssi": -45, "device_id": "CSI-01",
        }, allow_nan=True).encode())
    return bytes(data)


def signature(raw: bytes):
    try:
        frame = parse_frame(raw)
    except FrameParseError as exc:
        msg = re.sub(r"\d+", "N", str(exc))[:70]
        tag = hashlib.sha1(msg.encode()).hexdigest()[:10]
        return f"reject:{tag}", None
    # accepted: push through DSP + detector window
    frames = [replace(frame, timestamp=float(i) * 0.05) for i in range(max(12, WINDOW_FRAMES))]
    feats = extract_features(frames)
    scalars = [feats.relative_variance, feats.motion_energy, feats.adjacent_correlation,
               feats.breathing_band_ratio, feats.motion_band_ratio,
               feats.dominant_frequency_hz, feats.step_change, feats.phase_std,
               feats.mean_rssi]
    if not all(math.isfinite(x) for x in scalars):
        raise AssertionError("non-finite feature from accepted frame")
    for arr in (feats.mean_amplitude, feats.first_quarter_mean_amplitude,
                feats.last_quarter_mean_amplitude):
        if not np.isfinite(arr).all():
            raise AssertionError("non-finite amplitude feature")
    accepted = [frame for frame in frames]
    # A 10-frame window cannot calibrate (<10 required? exactly 10 allowed), and
    # classify_window uses any length; calibrate on the same accepted stream.
    det = CSIDetector()
    det.calibrate(accepted[:10])
    res = det.classify_window(accepted[:max(12, min(len(accepted), WINDOW_FRAMES))])
    if not math.isfinite(res.anomaly_score):
        raise AssertionError("non-finite anomaly score")
    if res.classification.value not in {"empty", "presence_still", "movement",
                                        "intrusion_alert", "device_anomaly"}:
        raise AssertionError("undefined classification")
    return f"accept:n{frame.n_subcarriers}:{res.classification.value}:{int(feats.step_change > 0.09)}", None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=str(ROOT / "tests" / "fuzz_corpus"))
    ap.add_argument("--crash-dir", default=str(ROOT / "fuzz_crashes"))
    ap.add_argument("--iterations", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    corpus_dir = Path(args.corpus); crash_dir = Path(args.crash_dir)
    corpus_dir.mkdir(parents=True, exist_ok=True); crash_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    entries = load_corpus(corpus_dir)
    if not entries:
        # Bootstrap with one simulator frame if corpus is empty.
        sim = CSISimulator(seed=42).generate(Scenario.EMPTY_ROOM)[0]
        raw0 = json.dumps({**sim.to_dict(), "device_id": "CSI-01", "source": "esp32"}).encode()
        p = corpus_dir / "seed-bootstrap.json"
        p.write_text(json.dumps({"kind": "frame", "raw_b64": base64.b64encode(raw0).decode(),
                                 "signature": "seed"}), encoding="utf8")
        entries = [(p, {"raw_b64": base64.b64encode(raw0).decode()}, raw0)]
    known = set()
    for path, data, raw in entries:
        try:
            sig, _ = signature(raw)
            known.add(sig)
        except Exception:
            pass
    blobs = [raw for _, _, raw in entries]
    added = 0
    crashes = 0
    for i in range(args.iterations):
        base = rng.choice(blobs)
        candidate = mutate(base, rng)
        try:
            sig, _ = signature(candidate)
        except Exception as exc:
            crashes += 1
            digest = hashlib.sha1(candidate).hexdigest()[:12]
            report = {"iteration": i, "seed": args.seed, "sha1": digest,
                      "raw_b64": base64.b64encode(candidate).decode(),
                      "error": f"{type(exc).__name__}: {exc}",
                      "traceback": traceback.format_exc()[-2000:]}
            (crash_dir / f"crash-{digest}.json").write_text(json.dumps(report, indent=2), encoding="utf8")
            print(f"CRASH iteration {i}: {type(exc).__name__}: {exc}")
            continue
        if sig not in known and added < 12 and len(list(corpus_dir.glob("*.json"))) < MAX_CORPUS:
            digest = hashlib.sha1(candidate).hexdigest()[:12]
            out = corpus_dir / f"fuzz-{sig.replace(':', '-')[:40]}-{digest}.json"
            if not out.exists():
                out.write_text(json.dumps({"kind": "frame", "seed": args.seed,
                                           "raw_b64": base64.b64encode(candidate).decode(),
                                           "signature": sig}, indent=2), encoding="utf8")
                known.add(sig); blobs.append(candidate); added += 1
    print(json.dumps({"seed": args.seed, "iterations": args.iterations,
                      "corpus_before": len(entries), "corpus_added": added,
                      "corpus_after": len(list(corpus_dir.glob("*.json"))),
                      "crashes": crashes}))
    return 1 if crashes else 0


if __name__ == "__main__":
    raise SystemExit(main())
