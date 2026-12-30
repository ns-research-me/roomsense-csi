"""Round 6 penetration expansion: live pen-test smoke + signed-envelope edge
cases + peer/timestamp pinning."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from csi.auth import sign_frame
from csi.esp32_receiver import FrameParseError, encode_frame, parse_frame
from csi.rooms import Device, RoomMonitor
from csi.simulator import CSISimulator, Scenario


class TestPenetrationExpansion(unittest.TestCase):
    def test_live_pen_test_quick_zero_survivors(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "pen.json"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "pen_test.py"),
                 "--quick", "--out", str(out)], cwd=ROOT, capture_output=True,
                text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(out.read_text(encoding="utf8"))
            self.assertTrue(data["pass"])
            self.assertEqual(data["survivors"], 0)
            self.assertGreaterEqual(data["attacks_checks"], 35)
            for category in ("udp_auth", "udp_replay", "valid_feed", "flood",
                             "http_raw", "secrets", "config", "availability"):
                self.assertIn(category, data["by_category"])

    def test_signed_envelope_defects_rejected_and_extra_signed_accepted(self):
        key = secrets.token_urlsafe(32)
        frame = replace(CSISimulator(seed=42).generate(Scenario.EMPTY_ROOM)[0],
                        source="esp32", device_id="CSI-01")
        signed = encode_frame(frame, key)
        idx = signed.rindex(b',"auth":"')
        body = signed[:idx]  # unsigned JSON body without its closing brace
        auth = signed[idx:]
        hex_digits = auth.split(b'"')[3].decode("ascii")
        defects = [
            body + b',"auth":"' + hex_digits.upper().encode() + b'"}',
            body + b',"auth":"' + hex_digits[:-1].encode() + b'"}',
            body + b',"auth":"' + (hex_digits + "0").encode() + b'"}',
            body + b',"auth":"' + ("g" + hex_digits[1:]).encode() + b'"}',
            body + b',"auth":"' + hex_digits.encode() + b'","extra":1}',
            body + b',"auth":"' + hex_digits.encode() + b'","auth":"'
            + hex_digits.encode() + b'"}',
        ]
        for raw in defects:
            with self.assertRaises(FrameParseError):
                parse_frame(raw, auth_keys={"CSI-01": key}, require_auth=True)
        # A signed frame with an unknown extra field still authenticates.
        unsigned_bytes = body + b"}"
        unsigned = json.loads(unsigned_bytes.decode("utf8"))
        unsigned["extra"] = {"note": "harmless"}
        raw_extra = json.dumps(unsigned, separators=(",", ":")).encode()
        parsed = parse_frame(sign_frame(raw_extra, key.encode("utf8")), auth_keys={"CSI-01": key},
                             require_auth=True)
        self.assertEqual(parsed.device_id, "CSI-01")
        # Duplicate key / NaN token / wrong source fail even with valid HMAC.
        raw_dup = json.dumps(unsigned, separators=(",", ":")).encode()
        dup = raw_dup[:1] + b'"rssi":-47,' + raw_dup[1:]
        import re
        nan = re.sub(rb'"rssi":-?[0-9.]+', b'"rssi":NaN', raw_dup)
        for raw in (dup, nan):
            with self.assertRaises(FrameParseError):
                parse_frame(sign_frame(raw, key.encode("utf8")), auth_keys={"CSI-01": key},
                            require_auth=True)
        bad_source = replace(frame, source="attacker")
        with self.assertRaises(FrameParseError):
            parse_frame(encode_frame(bad_source, key), auth_keys={"CSI-01": key},
                        require_auth=True)

    def test_keyed_routing_requires_known_device_id(self):
        key = secrets.token_urlsafe(32)
        frame = replace(CSISimulator(seed=7).generate(Scenario.EMPTY_ROOM)[0],
                        source="esp32", device_id="CSI-01")
        missing = json.loads(encode_frame(frame, None).decode("utf8"))
        del missing["device_id"]
        raw_missing = json.dumps(missing, separators=(",", ":")).encode()
        with self.assertRaises(FrameParseError):
            parse_frame(sign_frame(raw_missing, key.encode("utf8")), auth_keys={"CSI-01": key},
                        require_auth=True)
        unknown = replace(frame, device_id="CSI-99")
        with self.assertRaises(FrameParseError):
            parse_frame(encode_frame(unknown, key), auth_keys={"CSI-01": key},
                        require_auth=True)
        wrong = encode_frame(frame, secrets.token_urlsafe(32))
        with self.assertRaises(FrameParseError):
            parse_frame(wrong, auth_keys={"CSI-01": key}, require_auth=True)

    def test_peer_pin_and_strict_timestamps_reject_conflicts(self):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")],
                              source="simulated", started_at=0.0)
        frames = [replace(f, device_id="CSI-01")
                  for f in CSISimulator(seed=9, sample_rate_hz=20.0).generate(
                      Scenario.EMPTY_ROOM, duration_s=1.0)]
        f0, f1 = frames[0], frames[1]
        self.assertTrue(monitor.feed(f0, "10.0.0.5", 0.05))
        self.assertFalse(monitor.feed(f1, "10.0.0.6", 0.10))  # peer conflict
        self.assertFalse(monitor.feed(f0, "10.0.0.5", 0.15))  # duplicate ts
        older = replace(f1, timestamp=f0.timestamp - 0.01)
        self.assertFalse(monitor.feed(older, "10.0.0.5", 0.20))
        self.assertTrue(monitor.feed(f1, "10.0.0.5", 0.25))
        snap = monitor.snapshot(0.25)
        self.assertEqual(snap["devices"][0]["frames"], 2)
        self.assertGreaterEqual(snap["rejected"], 3)


if __name__ == "__main__":
    unittest.main()
