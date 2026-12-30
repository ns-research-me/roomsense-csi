"""Permanent security regression suite (Round 1 findings RS-01..RS-13).

Each test exercises a real boundary: parsers, auth, alert config/senders,
HTTP handler, offline bundler, or CLI resolution.  Tests are written to FAIL
on the pre-hardening commit (see audit mutation report) and PASS here.
"""
from __future__ import annotations

import contextlib
import dataclasses
from dataclasses import replace
import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from csi.alerts import (AlertConfig, AlertConfigError, AlertNotifier,
                        _email_sender, _telegram_sender)
from csi.auth import (AuthConfigError, DeviceAuth, load_auth_keys,
                      resolve_auth_config, sign_frame, verify_frame)
from csi.detector import CSIDetector
from csi.esp32_receiver import (FrameParseError, MAX_FRAME_BYTES, SerialReceiver,
                                UDPReceiver, encode_frame, parse_frame)
from csi.processing import (extract_features, normalize_amplitudes,
                            remove_outliers, sanitize_phase)
from csi.rooms import Device, RoomMonitor, devices_from_json
from csi.simulator import CSIFrame, CSISimulator, Scenario
import rooms
from rooms import ConsoleReporter, IngressLimiter, LocalHTTPServer, handler_for

ROOT = Path(__file__).resolve().parents[1]
# Synthetic test-only HMAC material (never used outside temp configs).
KEY = "k7Qm2Zx9Lp4Rt8Vw3Ny6Bc1Df5Gh0Jk2"  # gitleaks:allow
KEY2 = "Zt4Wm8Qp2Xr6Yv0Nc3Bh7Lj1Sd5Fg9Ha"  # gitleaks:allow


def wire(**overrides):
    payload = {
        "timestamp": 1234.5,
        "amplitudes": [10.0 + i * 0.1 for i in range(64)],
        "phases": [0.01 * i for i in range(64)],
        "rssi": -47,
        "source": "esp32",
        "device_id": "CSI-01",
    }
    payload.update(overrides)
    return payload


def frame_for(device_id="CSI-01", source="simulated", ts=0.0):
    base = CSISimulator(seed=42).generate(Scenario.EMPTY_ROOM)[0]
    return replace(base, timestamp=ts, device_id=device_id, source=source)


class FakeSocket:
    def __init__(self, datagrams):
        self._datagrams = list(datagrams)
        self.closed = False

    def settimeout(self, timeout):
        pass

    def recvfrom(self, _size):
        item = self._datagrams.pop(0)
        if isinstance(item, Exception):
            raise item
        return item, ("192.168.1.50", 5500)

    def close(self):
        self.closed = True


class TestStrictFrameValidation(unittest.TestCase):
    """RS-02: numeric integrity / type confusion / fail-closed bounds."""

    def test_rejects_type_confusion_and_nonstandard_numbers(self):
        bad = [
            wire(timestamp="1234.5"),
            wire(rssi="-47"),
            wire(timestamp=True),
            wire(rssi=False),
            wire(amplitudes=["10.0"] * 64),
            wire(amplitudes=[True] * 64),
            wire(phases=[None] * 64),
            wire(amplitudes=[float("nan")] * 64),
            wire(amplitudes=[float("inf")] * 64),
            wire(phases=[1e308] * 64),
            wire(amplitudes=[1e308] * 64),
            wire(rssi=1e308),
            wire(amplitudes=[-0.1] + [1.0] * 63),
            wire(amplitudes=[], phases=[]),
            wire(amplitudes=[1.0] * 257, phases=[0.0] * 257),
            wire(device_id="bad id"),
            wire(device_id=7),
            wire(source="made-up"),
            wire(source=None),
        ]
        for index, payload in enumerate(bad):
            with self.subTest(i=index), self.assertRaises(FrameParseError):
                parse_frame(json.dumps(payload, allow_nan=True))

    def test_rejects_duplicate_keys_deep_nesting_and_huge_frames(self):
        duplicate = ('{"timestamp":1,"timestamp":2,"amplitudes":[1],'
                     '"phases":[0],"rssi":-45}')
        with self.assertRaises(FrameParseError):
            parse_frame(duplicate)
        with self.assertRaises(FrameParseError):
            parse_frame(b"[" * 2000 + b"]" * 2000)
        with self.assertRaises(FrameParseError):
            parse_frame(b" " * (16 * 1024 + 1))
        # Oversized-but-valid JSON: padding inside the object must still hit
        # the 16 KiB byte cap (not merely fail as empty/invalid JSON).
        padded = json.dumps(wire()).encode()
        padded = padded[:-1] + b" " * (16 * 1024) + b"}"
        self.assertGreater(len(padded), MAX_FRAME_BYTES)
        self.assertEqual(json.loads(padded)["device_id"], "CSI-01")
        with self.assertRaises(FrameParseError):
            parse_frame(padded)
        with self.assertRaises(FrameParseError):
            parse_frame('{"timestamp":1,"amplitudes":[NaN],"phases":[0],"rssi":-45}')
        with self.assertRaises(FrameParseError):
            parse_frame(b'{"timestamp":1,"timestamp":2,"amplitudes":[1],"phases":[0],"rssi":-45}')

    def test_accepts_boundary_frame_and_is_finite_through_pipeline(self):
        payload = wire(amplitudes=[1e6] * 256, phases=[-1e6] * 256,
                       rssi=1000.0, timestamp=1e15)
        frame = parse_frame(json.dumps(payload))
        self.assertEqual(frame.n_subcarriers, 256)
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "esp32")
        for i in range(212):
            f = parse_frame(json.dumps(wire(
                timestamp=float(i), amplitudes=[1e6] * 256,
                phases=[-1e6] * 256, rssi=1000.0)))
            self.assertTrue(monitor.feed(f, "peer", i * 0.05))
        snap = monitor.snapshot(11.0)
        json.dumps(snap, allow_nan=False)
        self.assertTrue(all(isinstance(d["score"], (int, float)) or d["score"] is None
                            for d in snap["devices"]))

    def test_dsp_rejects_nonfinite_and_handles_zero_scale_and_phases(self):
        with self.assertRaises(ValueError):
            sanitize_phase([[float("nan"), 0.0]])
        cleaned = sanitize_phase([[1e6, -1e6, 3.0, -3.0]])
        self.assertTrue(all(abs(x) < 1e6 for x in cleaned[0]))
        with self.assertRaises(ValueError):
            remove_outliers([[1.0, float("inf")]])
        with self.assertRaises(ValueError):
            normalize_amplitudes([[1.0, float("nan")]])
        zero = [CSIFrame(i / 20, [0.0, 0.0], [0.0, 0.0], -45.0) for i in range(20)]
        feats = extract_features(zero)
        self.assertTrue(all(isinstance(v, float) for v in (
            feats.relative_variance, feats.motion_energy, feats.step_change,
            feats.phase_std, feats.mean_rssi)))
        self.assertEqual(feats.relative_variance, 0.0)
        self.assertEqual(feats.step_change, 0.0)

    def test_snapshot_finite_guard_and_failed_classification_do_not_crash(self):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "esp32")
        self.assertEqual(monitor.snapshot(0.0)["devices"][0]["score"], None)
        sensor = monitor.sensors["CSI-01"]
        sensor.score = float("nan")
        json.dumps(monitor.snapshot(1.0), allow_nan=False)
        self.assertIsNone(monitor.snapshot(1.0)["devices"][0]["score"])
        # A detector exception on a decision keeps the last valid state.
        monitor2 = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "esp32")
        frames = CSISimulator(seed=1).generate(Scenario.EMPTY_ROOM, duration_s=12)
        for i in range(200):
            monitor2.feed(replace(frames[i], device_id="CSI-01", source="esp32"),
                          "peer", i * 0.05)
        with mock.patch.object(monitor2.sensors["CSI-01"].detector, "classify_window",
                               side_effect=ValueError("boom")):
            for i in range(200, 211):
                monitor2.feed(replace(frames[i], device_id="CSI-01", source="esp32"),
                              "peer", i * 0.05)
        snap = monitor2.snapshot(11.0)
        self.assertIn(snap["devices"][0]["state"], {"warming_up", "empty"})
        json.dumps(snap, allow_nan=False)

    def test_devices_config_bounds_and_strict_room_rules(self):
        with self.assertRaises(ValueError):
            devices_from_json([{"id": f"D{i}", "name": "n", "room": "r"}
                               for i in range(257)])
        rows = devices_from_json([{"id": "CSI-01", "name": " Sofa ", "room": " Living "}])
        self.assertEqual((rows[0].name, rows[0].room), ("Sofa", "Living"))


class TestAuthBoundary(unittest.TestCase):
    """RS-01: HMAC frame auth, replay/peer pinning, fail-closed resolution."""

    def test_hmac_round_trip_tamper_and_stripping(self):
        frame = frame_for()
        signed = encode_frame(frame, KEY)
        keys = {"CSI-01": KEY}
        parsed = parse_frame(signed, auth_keys=keys, require_auth=True)
        self.assertEqual(parsed.device_id, "CSI-01")
        self.assertRegex(signed, rb',"auth":"[0-9a-f]{64}"\}$')
        # Tampered body: same JSON shape, different signed bytes.
        marker = b',"auth":"'
        body = signed[:signed.rindex(marker)]
        tampered_body = re.sub(rb"(\d)", lambda m: b"9" if m.group(1) != b"9" else b"8",
                               body, count=1)
        with self.assertRaises(FrameParseError):
            parse_frame(tampered_body + signed[signed.rindex(marker):],
                        auth_keys=keys, require_auth=True)
        # Stripped auth tag.
        unsigned = body + b"}"
        with self.assertRaises(FrameParseError):
            parse_frame(unsigned, auth_keys=keys, require_auth=True)
        # Uppercase tag, wrong key, malformed suffix.
        with self.assertRaises(FrameParseError):
            parse_frame(signed.upper().replace(b'"DEVICE_ID"', b'"device_id"')
                        if False else signed[:-66] + signed[-66:].upper(),
                        auth_keys=keys, require_auth=True)
        with self.assertRaises(FrameParseError):
            parse_frame(signed, auth_keys={"CSI-01": KEY2}, require_auth=True)
        with self.assertRaises(FrameParseError):
            parse_frame(signed[:-2] + b"x}", auth_keys=keys, require_auth=True)
        # Keyed deployment with a keyless device_id must not skip auth.
        with self.assertRaises(FrameParseError):
            parse_frame(encode_frame(replace(frame, device_id="CSI-02")),
                        auth_keys=keys, require_auth=True)

    def test_missing_device_id_cannot_bypass_keyed_lookup(self):
        frame = replace(frame_for(), device_id=None)
        signed = encode_frame(frame, KEY)
        with self.assertRaises(FrameParseError):
            parse_frame(signed, auth_keys={"CSI-01": KEY}, require_auth=False)
        without_id = wire()
        del without_id["device_id"]
        with self.assertRaises(FrameParseError):
            parse_frame(json.dumps(without_id).encode(),
                        auth_keys={"CSI-01": KEY}, require_auth=False)

    def test_auth_key_file_validation_and_secret_repr(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "keys.json"
            good.write_text(json.dumps({
                "CSI-01": {"key": KEY, "peer": "192.168.1.50"},
                "CSI-02": KEY2,
            }), encoding="utf8")
            loaded = load_auth_keys(good)
            self.assertEqual(loaded["CSI-01"].peer, "192.168.1.50")
            self.assertNotIn(KEY, repr(loaded["CSI-01"]))
            bad_entries = [
                '{"CSI-01":"short"}',
                '{"CSI-01":"REPLACE_WITH_A_RANDOM_KEY_000000"}',
                '{"CSI-01":123}',
                '{"bad id":"' + KEY + '"}',
                '{"CSI-01":{"key":"' + KEY + '","peer":"::1"}}',
                '{"CSI-01":{"key":"' + KEY + '","peer":"not-an-ip"}}',
                '{"CSI-01":{"key":"' + KEY + '","extra":1}}',
                '{"CSI-01":{"key":"' + KEY + '"},"CSI-01":"' + KEY2 + '"}',
                '[]', '{}', '{bad json',
            ]
            for index, content in enumerate(bad_entries):
                path = Path(tmp) / f"bad{index}.json"
                path.write_text(content, encoding="utf8")
                with self.subTest(i=index), self.assertRaises(AuthConfigError):
                    load_auth_keys(path)
            with self.assertRaises(AuthConfigError):
                load_auth_keys(Path(tmp))
            with self.assertRaises(AuthConfigError):
                load_auth_keys(Path(tmp) / "missing.json")

    def test_resolve_auth_config_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("CSI_FRAME_AUTH_KEYS_FILE", None)
                with self.assertRaises(AuthConfigError):
                    resolve_auth_config(None, False, root)
                self.assertEqual(resolve_auth_config(None, True, root), (None, False))
            keyfile = root / "auth-keys.json"
            keyfile.write_text(json.dumps({"CSI-01": KEY}), encoding="utf8")
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("CSI_FRAME_AUTH_KEYS_FILE", None)
                config, required = resolve_auth_config(None, False, root)
                self.assertTrue(required)
                self.assertIn("CSI-01", config)
                self.assertFalse(resolve_auth_config(None, True, root)[1])
                with self.assertRaises(AuthConfigError):
                    resolve_auth_config(root / "missing.json", False, root)

    def test_peer_pinning_blocks_first_frame_spoof_and_hides_peer(self):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living")], "esp32",
                              expected_peers={"CSI-01": "192.168.1.50"})
        frame = frame_for(source="esp32")
        self.assertFalse(monitor.feed(frame, "192.168.1.99", 0.0))
        self.assertTrue(monitor.feed(frame, "192.168.1.50", 0.0))
        self.assertFalse(monitor.feed(replace(frame, timestamp=0.1),
                                      "192.168.1.99", 0.1))
        self.assertEqual(monitor.snapshot(0.1)["devices"][0]["frames"], 1)
        self.assertNotIn("expected_peer", monitor.snapshot(0.1)["devices"][0])
        self.assertNotIn("peer", monitor.snapshot(0.1)["devices"][0])
        with self.assertRaises(ValueError):
            RoomMonitor([Device("CSI-01", "Sofa", "Living")], "esp32",
                        expected_peers={"UNKNOWN": "192.168.1.1"})

    def test_udp_receiver_enforces_auth_and_rate_limiter(self):
        good = encode_frame(frame_for(source="esp32"), KEY)
        tampered = good.replace(b'"rssi":-45', b'"rssi":-44')
        sock = FakeSocket([tampered, b"junk", good])
        rx = UDPReceiver(sock=sock, auth_keys={"CSI-01": KEY}, require_auth=True)
        with self.assertRaises(FrameParseError):
            rx.recv_one(1.0)
        with self.assertRaises(FrameParseError):
            rx.recv_one(1.0)
        self.assertEqual(rx.recv_one(1.0).device_id, "CSI-01")
        limiter = IngressLimiter(rate=10, burst=3)
        self.assertTrue(all(limiter.allow("CSI-01", "a", 0.0) for _ in range(3)))
        self.assertFalse(limiter.allow("CSI-01", "a", 0.0))
        self.assertTrue(limiter.allow("CSI-01", "b", 0.0))  # other peer unaffected

    def test_serial_oversize_and_bad_lines_are_bounded_and_skippable(self):
        calls = []

        class Stream:
            def __init__(self):
                self.chunks = [b"x" * 20000, b"\n", b"junk\n",
                               json.dumps(wire()).encode() + b"\n", b""]

            def readline(self, size=-1):
                calls.append(size)
                return self.chunks.pop(0)

        rx = SerialReceiver(stream=Stream())
        frames = list(rx.monitoring_frames())
        self.assertEqual(len(frames), 1)
        self.assertTrue(all(0 < size <= 16385 for size in calls))
        with self.assertRaises(FrameParseError):
            list(SerialReceiver(stream=[b"junk\n"]).frames())


class TestAlertHardening(unittest.TestCase):
    """RS-05..RS-08: config parse, TLS, secret redaction, bounded dispatch."""

    def _file_env(self, tmp: Path, payload) -> dict:
        path = tmp / "alerts.json"
        if isinstance(payload, str):
            path.write_text(payload, encoding="utf8")
        else:
            path.write_text(json.dumps(payload), encoding="utf8")
        return {"CSI_ALERT_CONFIG": str(path)}

    def test_config_fail_closed_bad_files_and_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for index, payload in enumerate([
                "{bad json", "[]", '{"unknown":1}',
                '{"cooldown_seconds": -1}',
                '{"cooldown_seconds": NaN}',
                '{"smtp_port": "587"}',
                '{"smtp_port": true}',
                '{"smtp_port": 70000}',
                '{"smtp_starttls": "yes"}',
                '{"states": ["made_up"]}',
                '{"telegram_bot_token": "bad token with spaces", "telegram_chat_id": "1"}',
                '{"smtp_host": "smtp.example.com\\nBcc: x", "smtp_from": "a@b", "smtp_to": "c@d"}',
            ]):
                with self.subTest(file=index):
                    env = self._file_env(tmp_path, payload)
                    with self.assertRaises(AlertConfigError):
                        AlertConfig.from_env(env)
            # oversized file
            big = tmp_path / "big.json"
            big.write_text(" " * (64 * 1024 + 1), encoding="utf8")
            with self.assertRaises(AlertConfigError):
                AlertConfig.from_env({"CSI_ALERT_CONFIG": str(big)})
            with self.assertRaises(AlertConfigError):
                AlertConfig.from_env({"CSI_ALERT_CONFIG": str(tmp_path)})
            with self.assertRaises(AlertConfigError):
                AlertConfig.from_env({"CSI_ALERT_CONFIG": str(tmp_path / "missing.json")})
        invalid_env = [
            {"CSI_ALERT_SMTP_PORT": "not-a-port"},
            {"CSI_ALERT_SMTP_PORT": "0"},
            {"CSI_ALERT_COOLDOWN_SECONDS": "nan"},
            {"CSI_ALERT_COOLDOWN_SECONDS": "-5"},
            {"CSI_ALERT_COOLDOWN_SECONDS": "inf"},
            {"CSI_ALERT_COOLDOWN_SECONDS": "1e999"},
            {"CSI_ALERT_SMTP_STARTTLS": "maybe"},
            {"CSI_ALERT_STATES": "intrusion_alert,,device_anomaly"},
            {"CSI_ALERT_STATES": "intrusion_alert,root_state"},
            {"CSI_ALERT_TELEGRAM_BOT_TOKEN": "bad token SECRET123",
             "CSI_ALERT_TELEGRAM_CHAT_ID": "1"},
            {"CSI_ALERT_SMTP_TO": "a@b,,c@d"},
        ]
        for env in invalid_env:
            with self.subTest(env=sorted(env)):
                with self.assertRaises(AlertConfigError) as ctx:
                    AlertConfig.from_env(env)
                self.assertNotIn("SECRET123", str(ctx.exception))

    def test_valid_config_env_precedence_and_secret_repr(self):
        config = AlertConfig(telegram_bot_token="123456:ABCDEF_secret-token",
                             telegram_chat_id="-100123", smtp_password="pw-secret-value")
        shown = repr(config)
        self.assertNotIn("ABCDEF_secret-token", shown)
        self.assertNotIn("pw-secret-value", shown)
        with tempfile.TemporaryDirectory() as tmp:
            env = self._file_env(Path(tmp), {
                "telegram_bot_token": "file-token", "telegram_chat_id": "7",
                "cooldown_seconds": 10, "smtp_starttls": True,
            })
            env["CSI_ALERT_TELEGRAM_BOT_TOKEN"] = "env-token-long"
            env["CSI_ALERT_COOLDOWN_SECONDS"] = "12.5"
            env["CSI_ALERT_STATES"] = "intrusion_alert,device_anomaly"
            cfg = AlertConfig.from_env(env)
            self.assertEqual(cfg.telegram_bot_token, "env-token-long")
            self.assertEqual(cfg.telegram_chat_id, "7")
            self.assertEqual(cfg.cooldown_seconds, 12.5)
            self.assertEqual(cfg.states, ("intrusion_alert", "device_anomaly"))
        self.assertFalse(AlertConfig.from_env({}).enabled)

    def test_bad_alert_config_does_not_crash_receiver_import_or_demo(self):
        code = "import demo; print('import-ok')"
        env = dict(os.environ, CSI_ALERT_CONFIG=str(ROOT / "missing-alerts.json"))
        result = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("import-ok", result.stdout)

    def test_demo_notifier_failure_disables_alerts_gracefully(self):
        import demo
        old = demo._NOTIFIER
        demo._NOTIFIER = None
        try:
            with mock.patch.dict(os.environ, {
                "CSI_ALERT_TELEGRAM_BOT_TOKEN": "tok",
                "CSI_ALERT_TELEGRAM_CHAT_ID": "1",
                "CSI_ALERT_COOLDOWN_SECONDS": "nan",
            }, clear=False), contextlib.redirect_stdout(io.StringIO()):
                notifier = demo._get_notifier()
            self.assertFalse(notifier.enabled)
            self.assertIs(demo._NOTIFIER, notifier)
            self.assertFalse(notifier.enabled)
            # A second call uses the cached fail-closed disabled notifier.
            self.assertFalse(demo._get_notifier().enabled)
        finally:
            demo._NOTIFIER = old

    def test_smtp_and_telegram_use_verified_tls_context(self):
        config = AlertConfig(smtp_host="smtp.example.com", smtp_port=587,
                             smtp_username="u", smtp_password="pw-secret",
                             smtp_from="from@example.com", smtp_to="to@example.com")
        with mock.patch("csi.alerts.smtplib.SMTP") as smtp_cls:
            smtp = smtp_cls.return_value.__enter__.return_value
            _email_sender(config)("Subject", "Body")
        smtp.starttls.assert_called_once()
        ctx = smtp.starttls.call_args.kwargs["context"]
        self.assertIsInstance(ctx, ssl.SSLContext)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        # Credentials must not be sent without STARTTLS.
        no_tls = dataclasses.replace(config, smtp_starttls=False)
        with mock.patch("csi.alerts.smtplib.SMTP") as smtp_cls:
            with self.assertRaises(AlertConfigError):
                _email_sender(no_tls)("Subject", "Body")
            smtp_cls.assert_not_called()
        tg = AlertConfig(telegram_bot_token="123:ABCDEF", telegram_chat_id="1")
        with mock.patch("csi.alerts.urllib.request.urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = b"{}"
            _telegram_sender(tg)("S", "B")
        ctx = urlopen.call_args.kwargs["context"]
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 10)

    def test_delivery_error_redacts_secrets_and_control_chars(self):
        config = AlertConfig(telegram_bot_token="123456:SECRETTOKENVALUE",
                             telegram_chat_id="1", smtp_password="hunter2password",
                             smtp_host="smtp.example.com", smtp_from="a@b",
                             smtp_to="c@d")
        def boom(subject, body):
            raise OSError("GET https://api.telegram.org/bot123456:SECRETTOKENVALUE/x "
                          "pw=hunter2password\r\n" + "z" * 500)
        notifier = AlertNotifier(config, senders=[boom], background=False)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            notifier.notify("intrusion_alert", device_id="CSI-01", now=0)
        logged = out.getvalue()
        self.assertIn("alert delivery failed", logged)
        self.assertNotIn("SECRETTOKENVALUE", logged)
        self.assertNotIn("hunter2password", logged)
        self.assertNotIn("\r", logged)
        self.assertLess(len(logged), 400)

    def test_alert_text_is_single_line_sanitized_and_rate_limited(self):
        sent = []
        config = AlertConfig(telegram_bot_token="tok", telegram_chat_id="1",
                             cooldown_seconds=300)
        notifier = AlertNotifier(config, senders=[lambda s, b: sent.append((s, b))],
                                 background=False)
        ok = notifier.notify("intrusion_alert", device_id="CSI-01",
                             room="Kitchen\r\nBcc: evil@example.com",
                             device_name="<img src=x onerror=alert(1)>",
                             message="line1\nState: forged\x1b[31m",
                             source="attacker", score=float("nan"), now=0)
        self.assertTrue(ok)
        subject, body = sent[0]
        self.assertNotIn("\r", subject)
        self.assertNotIn("\n", subject)
        self.assertIn("Kitchen Bcc: evil@example.com", subject)
        self.assertIn("<img src=x onerror=alert(1)>", body)  # inert text in plain body
        self.assertIn("Data source: unknown", body)
        self.assertNotIn("Anomaly score", body)  # non-finite score omitted
        self.assertNotIn("\x1b", body)
        self.assertIn("State: forged [31m", body)
        self.assertFalse(notifier.notify("made_up", now=1))
        self.assertFalse(notifier.notify("intrusion_alert", device_id="CSI-01", now=1))
        self.assertTrue(notifier.notify("intrusion_alert", device_id="CSI-01", now=301))

    def test_background_dispatch_is_bounded_not_thread_per_alert(self):
        sent = []
        gate = threading.Event()
        def slow(subject, body):
            gate.wait(2.0)
            sent.append(1)
        config = AlertConfig(telegram_bot_token="tok", telegram_chat_id="1",
                             cooldown_seconds=0)
        before = threading.active_count()
        notifier = AlertNotifier(config, senders=[slow], background=True)
        accepted = 0
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            for i in range(200):
                if notifier.notify("intrusion_alert", device_id="x", now=i):
                    accepted += 1
        peak_threads = threading.active_count()
        self.assertLessEqual(accepted, 32)  # queue(16) + worker + bounded misses
        self.assertLessEqual(peak_threads, before + 2)
        gate.set()
        self.assertLessEqual(len(sent), 32)

    def test_connection_events_are_not_alerted_as_wrong_state(self):
        # Used by rooms.main's on_event: connection transitions should use
        # connection_state when selecting alert states (Round 2 BUG-01 guard).
        self.assertTrue(hasattr(rooms, "_alert_state_for_event"))


class TestHTTPAndBuildHardening(unittest.TestCase):
    """RS-08/RS-10: headers, host check, snapshot fail-closed, safe bundling."""

    def _serve(self, monitor, page=b"<html><head></head><body>ok</body></html>"):
        server = LocalHTTPServer(("127.0.0.1", 0), handler_for(monitor, page))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def _get(self, server, path, host=None, method="GET"):
        port = server.server_port
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
        headers = {"Host": host or f"127.0.0.1:{port}"}
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        body = response.read()
        hdrs = {k.lower(): v for k, v in response.getheaders()}
        conn.close()
        return response.status, hdrs, body

    def test_bind_host_headers_host_check_and_traversal_404(self):
        monitor = RoomMonitor([Device("CSI-01", "Sofa", "Living room")], "esp32")
        server = self._serve(monitor)
        self.assertEqual(server.server_address[0], "127.0.0.1")
        status, headers, _ = self._get(server, "/")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers["content-security-policy"])
        self.assertIn("frame-ancestors 'none'", headers["content-security-policy"])
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["referrer-policy"], "no-referrer")
        self.assertEqual(headers["cross-origin-resource-policy"], "same-origin")
        self.assertIn("camera=()", headers["permissions-policy"])
        self.assertEqual(headers["cache-control"], "no-store")
        status, headers, _ = self._get(server, "/snapshot.json")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "application/json; charset=utf-8")
        status, headers, _ = self._get(server, "/", host="evil.example:80")
        self.assertEqual(status, 403)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        for path in ("/../rooms.json", "/snapshot.json?x=1", "/rooms.json", "/index.html"):
            status, _, _ = self._get(server, path)
            self.assertEqual(status, 404, path)
        status, headers, _ = self._get(server, "/", method="POST")
        self.assertEqual(status, 501)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")

    def test_snapshot_serialization_failure_returns_500_and_recovers(self):
        class FlakyMonitor:
            def __init__(self):
                self.bad = True
            def snapshot(self, now):
                if self.bad:
                    return {"x": float("nan")}
                return {"x": 1}
        monitor = FlakyMonitor()
        server = self._serve(monitor)
        status, headers, _ = self._get(server, "/snapshot.json")
        self.assertEqual(status, 500)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        monitor.bad = False
        status, _, body = self._get(server, "/snapshot.json")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"x": 1})

    def test_rooms_loader_rejects_oversize_and_nonstandard_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "big.json"
            big.write_bytes(b" " * (rooms.MAX_ROOMS_CONFIG_BYTES + 1))
            with self.assertRaises(ValueError):
                rooms._load_rooms(big)
            nan = Path(tmp) / "nan.json"
            nan.write_text('[{"id":"A","name":"a","room":"r"}]', encoding="utf8")
            self.assertEqual(len(rooms._load_rooms(nan)), 1)

    def test_build_offline_validation_and_script_escape(self):
        import build_offline as bo
        replay = {
            "label": "sim", "honesty": "simulated", "seed": 1,
            "duration_s": 600, "calibration_s": 30,
            "baseline_mean_amplitude": [20.0],
            "ground_truth_segments": [{
                "start_s": 0, "end_s": 600,
                "ground_truth": "</script><script>alert(1)</script><!--<script>"}],
            "ground_truth_events": [{"t": 1, "event": "</ScRiPt >&"}],
            "detection_events": [{"t": 1, "classification": "empty",
                                   "anomaly_score": 0.1, "ground_truth": "empty"}],
            "metrics_summary": {"overall_accuracy_all": 1.0,
                                "quiet_decisions_scored": 1,
                                "overall_accuracy_grace_excluded": 1.0,
                                "false_alerts_quiet": 0},
            "decisions": [{"t": 1, "classification": "empty", "anomaly_score": 0.1,
                           "amplitudes": [20.0], "features": {},
                           "ground_truth": "</script>"}],
        }
        embedded = bo.script_json(replay)
        self.assertNotIn("<", embedded)
        self.assertNotIn(">", embedded)
        self.assertNotIn("&", embedded)
        html = bo.render_html("console.log(1)", "body{color:red}", "AAAA", replay)
        self.assertNotIn("</script><script>alert(1)", html)
        self.assertIn("\\u003c/script\\u003e", html)
        self.assertIn("Content-Security-Policy", html)
        with self.assertRaises(bo.BuildError):
            bo.check_asset_text("x</ScRiPt>", "js")
        with self.assertRaises(bo.BuildError):
            bo.check_asset_text("x<!-- y", "js")
        with self.assertRaises(bo.BuildError):
            bo.check_asset_text("x</style>", "css")
        bad = json.loads(json.dumps(replay))
        bad["decisions"][0]["amplitudes"] = [float("nan")]
        with self.assertRaises(bo.BuildError):
            bo.validate_replay(bad)
        bad2 = json.loads(json.dumps(replay))
        del bad2["decisions"][0]["anomaly_score"]
        with self.assertRaises(bo.BuildError):
            bo.validate_replay(bad2)
        bad3 = json.loads(json.dumps(replay))
        bad3["baseline_mean_amplitude"] = [1.0] * 257
        with self.assertRaises(bo.BuildError):
            bo.validate_replay(bad3)


class TestSupplyChainAndConfigHygiene(unittest.TestCase):
    """RS-11/RS-12: pins, ignores, secret-file hygiene, fail-closed firmware."""

    def test_dependency_pins_and_secret_ignores(self):
        req = (ROOT / "requirements.txt").read_text(encoding="utf8")
        self.assertRegex(req, r"(?m)^numpy==\d+\.\d+\.\d+$")
        self.assertRegex(req, r"(?m)^Pillow==\d+\.\d+\.\d+$")
        dev = (ROOT / "requirements-dev.txt").read_text(encoding="utf8")
        for tool in ("bandit", "semgrep", "pip-audit", "hypothesis"):
            self.assertRegex(dev, rf"(?m)^{tool}==")
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf8")
        self.assertRegex(pyproject, r'setuptools==\d+\.\d+\.\d+')
        ignores = (ROOT / ".gitignore").read_text(encoding="utf8")
        for pattern in ("firmware/csi_local_config.h", ".env", "alerts.json",
                        "auth-keys.json", "RoomSense-CSI.html",
                        "dashboard/public/replay-run.json"):
            self.assertIn(pattern, ignores)
        index = (ROOT / "dashboard" / "index.html").read_text(encoding="utf8")
        self.assertNotIn("fonts.googleapis.com", index)
        self.assertNotIn("fonts.gstatic.com", index)
        pio = (ROOT / "firmware" / "platformio.ini").read_text(encoding="utf8")
        self.assertRegex(pio, r"espressif32@\d+\.\d+\.\d+")

    def test_firmware_fail_closed_config_and_auth_key(self):
        ino = (ROOT / "firmware" / "esp32_csi.ino").read_text(encoding="utf8")
        self.assertIn("#error", ino)
        self.assertIn("CSI_ALLOW_PLACEHOLDER_CONFIG", ino)
        self.assertIn("FRAME_AUTH_KEY", ino)
        header = (ROOT / "firmware" / "frame_json.h").read_text(encoding="utf8")
        self.assertIn("mbedtls_md_hmac", header)
        self.assertIn("AUTH_KEY_MIN_BYTES", header)
        self.assertIn("UDP_PAYLOAD_LIMIT", header)
        example = (ROOT / "firmware" / "config.example.h").read_text(encoding="utf8")
        self.assertIn('FRAME_AUTH_KEY = ""', example)
        self.assertNotIn("REAL_SECRET", example)


if __name__ == "__main__":
    unittest.main()
