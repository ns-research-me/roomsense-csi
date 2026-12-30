"""Mutation-score gate for RoomSense CSI (51 deliberate bugs, 7 modules).

Applies one textual mutant at a time to the repo working tree, runs the
targeted existing tests, restores the file, and records whether the suite
caught it (exit != 0).  Exits non-zero unless overall score >= --threshold
(default 90) AND every critical module (receiver, detector, alerts,
firmware-json) is >= --critical-threshold (default 95).

Usage: python scripts/mutation_gate.py [--threshold 90] [--critical-threshold 95]
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
repo = ROOT
out = ROOT / "mutation-gate-result.json"
PY = sys.executable
CI = [
    "tests.test_security.TestStrictFrameValidation",
    "tests.test_security.TestAuthBoundary",
    "tests.test_esp32_receiver",
]
CD = [
    "tests.test_detector.TestDetector.test_classify_each_scenario",
    "tests.test_detector.TestDetector.test_exit_transition_is_not_intrusion",
    "tests.test_detector.TestDetector.test_device_onset_is_not_intrusion",
    "tests.test_detector.TestDetector.test_entry_transition_is_intrusion",
    "tests.test_processing",
    "tests.test_correctness.TestNumericAndWindowing.test_narrowband_static_shift_does_not_mask_entry_alert",
    "tests.test_correctness.TestNumericAndWindowing.test_zero_variance_baseline_and_direct_baseline_corruption",
    "tests.test_correctness.TestNumericAndWindowing.test_sliding_windows_exact_boundaries",
    "tests.test_correctness.TestNumericAndWindowing.test_detector_event_history_is_capped",
    "tests.test_security.TestStrictFrameValidation.test_rejects_type_confusion_and_nonstandard_numbers",
]
CA = [
    "tests.test_security.TestAlertHardening",
    "tests.test_alerts",
    "tests.test_correctness.TestAlertLogicAndConcurrency",
    "tests.test_round3.TestRound3LogicAndConfig",
    "tests.test_round3.TestRound3ExpandedFuzz.test_alert_env_schema_fuzz_only_returns_config_or_alert_config_error",
]
CR = [
    "tests.test_security.TestHTTPAndBuildHardening",
    "tests.test_security.TestAuthBoundary.test_peer_pinning_blocks_first_frame_spoof_and_hides_peer",
    "tests.test_correctness.TestConnectionLogicEdges",
    "tests.test_correctness.TestAlertLogicAndConcurrency.test_connection_state_selection",
    "tests.test_round3.TestRound3LogicAndConfig",
    "tests.test_round3.TestRound3ExpandedFuzz.test_load_5x_nominal_four_rooms_and_ingress_limiter",
]
CF = ["tests.test_firmware_host", "tests.test_monitoring.TestMonitoring.test_firmware_encoder_round_trip"]
UI = ["node", "--test", "tests/replay.test.ts", "tests/snapshot.test.ts",
      "tests/validation.test.ts", "tests/detector.test.mjs"]

# (id, module, file, needle, replacement, test selection)
MUTANTS = [
    ("M01", "receiver", "csi/esp32_receiver.py",
     "MAX_FRAME_BYTES = 16384", "MAX_FRAME_BYTES = 1048576", CI),
    ("M02", "receiver", "csi/esp32_receiver.py",
     'if not isinstance(origin, str) or origin not in ("esp32", "simulated"):',
     "if False:", CI),
    ("M03", "receiver", "csi/esp32_receiver.py",
     "if auth_keys and device_id is None:", "if False and auth_keys and device_id is None:", CI),
    ("M04", "receiver", "csi/esp32_receiver.py",
     "            verify_frame(raw, key)\n        except ValueError as exc:",
     "            True  # mutation: skip HMAC verification\n        except ValueError as exc:", CI),
    ("M05", "receiver", "csi/auth.py",
     "if not hmac.compare_digest(match.group(1), expected):", "if False:", CI),
    ("M06", "receiver", "csi/auth.py",
     "    key = value.encode(\"utf-8\")\n    if not MIN_KEY_BYTES <= len(key) <= MAX_KEY_BYTES:",
     "    key = value.encode(\"utf-8\")\n    if not 0 <= len(key) <= MAX_KEY_BYTES:", CI),
    ("M07", "receiver", "csi/auth.py",
     "if any(marker in upper for marker in _PLACEHOLDER_MARKERS):", "if False:", CI),
    ("M08", "receiver", "csi/auth.py",
     'peer = str(ipaddress.IPv4Address(entry["peer"].strip()))',
     'peer = str(ipaddress.ip_address(entry["peer"].strip()))', CI),
    ("M09", "receiver", "csi/esp32_receiver.py",
     '        if key in result:\n            raise ValueError(f"duplicate JSON key: {key!r}")',
     '        if False:\n            raise ValueError(f"duplicate JSON key: {key!r}")', CI),
    ("M10", "receiver", "csi/esp32_receiver.py",
     "RECV_BUFFER_BYTES = MAX_FRAME_BYTES + 1", "RECV_BUFFER_BYTES = MAX_FRAME_BYTES + 2048", CI),
    ("M11", "simulator/numeric", "csi/simulator.py",
     "if (self.amplitudes < 0).any():", "if False:", CI + [
         "tests.test_security.TestStrictFrameValidation.test_rejects_type_confusion_and_nonstandard_numbers"]),
    ("M12", "simulator/numeric", "csi/simulator.py",
     "if (self.amplitudes > MAX_AMPLITUDE).any():", "if False:", CI + [
         "tests.test_security.TestStrictFrameValidation.test_rejects_type_confusion_and_nonstandard_numbers"]),
    ("M13", "simulator/numeric", "csi/simulator.py",
     "MAX_SUBCARRIERS = 256", "MAX_SUBCARRIERS = 1000", CI),
    ("M14", "simulator/numeric", "csi/simulator.py",
     "if not 1 <= self.n_subcarriers <= MAX_SUBCARRIERS:", "if False:", [
         "tests.test_correctness.TestNumericAndWindowing.test_simulator_constructor_and_cli_argument_validation"]),
    ("M15", "detector", "csi/detector.py",
     "shifted_entry = end_shift >= start_shift + INTRUSION_SHIFTED_MARGIN",
     "shifted_entry = False", CD),
    ("M16", "detector", "csi/detector.py",
     "        if mean_shift > EMPTY_MEAN_SHIFT_MAX:\n", "        if False:\n", CD),
    ("M17", "detector", "csi/detector.py",
     "        sigma = np.where(np.isfinite(base.std_amplitude) & (base.std_amplitude > 0),\n                         base.std_amplitude, 1.0)",
     "        sigma = base.std_amplitude", CD),
    ("M18", "detector", "csi/detector.py",
     "clean_start = start_shift <= INTRUSION_START_SHIFT_MAX", "clean_start = True", CD),
    ("M19", "detector", "csi/detector.py",
     "and rssi_shift < DEVICE_RSSI_RISE_MIN_DB):", "and True):", CD),
    ("M20", "detector", "csi/detector.py",
     "if len(self.events) > MAX_RETAINED_EVENTS:", "if len(self.events) > MAX_RETAINED_EVENTS * 3:", CD),
    ("M21", "detector", "csi/processing.py",
     "denom = float(k_centred @ k_centred) or 1.0",
     "denom = 1.0",
     ["tests.test_processing", "tests.test_security.TestStrictFrameValidation.test_dsp_rejects_nonfinite_and_handles_zero_scale_and_phases"]),
    ("M22", "detector", "csi/processing.py",
     "    if not math.isfinite(scale) or scale <= 0.0:\n        scale = 1.0",
     "    if False:\n        scale = 1.0",
     ["tests.test_processing", "tests.test_security.TestStrictFrameValidation.test_dsp_rejects_nonfinite_and_handles_zero_scale_and_phases"]),
    ("M23", "detector", "csi/processing.py",
     "if amp.shape[0] < 4:", "if amp.shape[0] < 0:", ["tests.test_processing"]),
    ("M24", "alerts", "csi/alerts.py",
     "if last is not None and 0.0 <= now_value - last < self.config.cooldown_seconds:",
     "if False and last is not None and 0.0 <= now_value - last < self.config.cooldown_seconds:", CA),
    ("M25", "alerts", "csi/alerts.py",
     '    cleaned = "".join(ch if ch.isprintable() else " " for ch in value)\n    return " ".join(cleaned.split())[:max_len]',
     '    cleaned = value\n    return " ".join(cleaned.split())[:max_len]', CA),
    ("M26", "alerts", "csi/alerts.py",
     "for secret in sorted({s for s in secrets if len(s) >= MIN_REDACT_CHARS},\n                         key=len, reverse=True):",
     "for secret in []:", CA),
    ("M27", "alerts", "csi/alerts.py",
     "smtp.starttls(context=context)", "smtp.starttls()", CA),
    ("M28", "alerts", "csi/alerts.py",
     "if config.smtp_username and not config.smtp_starttls:", "if False:", CA),
    ("M29", "alerts", "csi/alerts.py",
     "if not math.isfinite(cooldown) or not 0.0 <= cooldown <= MAX_COOLDOWN_SECONDS:",
     "if not math.isfinite(cooldown):", CA),
    ("M30", "alerts", "csi/alerts.py",
     "if len(self._pending) >= MAX_ALERT_QUEUE:", "if False:", CA),
    ("M51", "alerts", "csi/alerts.py",
     "if priority < worst[0]:", "if False:", CA),
    ("M31", "alerts", "csi/alerts.py",
     'telegram_bot_token: str = field(default="", repr=False)',
     'telegram_bot_token: str = field(default="", repr=True)', CA),
    ("M32", "alerts", "csi/alerts.py",
     'raw_path = env.get("CSI_ALERT_CONFIG", "")\n        if not isinstance(raw_path, str):\n            raise AlertConfigError("CSI_ALERT_CONFIG must be a string")',
     'raw_path = env.get("CSI_ALERT_CONFIG", "").strip()', CA + [
         "tests.test_round3.TestRound3LogicAndConfig.test_power_loss_config_corruption_duplicate_ids_and_env_types"]),
    ("M33", "rooms/connection/http", "csi/connection.py",
     "if age > DEGRADED_GAP_SECONDS:", "if age > 100.0:", CR),
    ("M34", "rooms/connection/http", "csi/connection.py",
     "HEARTBEAT_TIMEOUT_SECONDS = 5.0", "HEARTBEAT_TIMEOUT_SECONDS = 50.0", CR),
    ("M35", "rooms/connection/http", "csi/connection.py",
     "recent = [t for t in self.arrivals if now - FPS_WINDOW_SECONDS < t <= now]",
     "recent = [t for t in self.arrivals if t > now - FPS_WINDOW_SECONDS]", CR),
    ("M36", "rooms/connection/http", "csi/rooms.py",
     "if ((self.expected_peer is not None and peer != self.expected_peer)",
     "if ((False and self.expected_peer is not None and peer != self.expected_peer)", CR),
    ("M37", "rooms/connection/http", "csi/rooms.py",
     "diagnostics=(dict(sensor.diagnostics)\n                                  if kind == \"detection\" and sensor.diagnostics\n                                  else None))",
     "diagnostics=None)", CR),
    ("M38", "rooms/connection/http", "rooms.py",
     "if self.headers.get('Host') not in (f\"127.0.0.1:{port}\", f\"localhost:{port}\"):",
     "if False:", CR),
    ("M39", "rooms/connection/http", "rooms.py",
     'self.send_header("Content-Security-Policy", CSP)', "pass  # mutant", CR),
    ("M40", "rooms/connection/http", "rooms.py",
     'if self.path == "/":', 'if self.path in ("/", "/rooms.json"):', CR),
    ("M41", "firmware-json", "firmware/frame_json.h",
     "strlen(deviceId) > 32 ||", "strlen(deviceId) > 64 ||", CF),
    ("M42", "firmware-json", "firmware/frame_json.h",
     "strspn(deviceId, allowed) != strlen(deviceId)) return 0;",
     "false) return 0;", CF),
    ("M43", "firmware-json", "firmware/frame_json.h",
     "const bool useAuth = authKey != nullptr && authKey[0] != '\\0';",
     "const bool useAuth = false;", CF),
    ("M44", "firmware-json", "firmware/frame_json.h",
     "constexpr size_t AUTH_KEY_MIN_BYTES = 16;", "constexpr size_t AUTH_KEY_MIN_BYTES = 1;", CF),
    ("M45", "firmware-json", "firmware/frame_json.h",
     "if (!out || capacity < 2 ||", "if (capacity < 2 ||", CF),
    ("M46", "firmware-json", "firmware/frame_json.h",
     "if (keyLength < AUTH_KEY_MIN_BYTES || keyLength > AUTH_KEY_MAX_BYTES) return 0;",
     "if (false) return 0;", CF),
    ("M47", "dashboard", "dashboard/src/sim/detector.ts",
     "if (this.rssiRise >= THRESHOLDS.deviceRssiRise", "if (false && this.rssiRise >= THRESHOLDS.deviceRssiRise", UI),
    ("M48", "dashboard", "dashboard/src/sim/detector.ts",
     "const dtScale = Math.max(0.5, Math.min(4, step / THRESHOLDS.referenceDt));",
     "const dtScale = 1;", UI),
    ("M49", "dashboard", "dashboard/src/sim/validation.ts",
     "if (/\\p{C}/u.test(ch) || /\\p{Zl}/u.test(ch) || /\\p{Zp}/u.test(ch)) return false;",
     "if (/\\p{C}/u.test(ch)) return false;", UI),
    ("M50", "dashboard", "dashboard/src/sim/replay.ts",
     "  if (value.length > max) fail(path, `more than ${max} entries`);",
     "  if (false) fail(path, `more than ${max} entries`);", UI),
]


def run_selection(selection):
    if selection is UI:
        cmd = UI
        cwd = repo / "dashboard"
    else:
        cmd = [PY, "-m", "unittest"] + selection
        cwd = repo
    t0 = time.time()
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=120)
    return proc.returncode, round(time.time() - t0, 2), (proc.stdout + proc.stderr)[-600:]


def main():
    global out
    ap = argparse.ArgumentParser()
    ap.add_argument("--threshold", type=float, default=90.0)
    ap.add_argument("--critical-threshold", type=float, default=95.0)
    ap.add_argument("--critical-modules", default="receiver,detector,alerts,firmware-json")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    if args.out:
        out = Path(args.out)
    results = []
    for mid, module, rel, needle, repl, selection in MUTANTS:
        path = repo / rel
        original = path.read_bytes()
        text = original.decode("utf8").replace("\r\n", "\n")
        count = text.count(needle)
        if count != 1:
            results.append({"id": mid, "module": module, "file": rel, "status": "harness_error",
                            "detail": f"needle count {count}", "caught": False})
            print(mid, "HARNESS_ERROR needle count", count)
            continue
        mutated = text.replace(needle, repl, 1)
        try:
            with open(path, "w", encoding="utf8", newline="\n") as fh:
                fh.write(mutated)
            rc, secs, tail = run_selection(selection)
            caught = rc != 0
            results.append({"id": mid, "module": module, "file": rel, "caught": caught,
                            "exit_code": rc, "seconds": secs, "detail": "" if caught else "tests passed on mutant"})
            print(mid, module, "CAUGHT" if caught else "SURVIVED", f"{secs}s")
        except Exception as exc:
            results.append({"id": mid, "module": module, "file": rel, "caught": False,
                            "detail": f"runner error {type(exc).__name__}: {exc}"})
            print(mid, "ERROR", exc)
        finally:
            path.write_bytes(original)
    by_mod = {}
    for r in results:
        m = by_mod.setdefault(r["module"], {"total": 0, "caught": 0, "score": 0.0})
        m["total"] += 1
        m["caught"] += int(r["caught"])
    for m in by_mod.values():
        m["score"] = round(100.0 * m["caught"] / m["total"], 1)
    total = len(results)
    caught = sum(1 for r in results if r["caught"])
    critical = [m.strip() for m in args.critical_modules.split(",") if m.strip()]
    critical_scores = {m: by_mod.get(m, {}).get("score", 0.0) for m in critical}
    passed = (summary_overall := round(100.0 * caught / total, 1)) >= args.threshold and all(
        score >= args.critical_threshold for score in critical_scores.values())
    summary = {"total_mutants": total, "caught": caught,
               "overall_score": summary_overall,
               "threshold": args.threshold, "critical_threshold": args.critical_threshold,
               "critical_modules": critical, "critical_scores": critical_scores,
               "passed": passed, "by_module": by_mod, "results": results}
    out.write_text(json.dumps(summary, indent=2), encoding="utf8")
    print(json.dumps({k: summary[k] for k in (
        "total_mutants", "caught", "overall_score", "threshold",
        "critical_threshold", "critical_scores", "passed", "by_module")}, indent=2))
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
