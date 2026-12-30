"""Recurring adversarial game-day runner (weekly persona / monthly chaos /
quarterly re-audit readiness).

The calendar and persona rotation are documented in
``docs/GAME_DAY_CALENDAR.md`` and scheduled by
``.github/workflows/security-calendar.yml``.  Every run writes a short report:
what was tried, what survived, what changed.

Examples::

    python scripts/game_day.py --mode weekly --persona 5 --out report.md
    python scripts/game_day.py --mode chaos --out chaos-report.md
    python scripts/game_day.py --mode quarterly --out quarterly-report.md
"""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]

PERSONAS = [
    {"id": "a", "name": "Script kiddie", "round": "R1/R2",
     "tests": ["tests.test_security.TestStrictFrameValidation",
               "tests.test_esp32_receiver"]},
    {"id": "b", "name": "LAN neighbor", "round": "R1/R2/R5",
     "tests": ["tests.test_security.TestAuthBoundary",
               "tests.test_round5.TestPhysicalReplayCloneControls"]},
    {"id": "c", "name": "Malicious config/data author", "round": "R1/R2",
     "tests": ["tests.test_security.TestHTTPAndBuildHardening",
               "tests.test_round3.TestRound3LogicAndConfig.test_power_loss_config_corruption_duplicate_ids_and_env_types"]},
    {"id": "d", "name": "Resource attacker", "round": "R1/R2",
     "tests": ["tests.test_round3.TestRound3ExpandedFuzz",
               "tests.test_perf_gate"]},
    {"id": "e", "name": "Privacy observer", "round": "R1/R2/R5",
     "tests": ["tests.test_security.TestHTTPAndBuildHardening.test_bind_host_headers_host_check_and_traversal_404",
               "tests.test_security.TestAlertHardening.test_delivery_error_redacts_secrets_and_control_chars"]},
    {"id": "f", "name": "Supply-chain attacker", "round": "R1/R2",
     "tests": ["tests.test_security.TestSupplyChainAndConfigHygiene",
               "tests.test_firmware_host"]},
    {"id": "g", "name": "Impatient power user", "round": "R3",
     "tests": ["tests.test_round3.TestRound3LogicAndConfig.test_power_loss_config_corruption_duplicate_ids_and_env_types",
               "tests.test_round3.TestRound3LogicAndConfig.test_clock_jumps_do_not_break_fps_or_state_machine"]},
    {"id": "h", "name": "Careless deployer", "round": "R3/R5",
     "tests": ["tests.test_security.TestAuthBoundary.test_resolve_auth_config_fails_closed",
               "tests.test_security.TestHTTPAndBuildHardening.test_bind_host_headers_host_check_and_traversal_404"]},
    {"id": "i", "name": "Alert-fatigue attacker", "round": "R3",
     "tests": ["tests.test_round3.TestRound3LogicAndConfig.test_alert_fatigue_cannot_block_real_intrusion_alert",
               "tests.test_alerts"]},
    {"id": "j", "name": "RF/physics adversarial environment", "round": "R4",
     "tests": ["tests.test_correctness.TestNumericAndWindowing",
               "tests.test_detector"]},
    {"id": "k", "name": "Hardware/firmware attacker", "round": "R5",
     "tests": ["tests.test_firmware_host",
               "tests.test_round5.TestPhysicalReplayCloneControls"]},
    {"id": "l", "name": "Social engineer / privacy insider", "round": "R5",
     "tests": ["tests.test_round5.TestSelfMonitor", "tests.test_round5.TestAuditTrail",
               "tests.test_round5.TestHealthInSnapshot"]},
]

CHAOS_TESTS = [
    "tests.test_round3.TestRound3LogicAndConfig.test_power_loss_config_corruption_duplicate_ids_and_env_types",
    "tests.test_round3.TestRound3LogicAndConfig.test_clock_jumps_do_not_break_fps_or_state_machine",
    "tests.test_round3.TestRound3ExpandedFuzz.test_load_5x_nominal_four_rooms_and_ingress_limiter",
    "tests.test_round3.TestRound3ExpandedFuzz.test_semantic_rf_bursts_narrowband_loss_and_drift_stay_finite",
    "tests.test_connection.TestConnectionLifecycle.test_disconnect_during_calibration_and_partial_system",
]


def _run(cmd: list[str], cwd: Path = ROOT, timeout: int = 300,
         env: dict | None = None) -> dict:
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                          encoding="utf8", errors="replace", timeout=timeout)
    tail = (proc.stdout + "\n" + proc.stderr).strip().splitlines()[-8:]
    return {"cmd": cmd, "rc": proc.returncode, "tail": tail}


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _get(port: int, host_header: str | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    conn.request("GET", "/snapshot.json",
                 headers={"Host": host_header or f"127.0.0.1:{port}"})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, body


def _wait_snapshot(port: int, seconds: float = 12.0) -> tuple[int, dict]:
    deadline = time.monotonic() + seconds
    last_error = "not started"
    while time.monotonic() < deadline:
        try:
            status, body = _get(port)
            if status == 200:
                return status, json.loads(body)
            last_error = f"status {status}"
        except (OSError, ValueError) as exc:
            last_error = type(exc).__name__
        time.sleep(0.2)
    raise RuntimeError(f"receiver did not answer: {last_error}")


def _stop(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _start_receiver(config: Path, audit: Path) -> tuple[subprocess.Popen, int, Path]:
    port = _free_port()
    env = dict(os.environ, CSI_AUDIT_LOG=str(audit), PYTHONIOENCODING="utf8",
               CSI_SELF_MONITOR_SILENCE_SECONDS="1")
    for key in list(env):
        if key.startswith("CSI_ALERT") and key != "CSI_SELF_MONITOR_SILENCE_SECONDS":
            env.pop(key, None)
    proc = subprocess.Popen(
        [sys.executable, "rooms.py", "--simulate", "--port", str(port),
         "--config", str(config)], cwd=ROOT, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        encoding="utf8", errors="replace")
    return proc, port, audit


def _run_list(tests: list[str], timeout: int = 300) -> dict:
    return _run([sys.executable, "-m", "unittest", *tests], timeout=timeout)


def _run_catalogs(tools: Path, salt: int) -> list[dict]:
    results = []
    specs = [
        ("attack_catalog.py", "R1/R2 catalog (205)"),
        ("round3_catalog.py", "R3 catalog (61)"),
        ("round4_catalog.py", "R4 catalog (326)"),
        ("round6_catalog.py", "R6 penetration catalog (80)"),
    ]
    catalog_env = dict(os.environ)
    fw_bin = tools.parent / "evidence" / "fw_host_harness.exe"
    if fw_bin.exists() and "ROOMSENSE_FW_HOST_BIN" not in catalog_env:
        catalog_env["ROOMSENSE_FW_HOST_BIN"] = str(fw_bin)
    with tempfile.TemporaryDirectory(prefix="gameday-cat-") as tmp:
        for script, label in specs:
            out = Path(tmp) / f"{script}.json"
            cmd = _run([sys.executable, str(tools / script), str(ROOT), str(out),
                        "--salt", str(salt)], cwd=tools, timeout=300, env=catalog_env)
            survivors = None
            if out.exists():
                try:
                    data = json.loads(out.read_text(encoding="utf8"))
                    survivors = data.get("survivors")
                except ValueError:
                    survivors = "unreadable"
            results.append({"label": label, "rc": cmd["rc"], "survivors": survivors,
                            "passed": cmd["rc"] == 0 and (survivors in (0, None))})
    return results


def run_weekly(persona_index: int, out: Path, catalog_tools: Path | None,
               salt: int) -> dict:
    persona = PERSONAS[persona_index % len(PERSONAS)]
    test_result = _run_list(persona["tests"])
    catalogs = _run_catalogs(catalog_tools, salt) if catalog_tools else []
    survived = test_result["rc"] != 0 or any(not c["passed"] for c in catalogs)
    report = _persona_report(persona, test_result, catalogs, salt)
    _write_report(out, report, {
        "mode": "weekly", "date": date.today().isoformat(), "persona": persona,
        "tests": test_result, "catalogs": catalogs, "survived": survived,
    })
    return {"report": str(out), "survived": survived}


def _persona_report(persona: dict, test_result: dict, catalogs: list[dict],
                    salt: int) -> str:
    tried = ", ".join(persona["tests"])
    lines = [
        f"# Game Day Report - weekly persona ({persona['id']}) {persona['name']}",
        "",
        f"- Date: {date.today().isoformat()} (UTC {datetime.now(timezone.utc).strftime('%H:%M')})",
        f"- Rotation: persona ({persona['id']}) {persona['name']} (origin {persona['round']})",
        f"- What was tried: `python -m unittest {tried}` (exit {test_result['rc']})",
    ]
    if catalogs:
        lines.append(f"- Catalog pass (salt {salt}): " + "; ".join(
            f"{c['label']} survivors={c['survivors']} pass={c['passed']}" for c in catalogs))
    else:
        lines.append("- Catalog pass: not attached in this environment "
                     "(weekly CI runs persona suites; handoff/cold run attaches catalogs)")
    failures = (["persona test suite failed"] if test_result["rc"] else [])
    failures += [c["label"] for c in catalogs if not c["passed"]]
    lines.append(f"- What survived: {len(failures)} failures"
                 + (": " + ", ".join(failures) if failures else " (all controls held)"))
    lines.append("- What changed: " + ("investigate failures and add regression tests"
                                       if failures else "none - no code change required"))
    lines.append("- Raw output tail:")
    for line in test_result["tail"]:
        lines.append(f"  - `{line}`")
    return "\n".join(lines) + "\n"


def run_chaos(out: Path) -> dict:
    checks: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="gameday-chaos-") as tmp:
        tmp = Path(tmp)
        rooms = tmp / "rooms.json"
        audit = tmp / "audit.log"
        valid = [{"id": "CSI-01", "name": "Sofa", "room": "Living"},
                 {"id": "CSI-02", "name": "Counter", "room": "Kitchen"}]
        rooms.write_text(json.dumps(valid), encoding="utf8")
        proc, port, audit = _start_receiver(rooms, audit)
        try:
            _, snap = _wait_snapshot(port)
            checks.append({"name": "running_receiver_snapshot_health",
                           "ok": isinstance(snap.get("health"), dict)
                           and "devices" in snap})
            try:
                evil_status, _ = _get(port, host_header="evil.example")
            except OSError:
                evil_status = 0
            checks.append({"name": "host_header_evil_403", "ok": evil_status == 403,
                           "status": evil_status})
            rooms.write_text('[{"id":"CSI-01"', encoding="utf8")  # truncated
            time.sleep(6.5)
            alive = proc.poll() is None
            status, body2 = _get(port)
            snap2 = json.loads(body2) if status == 200 else {}
            entries = []
            if audit.exists():
                entries = [json.loads(line) for line in
                           audit.read_text(encoding="utf8").splitlines() if line.strip()]
            audited = any(e.get("event") == "config_file_changed_external"
                          for e in entries)
            checks.append({"name": "external_config_corruption_while_running_audited",
                           "ok": alive and status == 200 and audited
                           and isinstance(snap2.get("health"), dict),
                           "alive": alive, "status": status, "audited": audited})
        finally:
            _stop(proc)
        bad = _run([sys.executable, "rooms.py", "--simulate", "--port",
                    str(_free_port()), "--config", str(rooms)], timeout=15)
        checks.append({"name": "restart_with_truncated_config_fails_closed",
                       "ok": bad["rc"] != 0, "rc": bad["rc"]})
        rooms.write_text(json.dumps([
            {"id": "CSI-01", "name": "Sofa", "room": "Living"},
            {"id": "CSI-01", "name": "Dup", "room": "Kitchen"},
        ]), encoding="utf8")
        dup = _run([sys.executable, "rooms.py", "--simulate", "--port",
                    str(_free_port()), "--config", str(rooms)], timeout=15)
        checks.append({"name": "duplicate_device_id_fails_closed",
                       "ok": dup["rc"] != 0, "rc": dup["rc"]})
    unit = _run_list(CHAOS_TESTS)
    checks.append({"name": "chaos_regression_suite", "ok": unit["rc"] == 0,
                   "rc": unit["rc"]})
    dashboard_js = ROOT / "dashboard" / "node_modules"
    if dashboard_js.exists() and shutil.which("node"):
        js = _run(["node", "--test", "tests/rooms.test.mjs",
                   "tests/snapshot.test.ts"], cwd=ROOT / "dashboard", timeout=120)
        checks.append({"name": "dashboard_snapshot_rooms_tests", "ok": js["rc"] == 0,
                       "rc": js["rc"]})
    passed = all(c["ok"] for c in checks)
    lines = [
        "# Game Day Report - monthly chaos game day",
        "",
        f"- Date: {date.today().isoformat()} (UTC {datetime.now(timezone.utc).strftime('%H:%M')})",
        "- What was tried: live receiver started with temp config; Host header spoof; "
        "truncated rooms.json edited on disk while running (watcher/audit); restart "
        "with truncated config; duplicate DEVICE_ID config; clock-jump, load and "
        "RF-burst chaos suites; dashboard rooms/snapshot tests where installed",
    ]
    for check in checks:
        lines.append(f"  - {check['name']}: {'SURVIVED (control held)' if check['ok'] else 'FAILED'}")
    lines.append(f"- What survived: {sum(1 for c in checks if c['ok'])}/{len(checks)} "
                 "controls held" + ("" if passed else " - failures need triage"))
    lines.append("- What changed: " + ("none - all controls held" if passed
                                       else "triage failures before next game day"))
    _write_report(out, "\n".join(lines) + "\n", {
        "mode": "chaos", "date": date.today().isoformat(), "checks": checks,
        "survived": not passed,
    })
    return {"report": str(out), "survived": not passed, "checks": checks}


def run_quarterly(out: Path) -> dict:
    checks = []
    for rel in ("docs/QUARTERLY_REAUDIT.md", "docs/RISK_REGISTER.md",
                "docs/GAME_DAY_CALENDAR.md", "docs/SSDF_GAP_TABLE.md"):
        checks.append({"name": f"doc_present:{rel}", "ok": (ROOT / rel).exists()})
    risk = _run([sys.executable, "scripts/risk_register_check.py"])
    checks.append({"name": "risk_register_surfaced", "ok": risk["rc"] == 0,
                   "tail": risk["tail"]})
    tests = _run([sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                 timeout=600)
    checks.append({"name": "full_unit_suite", "ok": tests["rc"] == 0,
                   "tail": tests["tail"]})
    passed = all(c["ok"] for c in checks)
    lines = [
        "# Game Day Report - quarterly re-audit readiness",
        "",
        f"- Date: {date.today().isoformat()} (UTC {datetime.now(timezone.utc).strftime('%H:%M')})",
        "- What was tried: standing procedure/docs presence, living risk-register "
        "surface check (owner + unexpired review dates), full Python suite",
        f"- What survived: {sum(1 for c in checks if c['ok'])}/{len(checks)} checks held",
        "- What changed: " + ("none" if passed else "triage failures"),
        "- Full quarterly checklist: run every item in docs/QUARTERLY_REAUDIT.md "
        "(static/deps, mutation gate, catalogs x3 salts, 4-way differential, soak, "
        "meta-audit, metrics regeneration, handoff reproduction).",
    ]
    _write_report(out, "\n".join(lines) + "\n", {
        "mode": "quarterly", "date": date.today().isoformat(), "checks": checks,
        "survived": not passed,
    })
    return {"report": str(out), "survived": not passed}


def _write_report(out: Path, markdown: str, data: dict) -> None:
    out.write_text(markdown, encoding="utf8")
    out.with_suffix(".json").write_text(json.dumps(data, indent=2), encoding="utf8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RoomSense game-day runner")
    parser.add_argument("--mode", choices=("weekly", "chaos", "quarterly"),
                        required=True)
    parser.add_argument("--persona", type=int, default=None,
                        help="persona index 0..11 (default: ISO week rotation)")
    parser.add_argument("--salt", type=int, default=None)
    parser.add_argument("--audit-tools", type=Path,
                        help="optional path to external attack catalog tools")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    today = date.today()
    if args.mode == "weekly":
        index = args.persona
        if index is None:
            index = today.isocalendar().week % len(PERSONAS)
        result = run_weekly(index, args.out, args.audit_tools,
                            args.salt if args.salt is not None else today.timetuple().tm_yday)
    elif args.mode == "chaos":
        result = run_chaos(args.out)
    else:
        result = run_quarterly(args.out)
    print(json.dumps({"report": result["report"], "survived": result["survived"]},
                     indent=2))
    return 0 if not result["survived"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
