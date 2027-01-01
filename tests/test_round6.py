"""Round 6 program tests: SSDF mapping, risk register, incident triggers,
runbooks, game-day calendar, hardware tooling rehearsal, metrics."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from csi.incident_triggers import (RUNBOOK_PATHS, STATIC_TRIGGERS,  # noqa: E402
                                   evaluate_triggers)
from scripts import risk_register_check  # noqa: E402
from scripts import security_metrics  # noqa: E402

ACTIVE_SSDF = {
    "PO.1.1", "PO.1.2", "PO.1.3", "PO.2.1", "PO.2.2", "PO.2.3", "PO.3.1",
    "PO.3.2", "PO.3.3", "PO.4.1", "PO.4.2", "PO.5.1", "PO.5.2",
    "PS.1.1", "PS.2.1", "PS.3.1", "PS.3.2",
    "PW.1.1", "PW.1.2", "PW.1.3", "PW.2.1", "PW.4.1", "PW.4.2", "PW.4.4",
    "PW.5.1", "PW.6.1", "PW.6.2", "PW.7.1", "PW.7.2", "PW.8.1", "PW.8.2",
    "PW.9.1", "PW.9.2",
    "RV.1.1", "RV.1.2", "RV.1.3", "RV.2.1", "RV.2.2", "RV.3.1", "RV.3.2",
    "RV.3.3", "RV.3.4",
}
LEGACY_SSDF = {"PW.3.1", "PW.3.2", "PW.4.3", "PW.4.5", "PW.5.2"}


def _ssdf_rows():
    text = (ROOT / "docs" / "SSDF_GAP_TABLE.md").read_text(encoding="utf8")
    active = text.split("## Active practices", 1)[1].split("## Moved/legacy", 1)[0]
    rows = {}
    for line in active.splitlines():
        if not line.startswith("| "):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) >= 6 and re.fullmatch(r"(PO|PS|PW|RV)\.\d+\.\d+", cells[0]):
            rows[cells[0]] = cells
    legacy = text.split("## Moved/legacy", 1)[1]
    legacy_ids = set(re.findall(r"(?m)^\| (PW\.\d+\.\d+) \|", legacy))
    return rows, legacy_ids, text


class TestProgramArtifacts(unittest.TestCase):
    def test_ssdf_all_42_active_and_5_legacy_mapped_with_owner_action(self):
        rows, legacy_ids, text = _ssdf_rows()
        self.assertEqual(set(rows), ACTIVE_SSDF)
        self.assertEqual(len(rows), 42)
        self.assertEqual(legacy_ids, LEGACY_SSDF)
        for pid, cells in rows.items():
            self.assertIn(cells[2], {"Met", "Partial", "Gap"}, pid)
            self.assertTrue(cells[4].strip(), f"{pid}: missing action")
            self.assertTrue(cells[5].strip(), f"{pid}: missing owner")
        self.assertIn("100% of", text)

    def test_living_risk_register_never_expires_silently(self):
        text = (ROOT / "docs" / "RISK_REGISTER.md").read_text(encoding="utf8")
        rows = risk_register_check.parse_register(text)
        ids = {r["ID"] for r in rows}
        for expected in ("RR-01", "RR-02", "RR-03", "RR-09", "RR-11", "RR-14"):
            self.assertIn(expected, ids)
        early = risk_register_check.check_rows(rows, risk_register_check.date(2026, 12, 24))
        self.assertTrue(early["ok"], early["problems"])
        late = risk_register_check.check_rows(rows, risk_register_check.date(2027, 4, 1))
        self.assertFalse(late["ok"])
        overdue_ids = {item["id"] for item in late["overdue"]}
        self.assertIn("RR-01", overdue_ids)
        self.assertIn("RR-14", overdue_ids)

    def test_risk_register_cli_fails_closed_when_overdue(self):
        script = ROOT / "scripts" / "risk_register_check.py"
        ok = subprocess.run([sys.executable, str(script), "--as-of", "2026-12-24"],
                            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        overdue = subprocess.run([sys.executable, str(script), "--as-of", "2027-04-01"],
                                 cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(overdue.returncode, 1)
        self.assertIn("OVERDUE", overdue.stderr)

    def test_incident_triggers_cover_five_runbooks_and_r5_signals(self):
        self.assertEqual(len(RUNBOOK_PATHS), 5)
        self.assertEqual(len(STATIC_TRIGGERS), 5)
        self.assertEqual(evaluate_triggers(health={"warnings": {}, "status": "ok"},
                                           snapshot={"devices": [{"id": "CSI-01",
                                                                  "name": "Sofa",
                                                                  "room": "Living"}]},
                                           audit_entries=[]), [])
        cases = {
            "IR-01": dict(health={"warnings": {"detector_silent": "x"}}),
            "IR-02": dict(audit_entries=[{"event": "config_file_changed_external",
                                          "label": "alerts.json", "file": "alerts.json"}]),
            "IR-03": dict(health={"warnings": {"low_frame_rate": "x",
                                               "state_churn": "y",
                                               "alert_volume_spike": "z"}}),
            "IR-04": dict(snapshot={"devices": [{"id": "CSI-01",
                                                 "name": "<img src=x onerror=alert(1)>",
                                                 "room": "Living"}]}),
            "IR-05": dict(audit_entries=[{"event": "config_file_changed_external",
                                          "label": "rooms.json", "file": "rooms.json"}]),
        }
        for rule_id, kwargs in cases.items():
            hits = evaluate_triggers(**kwargs)
            self.assertIn(rule_id, {h["id"] for h in hits}, rule_id)
            hit = next(h for h in hits if h["id"] == rule_id)
            self.assertTrue((ROOT / hit["runbook"]).exists())
            self.assertIn("static_trigger", hit)
            self.assertTrue(hit["static_trigger"])
        # Empty snapshot also trips config-corruption runbook.
        empty = evaluate_triggers(snapshot={"devices": []})
        self.assertIn("IR-05", {h["id"] for h in empty})

    def test_incident_trigger_cli_on_saved_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "snapshot.json"
            snap.write_text(json.dumps({
                "devices": [{"id": "CSI-01", "name": "ok", "room": "Living"}],
                "health": {"warnings": {"detector_silent": "quiet too long"}}}),
                encoding="utf8")
            audit = Path(tmp) / "audit.log"
            audit.write_text(json.dumps({"event": "config_file_changed_external",
                                         "label": "rooms.json"}) + "\n",
                             encoding="utf8")
            proc = subprocess.run(
                [sys.executable, "-m", "csi.incident_triggers", "--snapshot", str(snap),
                 "--audit", str(audit)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertEqual({h["id"] for h in payload["triggers"]},
                             {"IR-01", "IR-05"})

    def test_runbooks_have_required_sections_and_automated_trigger_refs(self):
        for rule_id, rel in RUNBOOK_PATHS.items():
            text = (ROOT / rel).read_text(encoding="utf8")
            for heading in ("## Detect", "## Contain", "## Eradicate",
                            "## Recover", "## Postmortem template"):
                self.assertIn(heading, text, f"{rule_id} missing {heading}")
            self.assertIn(rule_id, text)
            self.assertTrue(any(signal in text for signal in (
                "SelfMonitor", "health", "self-monitoring",
                "config-audit.log")))

    def test_game_day_calendar_workflow_and_personas(self):
        spec = importlib.util.spec_from_file_location(
            "game_day", ROOT / "scripts" / "game_day.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertGreaterEqual(len(module.PERSONAS), 9)
        self.assertEqual(len(module.PERSONAS), 12)
        for persona in module.PERSONAS:
            self.assertTrue(persona["tests"])
        self.assertEqual(len({p["id"] for p in module.PERSONAS}), 12)
        workflow = (ROOT / ".github" / "workflows" / "security-calendar.yml").read_text(encoding="utf8")
        for cron in ("17 5 * * 1", "41 3 * * 6", "23 4 * 1,4,7,10 1"):
            self.assertIn(cron, workflow)
        self.assertIn("permissions:\n  contents: read", workflow)
        self.assertNotIn("pull_request_target", workflow)
        self.assertNotIn("uses: actions/checkout@v", workflow)  # SHA-pinned
        self.assertIn("game_day.py --mode chaos", workflow)
        # Weekday-only crons plus a gate keep first-weekday jobs to day <= 7.
        self.assertIn("first-week-gate", workflow)
        # Replay is generated before the dashboard build copies it to dist/.
        self.assertLess(workflow.index("python verify_simulation.py"),
                        workflow.index("npm test && npm run build"))
        self.assertLess(workflow.index("npm test && npm run build"),
                        workflow.index("python build_offline.py"))

    def test_hardware_campaign_rehearsal_runs_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "rehearsal.json"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "hardware_campaign.py"),
                 "run", "--rehearse", "--out", str(out)],
                cwd=ROOT, capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(out.read_text(encoding="utf8"))
            self.assertTrue(data["pass"])
            self.assertGreater(data["capture"]["records"], 0)
            self.assertGreater(data["survey"]["valid"], 0)
            self.assertTrue(data["replay"]["finite_snapshot"])
            self.assertGreater(data["replay"]["accepted"], 0)
            self.assertGreater(data["replay"]["parsed"], 0)

    def test_program_docs_and_metrics_are_wired(self):
        quarterly = (ROOT / "docs" / "QUARTERLY_REAUDIT.md").read_text(encoding="utf8")
        for needle in ("risk_register_check.py", "security_metrics.py",
                       "game_day.py --mode quarterly", "SSDF_GAP_TABLE.md"):
            self.assertIn(needle, quarterly)
        evolvability = (ROOT / "docs" / "EVOLVABILITY.md").read_text(encoding="utf8")
        self.assertIn("v6", evolvability)
        guide = (ROOT / "docs" / "DEVELOPER_SECURITY_GUIDE.md").read_text(encoding="utf8")
        self.assertIn("docs/RISK_REGISTER.md", guide)
        self.assertIn("csi/incident_triggers.py", guide)
        self.assertEqual(security_metrics.ssdf_counts()["mapped"], 42)
        for path in ("docs/SECURITY_METRICS.md", "docs/metrics_history.json"):
            self.assertTrue((ROOT / path).exists(), path)
        history = json.loads((ROOT / "docs" / "metrics_history.json").read_text(encoding="utf8"))
        self.assertEqual([r["round"] for r in history["rounds"]], [1, 2, 3, 4, 5, 6])


if __name__ == "__main__":
    unittest.main()
