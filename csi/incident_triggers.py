"""Automated incident triggers mapped to the five standing runbooks.

The receiver's Round 5 self-monitoring signals (``/snapshot.json`` ``health``
warnings) and the configuration audit trail are the primary inputs.  This
module turns those signals into explicit, testable incident triggers so the
runbooks in ``docs/runbooks/`` are not just prose:

* IR-01 detector spoofed / false-empty  -> health ``detector_silent``
* IR-02 alert-channel credential leak    -> alert config external edit (plus
  the gitleaks CI check reference)
* IR-03 frame-flood DoS                  -> ``low_frame_rate``, ``state_churn``
  or ``alert_volume_spike``
* IR-04 dashboard XSS via poisoned label -> label metacharacters (plus the
  dashboard source-safety CI test)
* IR-05 config corruption                 -> any audited external config edit or
  an empty device snapshot

The evaluator is pure (no I/O, no network, no clock read unless now is
passed) and can be invoked from the CLI for snapshot/audit files.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Iterable, Mapping

RUNBOOK_PATHS = {
    "IR-01": "docs/runbooks/01-detector-false-empty.md",
    "IR-02": "docs/runbooks/02-alert-credential-leak.md",
    "IR-03": "docs/runbooks/03-frame-flood-dos.md",
    "IR-04": "docs/runbooks/04-dashboard-xss.md",
    "IR-05": "docs/runbooks/05-config-corruption.md",
}
STATIC_TRIGGERS = {
    "IR-02": "CI: gitleaks git/dir with .gitleaks.toml (security.yml)",
    "IR-04": "CI: dashboard/tests/source_safety.test.mjs (security.yml)",
    "IR-03": "CI: tests/test_perf_gate.py and round3 load tests",
    "IR-05": "CI: tests/test_round3.py config-corruption tests",
    "IR-01": "Runtime: SelfMonitor detector_silent warning in health",
}
_XSS_MARKERS = ("<", ">", "onerror=", "javascript:", "<script", "svg/onload")


def _warning_keys(health: object) -> set[str]:
    if not isinstance(health, Mapping):
        return set()
    warnings = health.get("warnings")
    if not isinstance(warnings, Mapping):
        return set()
    return {str(key) for key in warnings}


def _devices(snapshot: object) -> list[Mapping]:
    if not isinstance(snapshot, Mapping):
        return []
    rows = snapshot.get("devices")
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, Mapping)]


def _audit_list(entries: Iterable[object] | None) -> list[Mapping]:
    return [e for e in (entries or []) if isinstance(e, Mapping)]


def evaluate_triggers(*, health: object = None, snapshot: object = None,
                      audit_entries: Iterable[object] | None = None) -> list[dict]:
    """Return incident trigger hits (one per rule) for the supplied inputs."""
    hits: list[dict] = []
    warnings = _warning_keys(health)
    devices = _devices(snapshot)
    audit = _audit_list(audit_entries)

    if "detector_silent" in warnings:
        hits.append(_hit("IR-01", "high", ["health.warning.detector_silent"],
                         "all rooms quiet past the detector-silence threshold; "
                         "verify sensors/calibration and whether the detector is lying"))
    alert_edits = [
        e for e in audit
        if e.get("event") == "config_file_changed_external"
        and any(tag in f"{e.get('file', '')} {e.get('label', '')}".lower()
                for tag in ("alert", "env"))
    ]
    if alert_edits:
        hits.append(_hit("IR-02", "high",
                         ["audit.config_file_changed_external.alert_config"],
                         "alert configuration changed externally while the "
                         "receiver was running; inspect for credential exposure"))
    flood = sorted(warnings & {"low_frame_rate", "state_churn", "alert_volume_spike"})
    if flood:
        hits.append(_hit("IR-03", "high", [f"health.warning.{w}" for w in flood],
                         "receiver rate/churn/alert-volume warning consistent "
                         "with frame flood or feedback loop"))
    poisoned = []
    for row in devices:
        label = " ".join(str(row.get(k, "")) for k in ("name", "room"))
        if any(marker in label.casefold() for marker in _XSS_MARKERS):
            poisoned.append(str(row.get("id", "?")))
    if poisoned:
        hits.append(_hit("IR-04", "medium",
                         [f"snapshot.label_metacharacters:{d}" for d in sorted(poisoned)],
                         "sensor/room label contains HTML metacharacters; verify "
                         "dashboard renders as text and source-safety check is green"))
    external = [e for e in audit if e.get("event") == "config_file_changed_external"]
    empty_devices = isinstance(snapshot, Mapping) and "devices" in snapshot and not devices
    if external or empty_devices:
        signals = ["audit.config_file_changed_external"] if external else []
        if empty_devices:
            signals.append("snapshot.devices_empty")
        hits.append(_hit("IR-05", "high", signals,
                         "configuration was edited externally or the snapshot has "
                         "no configured devices; do not hot-reload, restart cleanly"))
    return hits


def _hit(rule_id: str, severity: str, signals: list[str], detail: str) -> dict:
    return {
        "id": rule_id,
        "severity": severity,
        "signals": signals,
        "detail": detail,
        "runbook": RUNBOOK_PATHS[rule_id],
        "static_trigger": STATIC_TRIGGERS[rule_id],
        "action": "open runbook; detect -> contain -> eradicate -> recover -> postmortem",
    }


def _load_json(path: str | Path) -> object:
    with Path(path).open(encoding="utf8") as fh:
        return json.load(fh)


def _load_jsonl(path: str | Path) -> list[dict]:
    entries: list[dict] = []
    with Path(path).open(encoding="utf8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                item = json.loads(line)
                if isinstance(item, dict):
                    entries.append(item)
    return entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate RoomSense incident triggers")
    parser.add_argument("--snapshot", type=Path, help="saved /snapshot.json file")
    parser.add_argument("--audit", type=Path, help="config-audit.log JSONL file")
    args = parser.parse_args(argv)
    snapshot = _load_json(args.snapshot) if args.snapshot else None
    health = snapshot.get("health") if isinstance(snapshot, dict) else None
    audit = _load_jsonl(args.audit) if args.audit else []
    hits = evaluate_triggers(health=health, snapshot=snapshot, audit_entries=audit)
    print(json.dumps({"triggers": hits, "count": len(hits)}, indent=2))
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
