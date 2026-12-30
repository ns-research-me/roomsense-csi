"""Generate the Round 6+ security metrics & KPI artifact.

Inputs:
* ``docs/metrics_history.json`` - one structured row per round (findings by
  class, mutation, payload families, CI gates, soak, regime detection, etc.).
  Prior-round values are sourced from the Round 1-5 audit reports; Round 6
  adds the program KPIs.
* ``docs/metrics_findings.jsonl`` - finding open/fix timestamps for measured
  mean-time-to-fix (earlier rounds without per-finding timestamps are labeled
  as round-duration proxies).
* live repository checks: tracked KLOC, test counts, SSDF gap-table status,
  living risk-register rows/overdue count, runbooks/automated triggers.

Outputs deterministic Markdown + JSON; the quarterly calendar regenerates it.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
from datetime import date, datetime
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from csi.incident_triggers import RUNBOOK_PATHS, STATIC_TRIGGERS  # noqa: E402
from scripts.risk_register_check import check_rows, parse_register  # noqa: E402

CLASSES = ["Security", "Correctness / logic", "Robustness", "Performance",
           "Maintainability / process"]


def tracked_lines() -> tuple[int, int]:
    try:
        out = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True,
                                      stderr=subprocess.DEVNULL)
        files = [ROOT / line for line in out.splitlines() if line.strip()]
    except (OSError, subprocess.CalledProcessError):
        skip = {".git", "node_modules", "__pycache__", ".hypothesis", "dist",
                ".pio", "fuzz_crashes"}
        files = []
        for path in ROOT.rglob("*"):
            if any(part in skip for part in path.parts):
                continue
            if path.is_file() and path.suffix not in {".pyc"}:
                files.append(path)
    line_total = 0
    file_count = 0
    for path in files:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:4096]:
            continue
        file_count += 1
        line_total += len(data.splitlines())
    return file_count, line_total


def python_test_count() -> int:
    count = 0
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
                count += 1
    return count


def ssdf_counts() -> dict:
    text = (ROOT / "docs" / "SSDF_GAP_TABLE.md").read_text(encoding="utf8")
    counts = Counter()
    ids = set()
    section = text.split("## Active practices", 1)[1].split("## Moved/legacy", 1)[0]
    for line in section.splitlines():
        if not line.startswith("| "):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) >= 5 and re.fullmatch(r"(PO|PS|PW|RV)\.\d+\.\d+", cells[0]):
            ids.add(cells[0])
            counts[cells[2]] += 1
    return {"mapped": len(ids), "statuses": dict(sorted(counts.items()))}


def risk_summary() -> dict:
    rows = parse_register((ROOT / "docs" / "RISK_REGISTER.md").read_text(encoding="utf8"))
    result = check_rows(rows, date.today())
    return {"rows": result["rows"], "overdue": len(result["overdue"]),
            "problems": len(result["problems"]), "ok": result["ok"]}


def compute_mttr_minutes(findings_path: Path) -> dict:
    if not findings_path.exists():
        return {"measured": None, "rows": 0, "note": "no finding timestamp log"}
    durations = []
    rows = 0
    for line in findings_path.read_text(encoding="utf8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        opened = datetime.fromisoformat(item["opened_at"])
        fixed = datetime.fromisoformat(item["fixed_at"])
        durations.append(max(0.0, (fixed - opened).total_seconds() / 60.0))
        rows += 1
    if not durations:
        return {"measured": None, "rows": 0, "note": "finding log empty"}
    return {"measured": round(sum(durations) / len(durations), 2), "rows": rows,
            "note": "measured open->fix commit timestamps in docs/metrics_findings.jsonl"}


def gate_rate(row: dict) -> str:
    total = row.get("ci_gates_total")
    passed = row.get("ci_gates_passed")
    if total and passed is not None:
        return f"{passed}/{total} = {100.0 * passed / total:.1f}%"
    if row.get("ci_pass_rate_pct") is not None:
        return f"{row['ci_pass_rate_pct']:.1f}% local (remote CI n/a)"
    return "n/a"


def fmt(value, digits=2):
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def render(history: dict, live: dict) -> tuple[str, dict]:
    rounds = history["rounds"]
    latest = rounds[-1]
    prev = rounds[-2] if len(rounds) > 1 else None
    lines = [
        "# Security Metrics & KPIs (generated artifact)",
        "",
        "Generated by `scripts/security_metrics.py` from",
        "`docs/metrics_history.json`, `docs/metrics_findings.jsonl`, and live",
        "repository checks. Regenerate each round/quarter; do not hand-edit.",
        "",
        "## Round-over-round trend",
        "",
        "| Round | KLOC | New findings | Bugs/KLOC (new) | Cumulative findings | Cumulative bugs/KLOC | MTTR (min) | Mutation | Payload families | Local CI gates | Soak | Regime detection |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in rounds:
        kloc = row.get("kloc")
        new = row.get("new_findings")
        cum = row.get("cumulative_findings")
        mttr = row.get("mttr_minutes")
        mutation = ("n/a" if row.get("mutation_caught") is None
                    else f"{row['mutation_caught']}/{row['mutation_total']} = "
                         f"{100.0 * row['mutation_caught'] / row['mutation_total']:.1f}%")
        lines.append(
            f"| R{row['round']} | {fmt(kloc, 3)} | {fmt(new)} | "
            f"{fmt((new / kloc) if (kloc and new is not None) else None, 2)} | "
            f"{fmt(cum)} | {fmt((cum / kloc) if (kloc and cum is not None) else None, 2)} | "
            f"{fmt(mttr)} | {mutation} | {fmt(row.get('payload_families'))} | "
            f"{gate_rate(row)} | {row.get('soak', 'n/a')} | {row.get('regime_detection', 'n/a')} |")
    lines += [
        "",
        f"Current live repository: **{live['files']} tracked files / {live['lines']} lines "
        f"({live['kloc']:.3f} KLOC)**, {live['python_tests']} Python `test_` functions.",
        "",
        "## Bugs by class (latest round)",
        "",
        "| Class | Cumulative | Cumulative bugs/KLOC | New this round | New bugs/KLOC |",
        "|---|---|---|---|---|",
    ]
    by_class = latest.get("cumulative_by_class", {})
    new_by_class = latest.get("new_by_class", {})
    kloc = live["kloc"]
    for name in CLASSES:
        cum = by_class.get(name, 0)
        new = new_by_class.get(name, 0)
        lines.append(f"| {name} | {cum} | {cum / kloc:.2f} | {new} | {new / kloc:.2f} |")
    total_cum = sum(by_class.get(n, 0) for n in CLASSES)
    total_new = sum(new_by_class.get(n, 0) for n in CLASSES)
    lines.append(f"| **Total** | **{total_cum}** | **{total_cum / kloc:.2f}** | "
                 f"**{total_new}** | **{total_new / kloc:.2f}** |")
    lines += [
        "",
        "## Program KPIs (live checks)",
        "",
        "| KPI | Value | Basis |",
        "|---|---|---|",
        f"| SSDF v1.1 active practices mapped | {live['ssdf']['mapped']}/42 | status counts {live['ssdf']['statuses']} |",
        f"| Incident runbooks / automated triggers | {live['runbooks']}/5 / {live['triggers']}/5 | `docs/runbooks/`, `csi/incident_triggers.py` |",
        f"| Living risk register | {live['risk']['rows']} rows, {live['risk']['overdue']} overdue, problems={live['risk']['problems']} | fail-closed `risk_register_check.py` |",
        f"| Metrics MTTR (Round 6 measured) | {live['mttr']['measured']} min | {live['mttr']['note']} |",
        f"| Game-day calendar modes | weekly / monthly chaos / quarterly | `.github/workflows/security-calendar.yml` |",
        "",
        "## Trend assessment",
        "",
    ]
    if prev:
        lines.append(f"- Findings: R{latest['round']} added {latest['new_findings']} vs "
                     f"R{prev['round']} {prev['new_findings']}; cumulative {latest['cumulative_findings']}.")
        lines.append(f"- Bugs/KLOC: {latest['cumulative_findings'] / kloc:.2f} cumulative "
                     f"(prior round basis {prev.get('cumulative_findings')} / {prev.get('kloc')} KLOC).")
        lines.append(f"- Mutation: {latest.get('mutation_caught')}/{latest.get('mutation_total')} "
                     f"vs prior {prev.get('mutation_caught')}/{prev.get('mutation_total')}.")
        lines.append(f"- Payload families: {latest.get('payload_families')} vs prior "
                     f"{prev.get('payload_families')}.")
        lines.append(f"- Soak: {latest.get('soak')} (prior: {prev.get('soak')}).")
        lines.append(f"- Local CI-equivalent gates: {gate_rate(latest)} (remote CI still "
                     f"unexecuted; see RR-14).")
        lines.append(f"- Regime detection: {latest.get('regime_detection')} (from Round 5 "
                     f"seeded-fault meta-audit; carried forward unless rerun).")
    lines += ["", history.get("notes", "").strip(), ""]
    summary = {
        "schema": 1,
        "generated_for_round": latest["round"],
        "kloc_live": round(kloc, 3),
        "files_live": live["files"],
        "lines_live": live["lines"],
        "python_tests_live": live["python_tests"],
        "rounds": rounds,
        "program_kpis": {
            "ssdf": live["ssdf"],
            "runbooks": live["runbooks"],
            "triggers": live["triggers"],
            "risk": live["risk"],
            "mttr": live["mttr"],
        },
        "trend": {
            "new_findings": [r.get("new_findings") for r in rounds],
            "cumulative_findings": [r.get("cumulative_findings") for r in rounds],
            "payload_families": [r.get("payload_families") for r in rounds],
            "mutation_caught": [r.get("mutation_caught") for r in rounds],
            "ci_gate_rate": [gate_rate(r) for r in rounds],
        },
    }
    return "\n".join(lines), summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate security metrics artifact")
    parser.add_argument("--history", type=Path, default=ROOT / "docs" / "metrics_history.json")
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "SECURITY_METRICS.md")
    parser.add_argument("--json", type=Path, default=ROOT / "docs" / "SECURITY_METRICS.json")
    args = parser.parse_args(argv)
    history = json.loads(args.history.read_text(encoding="utf8"))
    files, lines = tracked_lines()
    runbooks = sum(1 for rel in RUNBOOK_PATHS.values() if (ROOT / rel).exists())
    triggers = len(RUNBOOK_PATHS)
    live = {
        "files": files, "lines": lines, "kloc": lines / 1000.0,
        "python_tests": python_test_count(),
        "ssdf": ssdf_counts(),
        "runbooks": runbooks,
        "triggers": triggers,
        "risk": risk_summary(),
        "mttr": compute_mttr_minutes(ROOT / "docs" / "metrics_findings.jsonl"),
    }
    markdown, summary = render(history, live)
    args.out.write_text(markdown, encoding="utf8")
    args.json.write_text(json.dumps(summary, indent=2), encoding="utf8")
    print(f"wrote {args.out} and {args.json}: {files} files, {lines} lines, "
          f"{live['python_tests']} Python tests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
