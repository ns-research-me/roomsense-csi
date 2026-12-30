"""Fail-closed check for the living risk register.

Every accepted residual risk from Rounds 1-6 must have an owner and a real
review date.  A risk whose review date is on or before ``--as-of`` (default:
today) fails the check, so accepted risks cannot expire silently.  The
quarterly re-audit checklist invokes this script and the security workflow
runs it on every PR/push; update the register with a fresh review date only
after actually reviewing the risk.
"""
from __future__ import annotations

import argparse
from datetime import date
import json
from pathlib import Path
import sys

REQUIRED_COLUMNS = ("ID", "Risk", "Rounds", "Owner", "Review by", "Status",
                    "Mitigation / trigger")
ALLOWED_STATUSES = {"Accepted", "Accepted with gate", "Open", "Monitoring"}


def parse_register(text: str) -> list[dict]:
    """Parse the markdown risk table. Raises ValueError on malformed rows."""
    rows: list[dict] = []
    header: list[str] | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if header is None:
            candidate = tuple(cells)
            if candidate[:len(REQUIRED_COLUMNS)] == REQUIRED_COLUMNS:
                header = cells
            continue
        if all(set(cell) <= set("-: ") for cell in cells):
            continue
        if len(cells) < len(REQUIRED_COLUMNS):
            raise ValueError(f"short risk row: {stripped[:120]}")
        row = dict(zip(header, cells))
        rows.append(row)
    if header is None:
        raise ValueError("risk register table header not found")
    if not rows:
        raise ValueError("risk register has no data rows")
    return rows


def check_rows(rows: list[dict], as_of: date) -> dict:
    problems: list[str] = []
    overdue: list[dict] = []
    seen: set[str] = set()
    for row in rows:
        rid = row.get("ID", "").strip()
        if not rid or rid in seen:
            problems.append(f"missing or duplicate risk ID: {rid!r}")
        seen.add(rid)
        owner = row.get("Owner", "").strip()
        if not owner or owner.upper() in {"TBD", "UNASSIGNED", "-"}:
            problems.append(f"{rid}: missing owner")
        status = row.get("Status", "").strip()
        if status not in ALLOWED_STATUSES:
            problems.append(f"{rid}: invalid status {status!r}")
        raw_date = row.get("Review by", "").strip()
        try:
            review = date.fromisoformat(raw_date)
        except ValueError:
            problems.append(f"{rid}: invalid review date {raw_date!r}")
            continue
        if review <= as_of:
            overdue.append({"id": rid, "review_by": raw_date,
                            "owner": owner, "risk": row.get("Risk", "")})
        if not row.get("Mitigation / trigger", "").strip():
            problems.append(f"{rid}: missing mitigation/trigger")
    return {
        "as_of": as_of.isoformat(),
        "rows": len(rows),
        "overdue": overdue,
        "problems": problems,
        "ok": not problems and not overdue,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check living risk register")
    parser.add_argument("--register", type=Path,
                        default=Path(__file__).resolve().parents[1] / "docs" / "RISK_REGISTER.md")
    parser.add_argument("--as-of", type=date.fromisoformat, default=date.today())
    parser.add_argument("--json", type=Path, help="write result JSON to this path")
    args = parser.parse_args(argv)
    try:
        rows = parse_register(args.register.read_text(encoding="utf8"))
    except (OSError, ValueError) as exc:
        print(f"RISK REGISTER CHECK FAILED: {exc}", file=sys.stderr)
        return 2
    result = check_rows(rows, args.as_of)
    if args.json:
        args.json.write_text(json.dumps(result, indent=2), encoding="utf8")
    if result["ok"]:
        print(f"RISK REGISTER OK: {result['rows']} risks, 0 overdue as of {result['as_of']}")
        return 0
    for problem in result["problems"]:
        print(f"RISK REGISTER PROBLEM: {problem}", file=sys.stderr)
    for item in result["overdue"]:
        print(f"RISK REGISTER OVERDUE: {item['id']} review_by={item['review_by']} "
              f"owner={item['owner']} — {item['risk']}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
