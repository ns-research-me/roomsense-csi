# Quarterly Security Re-Audit Checklist (standing procedure)

Purpose: make Round 5 happen on schedule without waiting for a new prompt.
Run this every quarter (or after a major sensor/alert/auth change). Record
results in a dated `audit/round-N/` folder and open a tracking issue.

## 0. Program surfaces (fail closed first)
- [ ] Run `python scripts/risk_register_check.py`; every accepted risk must have
      an owner + future `Review by` date. Overdue/malformed rows fail this gate
      and must be reviewed/rescheduled with evidence.
- [ ] Regenerate `python scripts/security_metrics.py --out docs/SECURITY_METRICS.md
      --json docs/SECURITY_METRICS.json`; review bug density by class, MTTR,
      mutation score, payload families, CI pass rate, soak, regime detection
      trend. A flat/regressing trend is a finding.
- [ ] Confirm `docs/SSDF_GAP_TABLE.md` maps all 42 active SSDF v1.1 practices
      with current state/action/owner; update changed rows.
- [ ] Confirm the 5 runbooks in `docs/runbooks/` still map to automated
      triggers in `csi/incident_triggers.py` and that `tests/test_round6.py`
      passes; update `docs/GAME_DAY_CALENDAR.md` if surfaces changed.
- [ ] Run `python scripts/game_day.py --mode quarterly --out game-day-quarterly.md`
      (the scheduled `.github/workflows/security-calendar.yml` job does this too).

## 1. Freeze and baseline
- [ ] Record upstream commit SHA, hardened branch HEAD, tracked file/line count.
- [ ] Fresh clone into a clean directory; install `requirements-dev.txt` and `npm ci`.
- [ ] Re-run baseline commands: `python -m unittest discover -s tests -v`,
      `python demo.py`, `python verify_simulation.py`, `python verify_rooms.py`,
      `(cd dashboard && npm test && npm run build)`, `python build_offline.py`.
- [ ] Record exit codes/counts and benchmark (`tools/benchmark.py`) vs last round.

## 2. Static, secrets, dependencies
- [ ] Re-run Bandit, Semgrep (p/python, p/typescript, p/react), pip-audit,
      npm audit, cppcheck (with `-D__has_include(x)=0`), PlatformIO firmware build.
- [ ] Run gitleaks `git` + `dir` with `.gitleaks.toml`; verify allowlist only
      contains synthetic test keys.
- [ ] Generate fresh line + multi-lens ledgers with `tools/make_ledger.py`,
      `tools/make_static_ledger.py`, `tools/make_multilens.py`; verify 100%
      gap-free coverage and per-check annotations on changed files.
- [ ] Reconcile every SAST/dependency hit; write reasons for dismissed items.

## 3. Re-verification and formal checks
- [ ] Re-run all regression/security/correctness/fuzz/round3/state-machine/
      firmware-host tests; confirm 0 skipped unless the tool is truly unavailable
      (state reason).
- [ ] Re-run the formal connection state-machine matrix
      (`scripts/state_machine_matrix.py`, `tests/test_state_machine.py`):
      all 360 cells, reachability witnesses, reconnect-mid-calibration.
- [ ] Re-run mutation gate: `python scripts/mutation_gate.py --threshold 90
      --critical-threshold 95`; require security-critical modules >= 95%,
      overall >= 90%. Any surviving mutant is a test gap; triage and close it.
- [ ] Re-run 4-way differential harness (Python, TypeScript, simulator ground
      truth, independent reference oracle), including adversarial RF variants;
      triage every mismatch (real bug/test bug/duplicate/accepted).
- [ ] Verify the independent oracle model has not drifted from the public
      detection spec if thresholds changed.

## 4. Adversarial, chaos, soak
- [ ] Re-run attack catalogs (Rounds 1–4) three times with distinct salts;
      require three consecutive zero-survivor passes, including all new
      families. Extend families when new surfaces are added.
- [ ] Re-run adversarial physics harness (slow/weak entry, slow walking,
      periodic fan/pacing, weak/normal still person over 2 h, RF interference
      lookalike, canceling people); update failure-mode honesty ranking.
- [ ] Run/extend 24-hour total soak (8 h x 3 across restarts) or the weekly
      wall-clock CI soak evidence; verify zero leaks/degradation, alert
      cooldown spacing, dashboard-tab restart recovery.
- [ ] Re-run chaos: power-loss config corruption, duplicate DEVICE_IDs, clock
      jumps, two tabs, UDP+serial dual feed, receiver restart with open tab.

## 5. Standing-regime verification
- [ ] Confirm nightly fuzz workflow is green and the committed corpus grew;
      triage any auto-filed crash issues (none untriaged).
- [ ] Confirm weekly 1-hour soak workflow passed leak checks.
- [ ] Confirm mutation-gate + security suites are required on every PR.
- [ ] Confirm Definition of Done checklist in `DEVELOPER_SECURITY_GUIDE.md`
      covers new surfaces added since last quarter.
- [ ] Re-run docs-as-code drift checks (env vars, alert example, README
      verification numbers, state names, versions, clone/badge URLs).

## 6. Report, score, and close
- [ ] Reconcile all claims from the previous round; log any non-reproduced
      claim as a finding with severity.
- [ ] Update crash-triage table; zero untriaged entries required.
- [ ] Recompute AQS with the documented formula; target >= 98/100 with
      explicit deductions only.
- [ ] Update `SECURITY.md` residual risks, accepted advisories (Pillow etc.),
      top-5 consequence-ranked risks, and hardware-pending status; update
      `docs/RISK_REGISTER.md` review dates only after reviewing each risk.
- [ ] Refresh `docs/SECURITY_METRICS.md` + history row and verify the cold
      handoff/reproduction command still passes from a clean copy.
- [ ] Deliver atomic commits/patches, delta report, updated ledgers and
      scorecard; open PR when credentials allow.
