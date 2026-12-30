# Evolvability: Dependencies, Threat Model, Regression Growth & Process

This document makes Round 5's evolvability commitments concrete so future
changes do not depend on one auditor's memory.

## 1. Dependency-update & EOL policy

- **Runtime pins:** Python 3.12, NumPy, Pillow, pyserial (optional), Node
  >=22.18, React/Vite/TypeScript (via committed `package-lock.json`), PlatformIO
  6.2.0, `espressif32@6.10.0` (Arduino-ESP32 2.0.17). Exact direct pins live
  in `requirements.txt`, `requirements-dev.txt`, `pyproject.toml`,
  `dashboard/package-lock.json`, `firmware/platformio.ini`.
- **Automated updates:** `.github/dependabot.yml` opens grouped weekly PRs for
  GitHub Actions (SHA bumps), pip runtime/security tools, and npm dashboard
  minor/patch updates. Major Vite/React upgrades are manual quarterly reviews.
  Every dependency PR must pass CI + Security + mutation gate + (for alert/auth
  code) the security suites.
- **EOL tracking:** quarterly (and at each Round) check official lifecycle
  calendars for Python, Node, Ubuntu runner, React/Vite, NumPy, Pillow,
  PlatformIO/Arduino-ESP32. Record current status in the audit ledger:
  Python 3.12 is supported; Node >=22.18 required; record EOL dates from the
  official sources (python.org/devguide, nodejs Release schedule,
  endoflife.date) and upgrade before end-of-life. Do not rely on this document
  as a live EOL database; verify at each quarterly re-audit.
- **Security advisories:** run `pip-audit` and `npm audit` on every PR; weekly
  scheduled Security workflow re-checks drift. Accepted advisories (currently
  Pillow 13.0.0 CVE-2026-137940, unreachable ImageMath, no fixed release) are
  listed in `SECURITY.md` with rationale + review trigger; CI ignore is
  explicit (`--ignore-vuln`), never blanket `--no-audit`.
- **PlatformIO/firmware packages:** `espressif32@6.10.0` and
  `platformio==6.2.0` pinned; no `lib_deps`; quarterly review of PlatformIO
  registry downloads/checksums, framework release notes, and board toolchain
  CVEs. High-assurance builds should vendor/cache packages and verify hashes.
- **Patch SLA:** critical/high exploitable advisory in a runtime/security
  dependency: patch/override within 7 days; medium within 30 days; accepted
  risk reviewed quarterly or when a fixed release ships.

## 2. Threat-model versioning

- The threat model is versioned per round: **v1** Round 1 (STRIDE + UDP
  spoofing), **v2** Round 2 (differential/physics/narrowband, alert fatigue),
  **v3** Round 3 (Unicode/time/observability), **v4** Round 4 (state matrix,
  standing regime), **v5** Round 5 (physical/hardware, LAN/network, human/
  social engineering, privacy/consent, self-monitoring), **v6** Round 6
  (standing program: game-day calendar, SSDF gap mapping, metrics, incident
  runbooks/triggers, hardware graduation, scale/multi-room, handoff, living
  risk register).
- Each round's delta report records a revision line (what threats/tests/
  residual risks changed) and updates the audit `threat-model.md`; no round
  deletes prior threats without a recorded rationale.
- The quarterly re-audit starts from the last threat model and adds/retires
  threats based on new surfaces (OTA, new sensors/transports/alert channels).

## 3. Regression-suite growth policy

- **Every new bug class found anywhere** (fuzzer, differential, mutation
  survivor, physics harness, chaos, social/process review) adds a **permanent
  test** under `tests/` and, where applicable, a catalog family and a triage
  row. Tests must fail on pre-fix code (mutation-style check) and run in CI.
- **Program surfaces (Round 6):** every new failure mode needs an incident
  runbook in `docs/runbooks/` with at least one automated trigger (R5
  self-monitoring signal, metric threshold, or CI check in
  `csi/incident_triggers.py`); every accepted residual needs a
  `docs/RISK_REGISTER.md` row with owner + review date (fail-closed checker);
  every round regenerates `docs/SECURITY_METRICS.md` and updates
  `docs/metrics_history.json`; new attacker surfaces/rounds update the
  `docs/GAME_DAY_CALENDAR.md` rotation; new framework-relevant capability
  updates the `docs/SSDF_GAP_TABLE.md` row + owner.
- New attack payloads go into the catalog (Rounds 1–4 catalogs are re-run
  three times per round; Round 5 maintains 592 + any new families with zero
  survivors).
- Mutation score gate (`scripts/mutation_gate.py`) runs on every PR: >=90%
  overall and >=95% security-critical modules; new security-critical code
  must add representative mutants.
- Performance gate (`tests/test_perf_gate.py`) guards window/ingest latency
  and runs on every PR.
- Fuzz corpus grows in `tests/fuzz_corpus/` (nightly CI commits accumulated
  seeds); new crash inputs are auto-filed and triaged.
- Test count and coverage ledger are re-generated each round; 0 skipped tests
  require a stated reason.
- No new bug is closed as "accepted" without a triage-table row, rationale,
  consequence ranking, and owner/review trigger.

## 4. Dry-run of the quarterly re-audit (Round 5)

The Round 4 `docs/QUARTERLY_REAUDIT.md` procedure was dry-run as Round 5;
results and produced work are in the audit deliverable
`quarterly-reaudit-dryrun.md` (re-verification, 360-cell state matrix,
physics harness, 24h soak, triage table, meta-audit seed-fault run, perf gate
addition, self-monitoring/audit code, threat mapping, dependency/Dependabot
policy, new tests/corpus/patches). Produced work included real regime gaps:
the missing performance gate (seeded performance fault exposed it), missing
self-monitoring/audit trail, and missing physical/network/human mapping.

## 5. Future OTA / transport changes

Any OTA or new transport/alert/sensor must update: threat model (version
bump), DoD checklist, state-machine matrix if states change, catalog families,
mutation gate mutants, nightly fuzz target/corpus, tests, docs, audit trail/
self-monitor coverage, and AQS scorecard.
