# Game-Day Calendar (standing adversarial exercises)

The program runs adversarial exercises on a fixed calendar without waiting
for another audit prompt. The schedule fires through
`.github/workflows/security-calendar.yml` (scheduled GitHub Actions) and the
same commands can be run locally with `scripts/game_day.py`.

## Cadence and rotation

| When | Exercise | Runner | Output |
|---|---|---|---|
| Every Monday (weekly, cron `17 5 * * 1`) | Persona week: rotate through the 12 attacker/operator personas below, one per week (`ISO week % 12`) | `python scripts/game_day.py --mode weekly` (CI runs persona suites; handoff/local runs also attach all 672 catalog families with that week's salt) | `game-day-weekly` artifact + `docs/game-days/` report: what tried, what survived, what changed |
| First Saturday of each month (cron `41 3 1-7 * 6`, guarded to day 1-7) | Chaos game day: inject R5 chaos scenarios into a running receiver (config corruption while running, restart with corrupted/duplicate config, clock jumps, load/RF bursts, dashboard snapshot/rooms behavior) and run the live loopback penetration test (`scripts/pen_test.py`: UDP auth/replay/flood, raw HTTP, config fail-closed, secret scan) | `python scripts/game_day.py --mode chaos` | `game-day-chaos` artifact + report |
| First Monday of Jan/Apr/Jul/Oct (quarterly, cron `23 4 1-7 1,4,7,10`) | Quarterly full re-audit via `docs/QUARTERLY_REAUDIT.md`; risk register is surfaced/failed closed; metrics are regenerated; handoff package is reproduced | `python scripts/game_day.py --mode quarterly` plus checklist steps | `game-day-quarterly` artifact + dated quarterly report |

If a scheduled run fails, the workflow job fails and the artifact/report
records **what survived**; failures are triaged in the crash-triage table and
fixed with a regression test before the next game day.

## Weekly persona rotation (12 weeks, each persona gets a week)

| Week | Persona | Origin | Focus / primary tests |
|---|---|---|---|
| 1 | (a) Script kiddie | R1/R2 | malformed/junk UDP+serial, strict frame validation, parser fuzz |
| 2 | (b) LAN neighbor | R1/R2/R5 | unsigned/tampered/replayed/rogue-clone frames, HMAC + peer pin |
| 3 | (c) Malicious config/data author | R1/R2 | crafted rooms/alerts/replay JSON, schema/HTML/secret hygiene |
| 4 | (d) Resource attacker | R1/R2 | 5x load, bounded queues/buckets, performance gate |
| 5 | (e) Privacy observer | R1/R2/R5 | Host/headers/traversal, secret redaction, snapshot metadata |
| 6 | (f) Supply-chain attacker | R1/R2 | pins, lockfiles, SHA actions, firmware toolchain/config |
| 7 | (g) Impatient power user | R3 | power-loss config corruption, mid-run edits, clock jumps |
| 8 | (h) Careless deployer | R3/R5 | fail-closed auth, loopback/Host boundary, live warnings |
| 9 | (i) Alert-fatigue attacker | R3 | intrusion priority under alert flood, cooldown/diagnostics |
| 10 | (j) RF/physics adversarial environment | R4 | weak/slow/canceling/fan/interference scenarios, numeric windows |
| 11 | (k) Hardware/firmware attacker | R5 | flashed-image/auth/replay controls, firmware host harness |
| 12 | (l) Social engineer / privacy insider | R5 | self-monitor/audit/health, poisoned labels, retention guidance |

## Report contract

Each game day emits a short Markdown report with three required sections:
1. **What was tried** - commands/scenarios and inputs (salt/seed, persona).
2. **What survived** - pass/fail per control; any survivor is a finding.
3. **What changed** - commit/test/runbook update or `none - controls held`;
   no vague "looks good" claims.

Round 6 dry-runs executed locally (evidence in the audit package):
`game-day-weekly-r6.md` (persona + full 592-family catalog one pass),
`game-day-chaos-r6.md` (live receiver chaos), and
`game-day-quarterly-readiness-r6.md` (quarterly readiness / risk surfacing).
Remote CI scheduling is committed but not executed in this environment (no
push credentials); the local runs exercise the exact same commands.
