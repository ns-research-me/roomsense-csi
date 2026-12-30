# Hardware Graduation Campaign (executable when boards arrive)

Status: **tooling and runbook delivered; physical execution still pending**
(no ESP32 boards in the audit environment). This closes the "hardware
pending" limitation with one-command capture/replay tooling and pass/fail
criteria. It does not claim real-RF detection results.

## One-command workflow

```bash
# UDP (live receiver or direct board datagrams) - one command:
python scripts/hardware_campaign.py run --transport udp --port 5500 \
    --seconds 7200 --config rooms.json --keys auth-keys.json --out campaign.json

# Serial fallback:
python scripts/hardware_campaign.py run --transport serial --serial COM3 \
    --baud 115200 --seconds 7200 --config rooms.json --keys auth-keys.json \
    --out campaign.json

# Prove the tooling without hardware (simulated wire frames):
python scripts/hardware_campaign.py run --rehearse --out campaign-rehearsal.json
```

`run` captures raw wire bytes to a JSONL corpus (`base64`), computes a
capture-derived RF survey, and replays captured bytes through the production
`parse_frame` + `RoomMonitor` pipeline. It writes a JSON report with
`capture`, `survey`, `replay` (`accepted`, `rejected`, `finite_snapshot`,
`state_counts`, `connection_state_counts`, `transitions`, `final_reconnects`)
and `pass`. `rehearse` is the pre-hardware tooling test (simulated wire
frames; pass = finite snapshot, accepted > 0, zero monitor rejects).

## 1. Capture session protocol

1. Complete `docs/HARDWARE_TEST_CHECKLIST.md` build/auth/network items first.
   Never commit `firmware/csi_local_config.h` or `auth-keys.json`.
2. Onboard consent/notice: only monitor spaces where occupants agree; label
   rooms generically if alerts are enabled. Keep boards on a dedicated VLAN/
   SSID; pin board IPs in `auth-keys.json`.
3. Start the receiver in live mode (HMAC required; never use
   `--allow-unauthenticated-udp` for graduation). Calibrate each board empty
   for >=200 valid frames; record device IDs/peers/firmware build hash.
4. Run `hardware_campaign.py run` for each scenario block (10-30 min each,
   more for hours-still). Preserve raw corpus + report under a dated folder;
   SHA-256 the corpus in the campaign report.
5. Repeat capture in at least two RF environments: **quiet** (single AP, low
   neighbor traffic, no people) and **noisy** (busy AP/2.4 GHz neighbor
   traffic, moving people nearby), plus with the fan/interference source.

## 2. RF environment survey (quiet vs noisy)

- Record AP channel/width, RSSI distribution, and capture-derived
  `survey.rssi_db` (`mean/std/min/max`) and amplitude spatial std from the
  tool; confirm the tool verdict (`quiet` vs `noisy` heuristic) against a
  manual Wi-Fi analyzer/spectrum scan.
- Quiet baseline acceptance: no false `intrusion_alert`/`device_anomaly` over
  >=2 hours empty, connection stays `connected_live`, >=95% valid frames.
- Noisy/interference acceptance: record false-alert rate and classifying
  states; RF interference lookalike may fail toward alerting (safe) but must
  not crash, emit non-finite values, or corrupt another room's baseline.
- If the quiet capture is itself noisy by the heuristic, fix RF placement/
  channel before tuning thresholds (do not tune against a polluted baseline).

## 3. Threshold re-tuning protocol (simulator constants -> real captures)

1. Freeze the real capture datasets (quiet, noisy, each adversarial scenario)
   with hashes; never tune on the same capture used to report final results
   without a holdout.
2. Record current constants (Python `csi/processing.py`, `csi/detector.py`,
   TypeScript `dashboard/src/sim/detector.ts`) and baseline metrics.
3. Change thresholds only with a written rationale, update Python and
   TypeScript together (oracle/shared spec if affected), and add/keep a
   differential fixture; run `verify_simulation.py`, `verify_rooms.py`,
   `tests/` (including `test_perf_gate.py`), 4-way differential, and the
   catalog. Re-run the physics harness and update `failure-mode-honesty.md`.
4. Replay the frozen real captures before/after and record confusion matrix/
   latency per scenario; no threshold change ships without re-test evidence.
5. If real RF cannot meet a target, keep the risk accepted/ranked in
   `docs/RISK_REGISTER.md` (RR-01/RR-02) with owner + review date; do not
   claim >90% lab/fake detection without support.

## 4. Physical adversarial test list (mandatory)

| Case | Procedure | Pass/fail criteria |
|---|---|---|
| Slow walk | Enter slowly (<0.3 m/s), pause, exit toward/away from AP | Record detect/miss latency; must match or exceed documented simulator honesty (false empty allowed but must be recorded under RR-01; no crash/non-finite; alert if entry crosses tuned threshold) |
| Hours-still | Person seated still for >=2 hours with normal breathing | Empty false-alert rate <=1/hour (target 0 in quiet); distinguish weak-static miss and record for RR-01 |
| Fan / periodic motion | 0.25 Hz and 1.2 Hz fans/curtains; known occupied/unoccupied | Correct/fail-safe classification recorded; no sustained false intrusion fatigue; threshold trade-off documented |
| Two people | Two people walking/still, including opposite motion | Baseline not poisoned; state finite; canceling-motion miss recorded under RR-01 |
| Interference source | Nearby microwave/AP change/narrowband interferer | No crash; fail toward alerting acceptable; other rooms remain `empty`/unchanged; recovery observed |
| Board power-cycle churn | Power-cycle boards repeatedly mid-run, staggered across rooms; also leave one off then rejoin | State machine: `disconnected` after heartbeat, reconnect -> `connecting` -> `calibrating/warming_up`/`connected_live` as appropriate; no undefined state, no baseline corruption, audit/self-monitor STILL surfaces state |

## 5. Campaign pass/fail and exit criteria

- **Tooling pass:** rehearsal command exits 0 with finite snapshot, accepted>0,
  0 monitor rejects (already run in Round 6; evidence `hardware-rehearsal-r6.json`).
- **Hardware pass:** all capture sessions valid >=95%; no non-finite snapshot/
  crash; auth/peer tests in `HARDWARE_TEST_CHECKLIST.md` pass; physical
  adversarial table complete with recorded outcomes; quiet/noisy survey
  recorded; threshold tuning/re-test evidence if thresholds changed.
- **Close RR-02** only after captures + survey + replay reports are attached
  and threshold decision recorded. **Close RR-01** only if real captures show
  acceptable sensitivity for the declared use, or keep accepted with gate.
- Any failure adds a triage row + regression test/corpus before closing the
  campaign.
