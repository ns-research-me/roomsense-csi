# IR-01 Runbook: Detector spoofed into false "empty" during a real intrusion

Severity: High (silent miss; highest-consequence risk RR-01). Owner: Detection
maintainer; incident commander = on-call operator.

## Detection inputs (R5 self-monitoring + triggers)
- `/snapshot.json` `health.warnings.detector_silent` (all rooms quiet past
  threshold) or `low_frame_rate`; `health.metrics.live_devices`,
  `last_detection_activity_age_s`, `state_transitions_window`.
- `config-audit.log` `config_file_changed_external` (poisoned config/baseline).
- Automated trigger `IR-01` in `csi/incident_triggers.py`:
  `health.warnings` contains `detector_silent` -> open this runbook; CLI
  `python -m csi.incident_triggers --snapshot saved.json --audit audit.log`
  exits 1. Weekly hardware/physics persona game days and `test_perf_gate`.
- Manual signal: known occupancy/authorized entry with no state transition.

## Detect
1. Confirm trigger and timestamp; capture `/snapshot.json`, `config-audit.log`,
   console tail, firmware build/keys metadata.
2. Check per-device `connection_state`, `frames_per_second`, `state`, `score`,
   `diagnostics`; look for `connected_live` + `empty` with flat scores,
   calibration poisoning, dropped traffic, or tampered firmware/config.
3. Compare with `failure-mode-honesty.md` (weak/slow/canceling physics vs
   software spoof); preserve logs before changing anything.

## Contain
- Do not rely on the dashboard alone: physically verify the space if safe;
  notify operator via secondary channel (phone/walkie).
- If spoofing/tampering suspected: isolate the receiver/boards on the VLAN,
  rotate frame HMAC keys, stop using the untrusted `/snapshot.json` for
  decisions, disable alerts only with a recorded reason (fail toward alerting).
- If weak-signal physics suspected: increase sensitivity via documented
  placement/occupancy-sensor fusion; do not casually lower thresholds without
  the tuning protocol in `docs/HARDWARE_GRADUATION_CAMPAIGN.md`.

## Eradicate
- Fix root cause: restore known-good config/firmware (hash-verified), rotate
  keys, reflash with secure boot/flash encryption, or adjust detector with
  recorded thresholds + Python/TS parity + differential/catalog re-tests.
- Add a regression test/catalog family or harness scenario that fails on the
  pre-fix condition; update triage table/failure-mode honesty if physics.

## Recover
- Recalibrate with the room empty (>=200 valid frames), confirm
  `connected_live`, finite snapshot, health `ok`; verify positive occupancy
  test and alert delivery on a fake/private channel; monitor for 24h.
- Restore normal monitoring; close trigger only after evidence is attached.

## Postmortem template (complete within 3 business days)
- Incident ID/date/detector state/rooms/occupancy ground truth.
- Timeline (first signal, trigger, containment, restoration).
- Root cause class (physics, config poisoning, tampered firmware, traffic loss,
  bug); why self-monitoring did/didn't catch it sooner.
- Evidence hashes (snapshot, audit log, captures, diffs).
- What changed (commit/runbook/threshold/test/risk-register review date) and
  owner; follow-up actions with dates. Update `docs/RISK_REGISTER.md` RR-01/02.
