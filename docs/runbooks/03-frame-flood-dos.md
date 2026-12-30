# IR-03 Runbook: Frame-flood DoS degrading or killing the receiver

Severity: High (availability + alert fatigue). Owner: Operations maintainer.

## Detection inputs (R5 self-monitoring + triggers)
- `/snapshot.json` `health.warnings`: `low_frame_rate` (live device <1 fps),
  `state_churn` (>20 transitions/60 s), `alert_volume_spike` (>20 alerts/60 s);
  `health.metrics.live_devices`, `state_transitions_window`, `alerts_window`.
- `config-audit.log` unexpected edits; console `[SELF-MONITOR]` warnings.
- Automated triggers: `IR-03` in `csi/incident_triggers.py` matches any of the
  three warnings -> open this runbook; CI `tests/test_perf_gate.py` (window/
  ingest budgets) and `tests/test_round3.py` 5x-load/ingress-limiter tests.
  CLI `python -m csi.incident_triggers --snapshot saved.json` exits 1.

## Detect
1. Confirm trigger; record snapshot, health metrics, process CPU/RSS, network
   interface counters, and which (device, peer) streams are noisy.
2. Distinguish malicious flood (many senders/bad frames, CPU pre-parse load,
   receiver slow/down) from a single failing board (low FPS on one device) or
   internal loop (alert spike). Check receiver still answers `/snapshot.json`
   and Host protection (403 for evil Host) holds.

## Contain
- Apply network-layer containment: firewall/ACL UDP 5500 to approved board
  IPs, rate-limit at kernel/switch, or temporarily stop the offending sender;
  keep the receiver loopback-only. If the receiver is down, restart it; config
  is read once and self-monitor runs in a separate thread.
- Protect real alerts: priority buffer favours `intrusion_alert`; if alert
  flood is the problem, temporarily set cooldown/channel policy deliberately
  and record; do not disable monitoring.
- Preserve logs/captures for analysis; avoid logging raw attack floods.

## Eradicate
- Identify root cause: unsigned/unpinned sender, token-bucket bypass, parser
  CPU hotspot, alert feedback loop, or network-level saturation before the
  limiter. Tighten firewall/VLAN, rotate keys/pin peers, or fix code with a
  failing regression test; keep frame input bounds/queue caps and perf gate.
- Add offending pattern to fuzz corpus/catalog and triage table.

## Recover
- Restore normal feed; verify all boards reach `connected_live`, FPS healthy,
  health `ok`, alerts cooldown spacing normal, no memory/handle growth; run
  `tests/test_perf_gate.py`, state tests, and a short soak; verify dashboard
  snapshot finite. Confirm trigger clears; monitor 24h.

## Postmortem template (within 3 business days)
- Incident ID/date, traffic pattern/rate/source, duration, receiver impact.
- Detection trigger/time-to-contain, what the rate limiter did, what bypassed
  pre-parse CPU.
- Root cause, code/network/test changes, capacity notes, risk register
  updates (RR-03/RR-06), owners and review dates.
