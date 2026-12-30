# IR-05 Runbook: Config corruption (rooms.json / alerts.json) taking rooms offline

Severity: Medium-High (availability + possible poisoned alerts). Owner:
Operations maintainer.

## Detection inputs (R5 self-monitoring + triggers)
- `config-audit.log` `config_file_changed_external` (old/new SHA-256, file
  basename) and `receiver_start` digest/device count; console `[SELF-MONITOR]`
  changed-on-disk warning; receiver exits with clean parser error on corrupted
  config at startup; `/snapshot.json` `health` absent/warning or empty devices.
- Automated triggers: `IR-05` in `csi/incident_triggers.py` matches external
  config edits or empty device snapshot; CI `tests/test_round3.py`
  `test_power_loss_config_corruption_duplicate_ids_and_env_types`; monthly
  chaos game day injects truncated/duplicate config into a live receiver.
  CLI `python -m csi.incident_triggers --snapshot saved.json --audit audit.log`
  exits 1.

## Detect
1. Confirm trigger and whether the receiver is still running. The receiver
   reads config once at startup; external edits are audited and warned, never
   hot-reloaded, so a running receiver keeps its last-good state.
2. Inspect config integrity: JSON parses, strict schema, 1..256 devices,
   unique case-insensitive IDs, 1-48 printable names/rooms; check audit
   old/new hashes and disk/free-space/power-loss events. Do not print alert
   secrets while inspecting.

## Contain
- Keep the currently running receiver up if it is healthy; otherwise restore
  `rooms.json` from the last known-good copy/backup and verify its SHA-256
  against the last `receiver_start` audit entry before restart.
- For corrupted `alerts.json`, receiver fails closed to alerts disabled with a
  sanitized console warning; restore from backup, validate, then restart.
- Prevent hot reload/surprise state: never edit config in place while running;
  write temp + atomic rename, then restart deliberately.

## Eradicate
- Determine root cause (power loss/truncated write, duplicate IDs, disk fault,
  accidental editor, malicious edit). Fix contributing cause: atomic writes,
  backups, filesystem checks; for duplicate/wrong IDs correct source config.
- Add regression test/catalog case if parser accepted bad config; verify
  strict parser rejects NaN/duplicate keys/oversize/type confusion.

## Recover
- Start receiver with validated config; confirm `receiver_start` audit entry,
  all devices reach expected connection states (after calibration), `/snapshot.json`
  finite with `health`, `Host` evil 403, alerts configured as intended (test
  with fake SMTP/Telegram if enabled). Confirm trigger clears; monitor 24h.

## Postmortem template (within 3 business days)
- Incident ID/date, corrupted file, last-good/new SHA-256, downtime/rooms lost.
- Detection trigger, whether running receiver/audit trail caught it, recovery
  steps and validation evidence.
- Root cause, preventive change (atomic write/backup/parser), tests added,
  owners/dates; update risk register if a new residual is accepted.
