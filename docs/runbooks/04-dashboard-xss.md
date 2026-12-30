# IR-04 Runbook: Dashboard XSS via poisoned sensor name / replay JSON

Severity: High (operator browser compromise). Owner: Dashboard maintainer.

## Detection inputs (R5 self-monitoring + triggers)
- `/snapshot.json` sensor/room labels containing HTML metacharacters (`<`,
  `>`, `onerror=`, `javascript:`, `<script`, `svg/onload`).
- Automated triggers: `IR-04` in `csi/incident_triggers.py` matches poisoned
  labels -> open this runbook; CI `dashboard/tests/source_safety.test.mjs`
  forbids raw HTML/eval sinks (`dangerouslySetInnerHTML`, `innerHTML`, `eval`,
  `new Function`), plus `dashboard/tests/rooms.test.mjs`,
  `snapshot.test.ts`, `replay.test.ts` and Semgrep p/typescript+p/react in
  `.github/workflows/security.yml`. CLI `python -m csi.incident_triggers
  --snapshot saved.json` exits 1.
- Signals: dashboard shows unexpected markup/dialog, replay JSON from an
  untrusted source contains script/HTML, CSP violations in browser console.

## Detect
1. Confirm trigger; save snapshot/replay JSON and dashboard source/build
   hashes. Identify whether labeled data contains `<img/onerror>`, `<svg>`,
   `</script>`, etc., and which surface (live snapshot, replay import,
   exported HTML, config rooms.json).
2. Check CSP/headers (`default-src 'none'`, no-store, Host check) and whether
   the browser rendered payload as text or executed (headless Chrome harness
   in `tools/live_validation.py` / XSS test).

## Contain
- Stop loading untrusted replay/snapshot files; close the affected browser tab
  and clear site/local storage for the dashboard origin; if a malicious
  replay/config was imported, do not export/reuse it.
- Keep receiver running; sanitize/replace poisoned sensor/room names in
  `rooms.json` (strict 1-48 printable chars; labels are data, never HTML) and
  restart receiver. Rotate any credentials that were pasted into the browser.

## Eradicate
- Fix sink: render as React text/escaped text; add validation for snapshot/
  replay fields; never `dangerouslySetInnerHTML`/`eval`/`innerHTML`; rebuild
  `RoomSense-CSI.html` with `build_offline.py` and verify script_json escaping;
  run source-safety test + Semgrep + npm audit + tests + Chrome XSS proof.
- If source safety test missed a sink pattern, strengthen it first (R5-06
  precedent) and add a failing-then-passing regression test.

## Recover
- Restart/redistribute the rebuilt offline bundle; verify live dashboard and
  replay import render poisoned labels as text, CSP intact, Host evil 403,
  snapshot finite; confirm trigger clears when labels are clean; monitor.

## Postmortem template (within 3 business days)
- Incident ID/date, payload, source of poisoned data, browser/user impact.
- Detection trigger, time-to-contain, why escaping/source check held or not.
- Root cause, sink fix/rebuild, tests added (JS + Python + catalog), release
  hashes, owners/dates; review security metrics and risk register.
