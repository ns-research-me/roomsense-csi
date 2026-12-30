# Developer Security Guide

RoomSense CSI handles unauthenticated-by-default WiFi frames, privacy-sensitive
occupancy state, and optional messaging credentials. Extend it with the same
defense-in-depth patterns listed below. If a change introduces a new trust
boundary, add a threat-model entry and a regression test that fails before the
fix.

## 1. Input validation at every boundary

- **UDP/serial frames** go through `csi.esp32_receiver.parse_frame`. Keep it
  strict: UTF-8 JSON object, <= `MAX_FRAME_BYTES` (16 KiB), no duplicate keys,
  no `NaN`/`Infinity` tokens, required fields present, JSON numbers only
  (reject booleans/strings), 1..256 subcarriers, bounded numeric ranges from
  `csi.simulator`, `source` in `{esp32, simulated}`, `device_id` matching
  `[A-Za-z0-9_-]{1,32}`. New optional fields must still pass through this
  function (extra diagnostics are ignored) and must never widen limits.
- **Authentication is not optional in live mode.** `rooms.py` and
  `demo.py --udp-port` call `csi.auth.resolve_auth_config`; a missing key file
  fails closed unless `--allow-unauthenticated-udp` is explicit. New frame
  sources must either use the same envelope (trailing `"auth":"<64 hex>"`
  HMAC over the unsigned bytes) or prove an equivalent authenticated channel.
- **Config/data files** (`rooms.json`, `auth-keys.json`, `CSI_ALERT_CONFIG`)
  are parsed with size caps, type checks, duplicate-key rejection, and
  finite/range bounds. Never `json.load` without a cap on bytes and schema.
  Parse errors should disable the optional feature or exit cleanly with a
  message that does not echo secret values.
- **Dashboard JSON** (`replay-run.json`, `/snapshot.json`) must be validated at
  runtime before rendering. Add new fields to the parsers in
  `dashboard/src/sim/replay.ts` / `snapshot.ts` with bounds and tests; do not
  trust TypeScript types alone.

## 2. Output encoding and escaping

- **React** escapes text by default. Do not use `dangerouslySetInnerHTML`,
  `innerHTML`, `eval`, or `new Function` with data; if unavoidable, sanitize
  with a maintained library and test with `<img src=x onerror=...>` and
  `</script>` payloads.
- **Embedded JSON in HTML** must be re-serialised with `<`, `>`, `&`,
  U+2028, U+2029 escaped (see `build_offline.py:script_json`). Never paste raw
  JSON/JS/CSS into the HTML template; reject `</script`, `</style`, `<!--` in
  raw-text asset contexts.
- **Alerts** are plain text (Telegram without `parse_mode`, email text/plain).
  Room/sensor/ID/message values pass through `_clean_line` (single line,
  control characters removed, length capped). SMTP headers use validated
  `smtp_from`/`smtp_to` and a sanitized `Subject`. Never interpolate untrusted
  values into headers, URLs, or markup without encoding.
- **Logs/errors** must not print secrets. Use `_redact` for alert sender
  errors; report exception class names in HTTP handlers rather than bodies.

## 3. Secrets and configuration

- Secrets live in environment variables or gitignored files:
  `auth-keys.json`, `alerts.json`, `.env`, `firmware/csi_local_config.h`.
  Commit only examples with placeholders (`alerts.example.json`,
  `config.example.h`, `.env.example`); `gitleaks` runs over history and the
  working tree.
- Keep secrets out of `repr`: `AlertConfig` and `DeviceAuth` use
  `field(repr=False)`. Do the same for any new credential-bearing dataclass.
- Generate frame keys with at least 32 random bytes (for example
  `python -c "import secrets; print(secrets.token_urlsafe(32))"`). Key files
  reject <16 bytes, control characters, example placeholder markers, unknown
  fields, and non-IPv4 peers. Keys are not encrypted at rest; protect the file
  permissions and firmware image.
- New alert channels must:
  1. validate configuration fail-closed (`AlertConfigError`),
  2. verify TLS with `ssl.create_default_context()` and a finite timeout,
  3. redact credentials from errors and repr,
  4. run through the bounded background queue (no threads/sockets in the
     `RoomMonitor` lock),
  5. use plain text or escaped markup,
  6. add tests in `tests/test_security.py`.

## 4. Numeric and signal-processing invariants

- Validated frames are bounded so float64 DSP intermediates cannot overflow.
  Any new feature or detector math must preserve these invariants:
  - inputs finite; reject or guard non-finite results (`_finite_float`);
  - never divide by zero: floor baseline sigma, guard `scale`, handle empty
    windows and zero-amplitude signals;
  - outputs embedded in JSON must pass `json.dumps(..., allow_nan=False)`.
- Wrap phases into `(-pi, pi]` before `np.unwrap`; cap subcarrier counts.
- Changes to detection thresholds require re-running `verify_simulation.py`,
  `verify_rooms.py`, unit tests, and the differential harness. Both Python and
  browser detectors must agree on steady-state labels for identical frames;
  any divergence must be fixed or documented with an explicit rationale.

## 5. New sensors / devices

- A device is `{id, name, room}` in `rooms.json`. IDs are exact-match,
  case-sensitive at routing, and unique case-insensitively in config. Names
  and rooms are 1..48 printable non-control characters after trimming. Device
  count is capped at 256 (receiver) / 64 (browser demo).
- New transports must enforce authentication, a 16 KiB frame cap, bounded
  reads, per-sender/per-device rate limits, strict timestamp ordering, and
  sender pinning (optionally a configured IPv4 peer).
- Calibration is operator-controlled (first 200 valid frames). A new sensor
  must not be auto-calibrated from an unauthenticated source. Document that a
  person present during calibration becomes the baseline.
- Do not add fields to `Device`/`Sensor` snapshot output unless needed; never
  expose peer IPs, keys, tokens, or internal health data in `/snapshot.json`.

## 6. New dashboard widgets

- Take data only from validated `Snapshot`/`ReplayData` objects; do not fetch
  arbitrary URLs from query parameters. If a new endpoint is added, bind
  loopback, validate `Host`, add the security headers in `rooms.py:end_headers`,
  serve only an allowlist of exact paths (no filesystem path joins), and keep
  `Cache-Control: no-store`.
- Canvas/SVG rendering must clamp numeric inputs and cap loop counts so a
  valid-but-dense JSON file cannot freeze the tab (see heatmap `.slice(-120)`).
- No third-party CDN/font/script requests without a documented privacy and
  supply-chain review. CSP is `default-src 'none'`; add only the directives you
  need and update both `rooms.py:CSP` and `build_offline.py:CSP`.
- Local storage entries are untrusted input: validate, rebuild only known
  fields, cap counts, and never `eval`.

## 7. Firmware changes

- Keep JSON serialization in `firmware/frame_json.h` manual, bounded, and
  checked after every `snprintf`. Validate `DEVICE_ID` against the allowlist
  before formatting; never pass it as a format string. Keep the closing-brace
  layout compatible with `csi/auth.py` HMAC verification.
- Do not add unbounded buffers/queues on the ESP32; the one-slot capture queue
  intentionally drops older samples under load. New fields must fit the
  1460-byte WiFiUDP payload (check signed and unsigned worst cases).
- A build without `csi_local_config.h` must fail (`#error`); do not commit
  credentials or keys. Update `config.example.h` and
  `docs/HARDWARE_TEST_CHECKLIST.md` when adding config fields.
- Run `pio run -d firmware` (CI does this with a copied example config) and the
  host encoder tests. Hardware results must be reported separately from
  simulation results.

## 8. Supply chain and CI

- Pin Python runtime and tooling versions in `requirements.txt` /
  `requirements-dev.txt`; pin the platform in `platformio.ini`; use
  `npm ci` from the committed `package-lock.json`.
- GitHub Actions must be pinned to full 40-character commit SHAs with
  `permissions: contents: read`, `persist-credentials: false`, no
  `pull_request_target`. Add new security tools as checksum-pinned downloads
  or pinned packages, and record any accepted advisory with a rationale and
  expiry review in `SECURITY.md`.
- Every security fix needs: root-cause fix, >= 2 independent defense layers,
  a regression test that fails on the pre-fix code, a harder variant test, and
  no > 10% performance regression (20 Hz/room sustained).

## 9. Definition of Done for future changes

Every new sensor, transport, alert channel, dashboard widget, config field or
firmware field must pass this checklist before merge (enforced by review and
the security/mutation/soak CI workflows):

- [ ] **Input validation:** strict type/size/range/duplicate-key checks at the
      trust boundary, fail-closed on malformed/oversized input; bounded arrays,
      strings, queues and loops; no `NaN`/`Inf` escapes.
- [ ] **Escaping / output encoding:** React text only (no
      `dangerouslySetInnerHTML`/`innerHTML`/`eval`); HTML-embedded JSON
      re-serialised and `<>&`/U+2028/9 escaped; alert text single-line
      sanitized; no untrusted data in headers/URLs/formats.
- [ ] **Secret handling:** secrets only in env/gitignored files, `repr=False`,
      redacted logs/errors, verified TLS with timeout, no credentials without
      TLS, validated key length/charset, gitleaks history+tree clean.
- [ ] **State-machine coverage:** any new state/event added to
      `csi/connection.py` (or another state machine) is added to
      `scripts/state_machine_matrix.py` with guards/actions and explicit
      ignored/dead cells; exhaustive matrix + reachability tests updated and
      passing (currently 360 cells).
- [ ] **Regression test:** at least one test that fails on the pre-fix code
      (mutation-checked) plus a harder variant; new payload families added to
      the attack catalog and triaged in the crash-triage table.
- [ ] **Unicode/timezone:** labels validated with Python/JS parity for
      separators, controls, ZWJ, astral code points; time math uses monotonic
      clocks and handles forward/backward jumps.
- [ ] **Docs-as-code:** README/docs/env/example/verification numbers updated
      and asserted by tests; no broken links or unreferenced config env vars.
- [ ] **Mutation coverage:** new security-critical code has representative
      mutants in `scripts/mutation_gate.py`; gate >= 90% overall and >= 95% on
      security-critical modules.
- [ ] **Performance/soak:** benchmark within 10% of baseline; 20 Hz/room held;
      no leak/queue growth; CI soak/fuzz suites remain green.
- [ ] **Triage:** all fuzz crashes/divergences triaged (real bug / test bug /
      duplicate / accepted with rationale); no untriaged entries.
- [ ] **Incident response:** a new/changed failure mode has a runbook under
      `docs/runbooks/` (detect -> contain -> eradicate -> recover ->
      postmortem template) and at least one automated trigger in
      `csi/incident_triggers.py` (or a documented CI check) using the R5
      self-monitoring/audit signals; trigger tests pass.
- [ ] **Living risk:** every accepted residual is a row in
      `docs/RISK_REGISTER.md` with owner + future `Review by` date +
      mitigation/trigger; `python scripts/risk_register_check.py` passes.
- [ ] **Program artifacts:** regenerate `docs/SECURITY_METRICS.md` and update
      `docs/metrics_history.json`; update `docs/SSDF_GAP_TABLE.md` owner/state
      if the change affects a practice; add the surface to
      `docs/GAME_DAY_CALENDAR.md` if it creates a new attacker surface; keep
      `docs/HARDWARE_GRADUATION_CAMPAIGN.md` / `scripts/hardware_campaign.py`
      aligned when board/protocol fields change.
- [ ] **Handoff:** update the audit handoff bundle/manifest and verify the
      one-command reproduction (`python reproduce.py` / `make audit`) in a
      clean copy.
- [ ] **Penetration:** for any network/HTTP/auth/config surface change, add
      live attack cases to `scripts/pen_test.py` and new families to the
      penetration catalog; run it plus `tests/test_pen_r6.py` and dashboard
      `pen_r6.test.mjs` (zero survivors required).

Standing regime: nightly corpus fuzz (`.github/workflows/nightly-fuzz.yml`),
weekly 60-min wall-clock soak (`.github/workflows/weekly-soak.yml`), mutation
gate + security suites on every PR (`.github/workflows/security.yml`),
scheduled game days (`.github/workflows/security-calendar.yml`), and the
quarterly checklist in `docs/QUARTERLY_REAUDIT.md`.
