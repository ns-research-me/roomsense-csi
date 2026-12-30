# Security Policy & Security Model

RoomSense CSI monitors rooms from WiFi Channel State Information. It is a
local-network prototype, **not** a certified alarm system. Physical-board
operation and RF accuracy remain unverified (see `firmware/README.md` and
the audit artifacts for the hardware-pending checklist).

## Reporting a vulnerability

Please open a private GitHub security advisory on the repository (or contact
the maintainer) rather than a public issue. Include the affected component
(receiver, firmware, dashboard, build/CI), reproduction steps, and whether
the issue is in the default **fail-closed** configuration. Do not include real
WiFi credentials, bot tokens, SMTP passwords, or frame-auth keys.

Target response: acknowledgement within 7 days; fixes prioritised by
risk x effort. This is a volunteer research project without a bug bounty.

## Supported versions

| Version | Supported |
|---|---|
| `main` / security-hardening branch | yes |
| older commits before the Round 1 hardening | no |

Runtime requirements: Python >= 3.12, NumPy 2.5.5, Pillow 13.0.0 (simulation
chart only), Node >= 22.18 for the dashboard build, Arduino-ESP32 2.0.17 via
PlatformIO `espressif32@6.10.0`.

## Security model (what the hardened tree enforces)

Connection-state identifiers match `csi/connection.py` and the dashboard:
`not_connected`, `connecting`, `calibrating`, `connected_live`, `degraded`,
`disconnected` (display labels in README/dashboard are human-readable forms of
these exact states).

### Live UDP/serial ingestion — fail closed
- Live mode requires per-device HMAC-SHA256 frame authentication. Keys live in
  gitignored `auth-keys.json` (or `--auth-keys FILE` /
  `CSI_FRAME_AUTH_KEYS_FILE`). Without keys the receiver refuses to start
  unless `--allow-unauthenticated-udp` is passed explicitly (trusted lab LAN
  only, warning printed).
- The HMAC tag is the final JSON member and covers the exact unsigned frame
  bytes, so Python and ESP32 encoders cannot disagree on float formatting.
- Each entry may pin the board's source IPv4 (`"peer": "192.168.1.50"`).
  `RoomMonitor` pins the first valid sender IP, subcarrier width, and strictly
  increasing board timestamps; conflicting/replayed/out-of-order frames are
  rejected.
- Wire input is bounded and strictly typed: UTF-8 JSON object <= 16 KiB,
  duplicate keys / `NaN` / `Infinity` rejected, numbers must be JSON numbers
  (not strings/bools), 1..256 subcarriers, amplitudes in [0, 1e6], |phase| <=
  1e6, |RSSI| <= 1000, |timestamp| <= 1e15. DSP functions validate finiteness
  and reject/guard non-finite intermediates; `/snapshot.json` uses
  `allow_nan=False` and returns an opaque 500 on failure.
- Privileged decoding (UDP 5500, ESP32 serial) remains reachable only by
  devices configured in `rooms.json`; `DEVICE_ID` is matched exactly
  (case-sensitive), with 1..32 ASCII `[A-Za-z0-9_-]` characters.
- A per-(device, source-IP) token bucket allows a 512-frame burst and 120 fps
  sustained (6x the 20 Hz design rate). A flood from another peer cannot
  starve the real board. Serial lines are read with a 16 KiB bound; invalid
  lines are skipped with rate-limited warnings.
- Alerts fail closed on bad config (disabled with a warning, receiver keeps
  monitoring). SMTP STARTTLS verifies certificates/hostnames using
  `ssl.create_default_context()`; credentials are refused without STARTTLS.
  Telegram uses an explicit verifying SSL context. An operator-supplied
  `SSL_CERT_FILE` is added as an extra trust anchor (verification stays on;
  useful for private CAs and local fake-endpoint validation). Secrets are hidden from
  repr and redacted from delivery-error logs. Alert delivery runs on one
  daemon worker with a 16-item bounded queue; alert text is single-line
  sanitized and length-capped.
- The local HTTP server binds `127.0.0.1` only, checks the `Host` header
  against `127.0.0.1:PORT`/`localhost:PORT` (DNS-rebinding defense), serves
  only `/` and `/snapshot.json`, and sends CSP (`default-src 'none'`,
  `frame-ancestors 'none'`, ...), `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`, and
  `Cache-Control: no-store` on every response (including errors).

### Dashboard
- React text rendering escapes room/sensor/event strings (no raw HTML
  injection); replay JSON and live `/snapshot.json` are runtime-validated with
  strict schemas/bounds (`src/sim/replay.ts`, `src/sim/snapshot.ts`) and fail
  closed instead of crashing. Connection-state lookups use own properties.
- Offline single-file build validates assets, re-serialises and unicode-escapes
  embedded replay JSON, rejects raw-text breakout sequences, and embeds a CSP
  meta tag. No third-party fonts/CDNs are requested.

### Firmware
- A build without gitignored `firmware/csi_local_config.h` fails with
  `#error`; `CSI_ALLOW_PLACEHOLDER_CONFIG` is an explicit compile-only escape
  hatch.
- `DEVICE_ID` is validated against `[A-Za-z0-9_-]{1,32}` before formatting;
  every `snprintf` result is checked against remaining capacity and the
  1460-byte UDP payload limit; no attacker-controlled format string exists.
- `FRAME_AUTH_KEY` (16..256 chars) enables HMAC-SHA256 signing through mbedtls;
  if mbedtls is unavailable signed encoding returns 0 (fails closed). The
  one-slot capture queue bounds memory/backlog.

## Accepted risks and residual limitations

1. **Pillow 13.0.0 — CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9 (accepted until
   upstream fix).** ImageMath integer divide/modulo by -1 on mode-`I` images
   can raise SIGFPE. No fixed Pillow release exists as of 2026-12-24. The
   project uses Pillow only in `verify_simulation.py` to draw a chart from
   trusted numeric arrays; it never calls `ImageMath` and never opens
   untrusted images. CI runs `pip-audit --ignore-vuln CVE-2026-137940`; remove
   the ignore once a fixed release is available.
2. **Unexplained CPU/network flood:** HMAC verification and JSON parsing still
   happen before per-device rate limiting. A host able to saturate the UDP
   socket can delay processing; run on a trusted LAN/VLAN or firewall UDP 5500
   to known board IPs. Kernel-level rate limiting is deployment-specific.
3. **Source-IP spoofing by an on-path/ARP-capable attacker:** HMAC protects
   frame content; an attacker who can spoof the pinned peer IPv4 can inject
   only replayed signed frames. Replay is limited by strictly increasing board
   timestamps, but an attacker who captured future frames could replay them.
   `"peer"` pinning closes the first-frame race from a different IP.
4. **Key/firmware confidentiality:** HMAC provides integrity/authenticity, not
   encryption. UDP frames (amplitudes/phases/RSSI) and the key embedded in a
   compiled firmware image are not confidential. Protect boards and binaries;
   use WPA2/3 on the LAN. The key is not hardware-isolated.
5. **Occupancy metadata is privacy-sensitive:** a local user or process that
   can read `127.0.0.1:8765/snapshot.json` or the receiver console can observe
   occupancy/presence state. The server binds loopback and rejects bad Host,
   but does not add user authentication. Restrict OS account access; do not
   expose the port. Alerts contain room/sensor names and state by design.
6. **No hardware-verified RF accuracy:** thresholds were tuned on the
   simulator. Physical ESP32 testing, calibration quality checks, and real RF
   verification are pending. A person present during calibration becomes the
   baseline; HMAC prevents an unauthorized LAN peer from poisoning calibration,
   but not a mis-timed calibration.
7. **Explicit unauthenticated mode:** `--allow-unauthenticated-udp` (or an
   empty firmware `FRAME_AUTH_KEY` plus that flag) intentionally reopens
   LAN spoofing; it prints a warning and is for trusted lab use only.
8. **Explicit SMTP without STARTTLS:** `smtp_starttls=false` is allowed only
   without credentials; mail content is then plaintext on the network. Default
   is verified STARTTLS.
9. **Differential detector divergence (documented):** Python's
   `intrusion_alert` is a transient step-direction decision (typically becomes
   `movement` once the 5 s window is fully inside ongoing motion); the browser
   detector stays `intrusion_alert` while its 0-100 score >= 70. Both raise an
   intrusion alert and both labels are in the verification ground-truth
   acceptable set. See the Round 2 differential report.
10. **Dashboard `localStorage` config is user-controlled:** validated on load
    and export, capped at 64 devices; it never feeds Python without going
    through `rooms.json` validation on the receiver.

## Security testing

- `python -m unittest discover -s tests -v` includes `tests/test_security.py`
  (permanent security regressions), `tests/test_correctness.py` and
  `tests/test_fuzz.py` (Hypothesis grammar/stateful/concurrency invariants).
- `npm test` in `dashboard/` runs replay/snapshot validation and detector
  regression tests; `npm run build` type-checks.
- `.github/workflows/security.yml` runs bandit, Semgrep (p/python,
  p/typescript, p/react), pip-audit, npm audit, cppcheck, gitleaks (history +
  tree), and the permanent test suites; all actions are SHA-pinned.
- Developer guidance: [`docs/DEVELOPER_SECURITY_GUIDE.md`](docs/DEVELOPER_SECURITY_GUIDE.md).
- Hardware validation checklist: [`docs/HARDWARE_TEST_CHECKLIST.md`](docs/HARDWARE_TEST_CHECKLIST.md).
- Physical/network/human/privacy threat mapping (Round 5):
  [`docs/PHYSICAL_NETWORK_HUMAN_THREATS.md`](docs/PHYSICAL_NETWORK_HUMAN_THREATS.md).
- Standing security program (Round 6): living risk register with owners and
  review dates [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md); incident
  runbooks and automated triggers [`docs/runbooks/`](docs/runbooks/),
  [`csi/incident_triggers.py`](csi/incident_triggers.py); game-day calendar
  [`docs/GAME_DAY_CALENDAR.md`](docs/GAME_DAY_CALENDAR.md); NIST SSDF gap table
  [`docs/SSDF_GAP_TABLE.md`](docs/SSDF_GAP_TABLE.md); security metrics
  [`docs/SECURITY_METRICS.md`](docs/SECURITY_METRICS.md); hardware graduation
  campaign [`docs/HARDWARE_GRADUATION_CAMPAIGN.md`](docs/HARDWARE_GRADUATION_CAMPAIGN.md).
- Evolvability (dependency/EOL policy, threat-model versioning, regression
  growth, quarterly dry-run): [`docs/EVOLVABILITY.md`](docs/EVOLVABILITY.md).
- Self-monitoring: receiver exposes `health` in `/snapshot.json`, prints
  `[SELF-MONITOR]` warnings for detector silence/low FPS/state churn/alert
  spikes, and appends a secret-free JSONL `config-audit.log` (gitignored;
  `CSI_AUDIT_LOG=off` disables). Details in the threat mapping doc.
