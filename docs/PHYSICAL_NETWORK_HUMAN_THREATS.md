# Physical, Network, Human & Privacy Threat Mapping (Round 5)

Every threat below maps to an executable test or a documented standing control.
Version: Round 5 (threat model bumped from v4 to v5). Evidence: `tests/test_round5.py`,
`tests/test_security.py`, `tests/test_state_machine.py`, live validation, and
the audit deliverables `physical-network-human-threats.md` / `failure-mode-honesty.md`.

## 1. Physical & hardware threats

| Threat | Model / scenario | Control | Test / evidence | Residual |
|---|---|---|---|---|
| **Firmware tampering** (modified flash image, altered frame schema/fields) | Attacker reflashes board or ships modified binary; frames with changed `source`, fields or schema | Strict parser rejects unknown source/type/range; HMAC-SHA256 covers exact bytes so any altered signed field/schema breaks auth; firmware encoder fixed `source:"esp32"`; host harness 17 cases + PlatformIO compile; audit trail/health checks on receiver | `tests/test_round5.py::test_altered_schema_or_source_from_flashed_image_rejected`; FW-01..25; live attack burst | A tampered image can sign with the extracted key or emit valid schema lies (occupancy still attacker-controlled); no secure boot/flash encryption in software. Enable ESP32 secure boot v2 + flash encryption when provisioning, verify image hash, keep bootloader locked. |
| **Rogue/clone ESP32 impersonating DEVICE_ID** | Attacker board sends DEVICE_ID of real sensor from another LAN host | Per-device HMAC key required in live mode; optional `"peer"` IPv4 pin enforced before first frame; first-valid-peer/width/monotonic timestamp pinning; unknown/missing ID rejected | `test_rogue_clone_without_or_wrong_key_and_wrong_peer_rejected`; `TestAuthBoundary`; `R4-HMAC-*`; live unsigned/wrong-key frames rejected | Clone that extracts key and can spoof the pinned IP (ARP spoof) can impersonate; without key cannot. Rotate keys, pin peers, monitor audit/health, segment LAN. |
| **Frame replay** (recorded legitimate frames → stale/frozen state masquerading as live) | Capture signed UDP packets, replay later to make sensor look live/frozen | HMAC does not stop replay; peer pin rejects replays from another IP; strictly increasing board timestamps reject duplicate/older replay of already-seen frames; offline heartbeat clears window and marks stale/offline after 5 s | `test_replayed_genuine_frames_need_strictly_new_timestamps`; `test_rogue_clone...`; `test_peer_pinning_blocks_first_frame_spoof...`; offline gap tests | An attacker who can send from the pinned peer IP and captured a *future* unbounded sequence can replay it; after heartbeat-expire, a recorded sequence replayed from the pinned IP can re-feed the monitor (no hardware nonce/freshness). Documented residual; rotate keys, monitor self-monitor activity, use secure-element nonce/OTA epoch if added. |
| **Firmware supply chain** (PlatformIO packages, library versions, platformio.ini) | Tampered or drifting PlatformIO platform/framework/libraries | `platformio.ini` pins `espressif32@6.10.0` (Arduino-ESP32 2.0.17), no `lib_deps`; CI installs pinned `platformio==6.2.0`; SHA-pinned GitHub Actions; host encoder tests + cppcheck; dependency policy quarterly review | `firmware/platformio.ini`, `tests/test_firmware_host.py`, PlatformIO compile log, `R4-REGIME-*`, `docs/DEPENDENCY_POLICY.md` | PlatformIO registry download is not hash-locked; verify package checksums/vendor cache in high-assurance deployments; review platform updates quarterly. |
| **OTA/update path** (if ever added) | Malicious/rolled-back firmware update | **Not implemented today** (no OTA endpoint/code; USB flash only). Required controls before adding OTA: signed images (ESP32 secure boot v2 + flash encryption), anti-rollback eFuse, pinned HTTPS OTA server, per-device key rotation + re-provisioning, schema-version compatibility tests and host/wire golden vectors, fail-closed update verification, audit/alert of version change | No OTA code to test; policy in this document + Definition of Done | Any future OTA PR must add these controls and tests; currently physical/USB access is the update boundary. |

## 2. Network-layer threats (LAN attacker model)

| Threat | Scenario | Control | Test / evidence | Residual |
|---|---|---|---|---|
| **ARP spoofing / MITM between board and receiver** | On-path LAN host poisons ARP, intercepts/modifies/drops UDP frames | HMAC-SHA256 detects modification; accessed frames cannot be forged without key; peer pin limits sender hijack; strict timestamp/width checks; TLS verified for alerts | `tests/test_security.py::TestAuthBoundary`; Round 5 replay/clone tests; 4-way/live validation | MITM can drop/forward frames (availability) and read plaintext CSI/occupancy metadata (no frame encryption); can replay captured signed frames (above). Use WPA2/3, dedicated VLAN, dynamic ARP inspection/port security; do not rely on UDP confidentiality. |
| **UDP flood / amplification toward receiver** | Attacker sends high-rate garbage/valid-sized datagrams to UDP 5500 | Receiver never replies to UDP (no amplification); 16 KiB read cap; strict parser; per-(device,peer) token bucket 512 burst/120 fps; bounded queues/events/arrivals; malformed inputs cost only bounded parse | Flood/load AC families `DR-01..26`, `R3-LOAD-01..05`; soak 24h; `scripts/soak_ci.py` | CPU/bandwidth is spent parsing/UDP receive before rate limiter; kernel/network flood can delay monitoring. Firewall UDP 5500 to board IPs / rate-limit in kernel/switch; monitor health. |
| **Frame injection from non-board hosts** | Any LAN host sends forged JSON to UDP 5500 | Live auth fail-closed (HMAC keys required); unknown/unsigned/wrong-key/tampered frames rejected; peer pin can pin source IPv4; `--allow-unauthenticated-udp` explicit warning; DEMO requires same config | `test_udp_receiver_enforces_auth...`, `test_resolve_auth_config_fails_closed`, live 5 attack datagrams rejected | Explicit opt-out (`--allow-unauthenticated-udp`) reopens injection by operator choice; documented. |
| **Receiver port scanning** | Scan host for receiver services | HTTP binds only `127.0.0.1` (not reachable from LAN); UDP 5500 silent (no ICMP port-unreachable from bound socket/amplification); Host allowlist rejects DNS rebinding; no directory listing; security headers | `LocalHTTPServer` bind tests, `test_bind_host_headers...`, live validation, `test_round5` physical; static scan of `rooms.py` | Local processes can scan/connect to loopback HTTP (no HTTP auth); OS firewall/account isolation recommended. |
| **Bind-address exposure** | Misconfig binds HTTP/UDP to all interfaces | Verified matrix: `rooms.py` HTTP always `127.0.0.1:<port>` in live **and** `--simulate`; UDP live binds `0.0.0.0:5500` (required for LAN boards); `--simulate` opens **no UDP socket**; static dashboard served externally has no receiver/UDP; no CLI option to bind HTTP to 0.0.0.0 | Live validation server address; `TestHTTPAndBuildHardening.test_bind_host...`; `test_round3.TestRound3ExpandedFuzz`; code review | UDP is intentionally exposed on LAN (HMAC/peer/rate controls); receiver host firewall should restrict UDP 5500 to board subnet. |

### Network segmentation guidance (standing control)

- Put ESP32 boards and the receiver on a dedicated IoT **VLAN/SSID**; keep
  laptops/guests/printers off it.
- Do **not** enable AP client isolation between boards and a wireless
  receiver unless the AP has a client-to-receiver allowlist; preferred: wired
  receiver port in the IoT VLAN with ACL allowing only board IPs → receiver
  UDP 5500, receiver → alert endpoints (443/587), and no board internet egress.
- Do not expose `127.0.0.1:8765` via reverse proxy/port-forward; access the
  dashboard locally or through an authenticated SSH tunnel.
- Enable WPA2/WPA3, management-frame protection, DHCP snooping/dynamic ARP
  inspection where available; disable unused switch ports; consider static
  ARP/neighbor binding for board IPs.
- Firewall/rate-limit UDP 5500 to known board IPs; monitor self-monitor
  warnings/model health; run receiver under a dedicated OS account so local
  snapshot access is restricted.
- Rotate frame-auth keys (`auth-keys.json`/`FRAME_AUTH_KEY`) on board
  replacement and after suspected LAN compromise.

## 3. Human & organizational layer

| Threat | Scenario | Control | Test / evidence | Residual |
|---|---|---|---|---|
| **Phishing for Telegram bot token** | Fake "BotFather"/maintainer email asks deployer to paste token or run a command | Token only via env/gitignored `alerts.json`; never logged (`repr=False`, error redaction); TLS-verified fixed HTTPS endpoint; token charset validated; minimal bot scope (send-only use); documented rotation via BotFather `/revoke`; gitleaks history+tree; do not paste secrets in issues/chats | `tests/test_security.py::TestAlertHardening`, `TestAuthBoundary`, gitleaks 0; TLS fake-endpoint live validation | Token owner can read bot messages/chat metadata; rotate on suspicion; do not add bot to public groups. |
| **Phishing for SMTP app password** | Fake "IT password expiry" page asks for Gmail app password | App-password (not account password), stored env/gitignored `alerts.json`, smtp_password repr hidden/redacted, STARTTLS verified, refuses credentials without TLS; revoke app password on suspicion; 2FA on mail account; separate alert mailbox | `test_smtp_and_telegram_use_verified_tls_context`, redaction tests, live fake SMTP STARTTLS | Alert mailbox/app password compromise reveals alert content (location/state); use dedicated minimal mailbox and rotate. |
| **Malicious `CSI_ALERT_CONFIG` JSON delivered as "your config file"** | Attacker sends JSON with huge arrays, unknown keys, weird types, `NaN`, path/URL-like fields, comment tricks | Strict parser: ≤64 KiB regular file, duplicate keys/NaN constants rejected, top-level object, known fields only, typed values/regex/bounds, no code execution/eval/URL fetch; env wins; invalid config fails closed to alerts disabled with sanitized console warning | `test_config_fail_closed_bad_files_and_env`, AC `R4-CFG-*` (72 cases), alert env schema Hypothesis fuzz; `docs` validation | Reading an operator-chosen path is inherent; do not point `CSI_ALERT_CONFIG` at untrusted world-writable paths; config can enable plaintext SMTP only explicitly without creds, or misroute alerts to attacker chat/SMTP host (operator review required). |
| **Deployer commits `.env`/secrets** | Accidental `git add .env`, `alerts.json`, `auth-keys.json`, firmware local config, pasted token in code | `.gitignore` covers `.env`, `alerts.json`, `auth-keys.json`, `firmware/csi_local_config.h`, `config-audit.log`; gitleaks history+tree required in security CI; `.env.example` placeholders only; DoD secret-handling checklist; rotate any leaked secret immediately (history rewrite alone insufficient) | `.gitignore`, gitleaks scans (0 leaks), `test_dependency_pins_and_secret_ignores`, `R4-GITLEAKS` config | Developer can force-add secrets; gitleaks catches patterns (not all secrets); secret scanning/pre-receive hook recommended on forks. |
| **Deployer exposes local server** | Runs `rooms.py` on shared/open network, reverse-proxies 8765, binds wrong address, or runs with `--allow-unauthenticated-udp` | HTTP hard-bound `127.0.0.1`; Host allowlist + CSP/no-store/CORP/XFO; UDP auth required fail-closed; explicit unauth flag prints warning; docs direct to SSH tunnel not public proxy; offline bundle CSP; browser XSS escaped/CSP | `test_bind_host_headers...`, live validation Host evil 403/CSP, Chrome XSS test; Round 3/4 deployment families | Local users/malware can read loopback snapshot (no auth); operator OS account/firewall is control. Static hosted dashboard is simulation-only and cannot ingest UDP. |

## 4. Privacy & consent layer

| Concern | Control | Test / evidence | Residual / guidance |
|---|---|---|---|
| **Occupancy data minimization** | CSI amplitudes/phases/RSSI only, no packet payload inspection, no camera/microphone; only derived state, finite score/diagnostics exposed; events deque capped 100 in memory; frames never persisted by receiver; audit trail records only basenames + SHA-256 digests (no room contents/secrets) | `csi/rooms.py`, `csi/selfmonitor.py`, `tests/test_round5.py::TestAuditTrail`, snapshot schema/AC EX tests | CSI waveforms can still infer presence/activity; treat captures/rooms.json/audit logs as private; only monitor consented spaces. |
| **Retention of events/results** | Receiver keeps rolling in-memory events only (no database); verification outputs (`verification-results.json`, `replay-run.json`, `VERIFICATION.md`, `verification-trace.png`) are simulated-only; browser Replay data simulated; `config-audit.log` appended locally (basenames/digests) — operator-defined retention/deletion; CI artifacts retention 30 days | `verify_simulation.py` labels, snapshot event ring cap, `AuditTrail` memory cap 500 + append log; weekly-fuzz artifact retention 30d | Operator must delete `config-audit.log`/exported snapshots per policy; archives/backups outside code control; rotating log recommended. |
| **Who can see the dashboard** | HTTP loopback-only; no network exposure; same OS account/processes and local browser extensions can read snapshot (room names, states, scores, RSSI, diagnostics); alert recipients (Telegram/SMTP) see room/sensor/state/timestamp; console logs local | live validation headers/Host; `TestHTTPAndBuildHardening`; threat model/self-monitor health exposure | Restrict OS account, lock screen, avoid shared receiver host, use SSH tunnel; do not share alert chat publically. |
| **Alert messages leaking presence** ("Kitchen: intrusion 02:14" tells attacker someone is home / away / which room) | Alerts are optional/off by default; labels include room/sensor/state/score/diagnostics only when enabled; secrets redacted; self-monitor optional external alerts excluded by default; SMTP/TLS; no public webhook; privacy-minimal guidance: use private chat/mailbox, generic room labels if needed, or leave alerts disabled/console-only; cooldown prevents frequency side-channel? | `csi/alerts.py` default disabled, `DEFAULT_ALERT_STATES`, live fake endpoints; `TestAlertHardening` | Alert channel compromise/SIM swap/notification preview exposes occupancy; consider `[SIMULATED]` labels and generic names; retention on Telegram/SMTP servers outside project control. |
| **Consent** | README/SECURITY/firmware README state: only monitor spaces where everyone agrees; radio crosses walls; cannot identify person or authorization; hardware pending; simulated labels `[SIMULATED]`; legal/works-council review recommended | `R3-DOCS-*`, docs-as-code audit, SECURITY residual list | No technical consent enforcement; operator policy/signage/DPIA (GDPR-style) required. |

## 5. Implemented self-monitoring (Round 5 code)

- `csi/selfmonitor.py::SelfMonitor`: watches snapshots for all-rooms
  silent/empty for `CSI_SELF_MONITOR_SILENCE_SECONDS` (default 6 h), live
  frame-rate below 1 fps, state churn >20/60 s and alert volume >20/60 s;
  emits console `[SELF-MONITOR]` warning, optional external alert state
  `self_monitor` (not in default states), and `health` in `/snapshot.json`.
- `csi/selfmonitor.py::AuditTrail` + `ConfigWatcher`: append-only JSONL UTC
  audit trail (`config-audit.log`, gitignored; `CSI_AUDIT_LOG=off` disables)
  records receiver start with SHA-256 of rooms/alerts config and external
  config edits while running (audited, never hot-reloaded), no secrets.
- Tests: `tests/test_round5.py::TestSelfMonitor`, `TestAuditTrail`,
  `TestHealthInSnapshot`; performance gate `tests/test_perf_gate.py`.
