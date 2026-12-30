# ESP32 Hardware Test Checklist (pending physical boards)

**Status: hardware testing is PENDING.** No physical ESP32 was available for
the audit. Everything below must be executed on real boards before claiming
real-world detection or radio compatibility. The simulator and host-compiled
encoder validate protocol/serialization logic only.

## Build and configuration
- [ ] Copy `firmware/config.example.h` -> gitignored `firmware/csi_local_config.h`.
- [ ] Set `DEVICE_ID` matching `rooms.json` exactly; set WiFi SSID/password,
      receiver LAN IPv4 (`RECEIVER_IP`), `RECEIVER_PORT`, and a random
      `FRAME_AUTH_KEY` (16..256 chars).
- [ ] Put the same key (and board IP) in gitignored `auth-keys.json`:
      `{"CSI-01": {"key": "<same>", "peer": "<board LAN IP>"}}`.
- [ ] `pio run -d firmware -t upload` succeeds on classic ESP32
      (ESP32-WROOM-32, Arduino-ESP32 2.0.17 / `espressif32@6.10.0`).
- [ ] Confirm a build without `csi_local_config.h` fails with the `#error`.
- [ ] `git status` shows no local config/key files tracked.

## Wire format and authentication
- [ ] Capture UDP datagrams (Wireshark or the receiver console); verify one
      JSON object per datagram, <= 1460 bytes, 62 amplitudes + 62 phases,
      `source:"esp32"`, `device_id` matching config, timestamp monotonic.
- [ ] Verify the trailing `"auth":"<64 hex>"` exists and the receiver accepts
      the frame with `require_auth=True`.
- [ ] Confirm a modified amplitude byte / stripped auth / wrong key is rejected
      with an authentication failure and does not change state or baseline.
- [ ] Confirm a frame from a different source IP is rejected when `"peer"` is
      pinned, including before the first real board frame arrives.
- [ ] Change `FRAME_AUTH_KEY` only in firmware and confirm receiver rejects;
      restore the matching key.

## Capture and timing
- [ ] Measure actual CSI callback rate under quiet and busy WiFi; record
      samples/s, dropped/overwritten captures (one-slot queue), and UDP loss.
- [ ] Confirm captures are 128-byte LLTF and that skipping the first 4 bytes
      yields consistent subcarrier ordering across boards/reboots.
- [ ] Verify timestamp resets after board reboot are accepted only after the
      5 s heartbeat disconnect clears per-session state.
- [ ] Check calibration completes with ~200 valid frames and marks live only
      after the analysis window refills.
- [ ] Capture long idle gaps (>= 5 s) and confirm `disconnected`, baseline
      retained, and clean reconnect (`reconnecting` -> connecting -> live).

## Detection accuracy and calibration
- [ ] Keep the room empty for calibration; confirm empty state and zero false
      intrusion alerts over >= 2 hours of normal background activity.
- [ ] Test authorized entry, standing still, walking, leaving; record
      confusion matrix and latencies. Compare with simulator-tuned thresholds;
      expect re-tuning.
- [ ] Test multiple people, pets, fans, moving curtains, doors, and nearby
      rooms; document cross-room interference and false positives.
- [ ] Re-run with 2+ boards in one room and boards moving physical position.
- [ ] Test a real AP change/device fault; confirm `device_anomaly` vs
      `intrusion_alert` behavior.

## Adversarial and robustness scenarios (real network)
- [ ] From a LAN host, send unsigned, wrong-key, tampered, replayed, old,
      out-of-order, huge (65 KiB), deeply nested, NaN/inf, string-typed,
      bool-typed, 257-subcarrier, and negative-amplitude datagrams; receiver
      stays live, rejects/logs rate-limited hints, never crashes or exposes NaN.
- [ ] Replay a previously captured valid signed frame from a different IP
      (blocked by peer pin) and from the same IP after board disconnect
      (blocked by timestamp ordering or recorded limitation).
- [ ] Flood 10k+ datagrams/s from a second host; confirm the real board's state
      continues at 20 Hz and receiver CPU degrades gracefully. Record residual
      pre-parse CPU load.
- [ ] Serial: connect a USB UART, send valid lines with auth, then junk/oversize
      lines; confirm bounded reads and skip behavior.

## Alerts and receiver endpoints
- [ ] With local fake SMTP/Telegram (no real secrets), trigger an intrusion
      alert; confirm verified STARTTLS, redacted logs, correct `[SIMULATED]` vs
      live label, cooldown behavior, and that Telegram/SMTP outage does not
      block ingest.
- [ ] Confirm `http://127.0.0.1:8765/` loads Receiver view, `/snapshot.json`
      shows connection/detection state, Host/security headers hold, and an
      external interface cannot reach the HTTP port.
- [ ] Trigger an alert from real hardware; verify it is NOT labelled
      `[SIMULATED]` and does not claim identity or entry authorization.

## Evidence to record
- [ ] Board model/core version, firmware build hash, datagram captures, sample
      rates, calibration duration, raw frames for offline re-analysis,
      false-positive/negative counts, alert latency, and any threshold changes.
