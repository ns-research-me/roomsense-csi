# ESP32 CSI firmware

**Compiled for the original ESP32 Dev Module** with PlatformIO
`espressif32@6.10.0` and Arduino-ESP32 2.0.17. The host encoder test
also checks that Python can decode the emitted JSON. Board operation,
capture rate, packet loss and detection accuracy remain unverified.

## Configuration and build

Copy `config.example.h` to `csi_local_config.h` in this directory.
Set the WiFi credentials, local receiver address, a distinct `DEVICE_ID`,
and `FRAME_AUTH_KEY` in that copy. Existing headers also need
`FRAME_AUTH_KEY` (an empty key sends unsigned frames, which a fail-closed
receiver rejects unless started with `--allow-unauthenticated-udp`).
For example, set `static const char* DEVICE_ID = "CSI-02";` for the
Kitchen sensor in the sample map. Use 1–32 ASCII letters, numbers,
underscores or hyphens. Configure every board with the same receiver
address and port. Match IDs exactly to the exported `rooms.json`.
The repository ignores the local header. Keep credentials, keys and compiled
images private. **Builds without `csi_local_config.h` now fail with an
`#error`** instead of silently using the example identity/placeholder WiFi;
`-DCSI_ALLOW_PLACEHOLDER_CONFIG` is an explicit compile-only escape hatch
(for example `PLATFORMIO_BUILD_FLAGS="-DCSI_ALLOW_PLACEHOLDER_CONFIG" pio run -d firmware`).

`FRAME_AUTH_KEY` must be 16..256 printable characters and match the receiver's
gitignored `auth-keys.json` entry for this `DEVICE_ID`:

```json
{"CSI-02": {"key": "<same random key>", "peer": "192.168.1.50"}}
```

With a key configured, every datagram ends with
`,"auth":"<64 lowercase hex>"`, an HMAC-SHA256 over the exact unsigned JSON
bytes. The receiver rejects missing, altered, old-format or wrong-key frames.
A compiled image embeds the key; protect the board and firmware binary
accordingly. The key protects integrity/authenticity, not confidentiality:
UDP frames remain plaintext on the LAN.

From the project root, with PlatformIO installed, run

```bash
pio run -d firmware
```

The reference target is a classic ESP32. Other chips and Arduino core
versions can use different CSI fields. For the Arduino IDE, place the
sketch and headers together in an `esp32_csi` sketch folder. Use the
matching board and core. Serial output at 115200 baud carries diagnostics.
Only UDP carries CSI frames.

## Capture format

The sketch requests a 20 MHz legacy long training field (LLTF) and
accepts 128-byte captures. It consistently omits the first four bytes
that the radio may flag as invalid. Each frame therefore contains
62 amplitude and phase pairs. A one-slot queue separates the WiFi task
from formatting and transmission. Under load newer captures can replace
older pending samples. Each JSON object must fit in one 1,460-byte
Arduino WiFiUDP write. The encoder rejects oversized output.

## Connecting to the Python receiver

On the receiver machine, from the project root, run

```bash
python3 rooms.py            # live ESP32 input is the default (UDP 5500)
```

Open the printed local address. The console reports waiting → connected →
calibrating → live; each sensor needs 200 empty-room frames to calibrate. The receiver requires HMAC-authenticated frames for configured devices,
rejects unregistered IDs, conflicting senders, wrong subcarrier counts and
out-of-order timestamps, and rate-limits per-device/per-sender bursts. An
optional `"peer"` entry pins the expected source IPv4 even before the first
frame, closing the first-frame sender-pinning race. This is an integrity and
authenticity check for the frame content; source-IP spoofing by a host that
can also guess the peer IP remains a network-layer concern. Use a trusted
network with consent from everyone in the space. Keep the room map, keys and
any captures private.

Use `python3 demo.py --udp-port 5500` for the legacy single-device CLI.
Earlier firmware that lacks an ID works with this CLI only.

The CLI advances by 10 frames for each 100-frame window. These are
sample counts. The five-second windows in the simulation assume 20 Hz.
Actual rates depend on received traffic. A quiet channel may leave the
receiver waiting for samples. A silent receiver gives no occupancy
information. The multi-room view shows stale sensors as offline after five seconds.

Frame protocol (one JSON object per UDP datagram; the Python serial adapter accepts
one per line from compatible sources — see `csi/esp32_receiver.py` for the full spec):

```json
{"timestamp": 12.345, "amplitudes": [...], "phases": [...],
 "rssi": -47, "source": "esp32", "device_id": "CSI-02",
 "auth": "<64 lowercase hex>"}
```
