"""RoomSense CSI receiver: live ESP32 frames in, room monitor out.

Live is the default path. Flash an ESP32 with ``firmware/esp32_csi.ino``
(see ``firmware/README.md``), point it at this machine, then run::

    python3 rooms.py                 # listen for ESP32 frames on UDP 5500
    python3 rooms.py --simulate      # no hardware: simulated demo data

Either way the dashboard is served on loopback; open the printed URL.
The console narrates the connection lifecycle: waiting for a device,
device connected, calibrating (keep the room empty), live frames with a
frames/second status line, and offline/returned transitions.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import socket
import threading
import time

from csi import CSISimulator, Scenario, UDPReceiver
from csi.alerts import AlertConfig, AlertConfigError, AlertNotifier
from csi.auth import AuthConfigError, DeviceAuth, resolve_auth_config
from csi.esp32_receiver import DEFAULT_UDP_PORT, FrameParseError
from csi.rooms import CALIBRATION, Device, RoomMonitor, devices_from_json
from csi.selfmonitor import (AuditTrail, ConfigWatcher, SelfMonitor, file_sha256)

ROOT = Path(__file__).resolve().parent
MAX_ROOMS_CONFIG_BYTES = 256 * 1024
# Per (device_id, sender IP) ingress budget: 6x the 20 Hz design rate, with
# one calibration-sized burst (512 frames) allowed.  Protects CPU, events,
# and the alert queue from floods without affecting normal streaming.
INGRESS_MAX_FPS = 120.0
INGRESS_BURST = 512.0
MAX_LIMITER_KEYS = 1024
CSP = ("default-src 'none'; script-src 'unsafe-inline'; "
       "style-src 'unsafe-inline'; img-src data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class IngressLimiter:
    """Bounded token bucket per (device_id, peer IP), using local time."""

    def __init__(self, rate: float = INGRESS_MAX_FPS, burst: float = INGRESS_BURST):
        self.rate = float(rate)
        self.burst = float(burst)
        self._buckets: dict[tuple[str | None, str], tuple[float, float]] = {}

    def allow(self, device_id: str | None, peer: str, now: float) -> bool:
        key = (device_id, peer)
        if key not in self._buckets and len(self._buckets) >= MAX_LIMITER_KEYS:
            self._buckets.clear()
        tokens, updated = self._buckets.get(key, (self.burst, now))
        elapsed = max(0.0, now - updated)
        tokens = min(self.burst, tokens + elapsed * self.rate)
        if tokens < 1.0:
            self._buckets[key] = (tokens, now)
            return False
        self._buckets[key] = (tokens - 1.0, now)
        return True


class LocalHTTPServer(ThreadingHTTPServer):
    """Loopback-only HTTP server with daemon request threads."""
    daemon_threads = True
    allow_reuse_address = True


def _load_rooms(path: Path) -> list[Device]:
    stat = path.stat()
    if stat.st_size > MAX_ROOMS_CONFIG_BYTES:
        raise ValueError(f"rooms config exceeds {MAX_ROOMS_CONFIG_BYTES} bytes")
    def reject_constant(token: str):
        raise ValueError(f"non-standard JSON constant: {token}")
    raw = path.read_bytes().decode("utf-8")
    return devices_from_json(json.loads(raw, parse_constant=reject_constant))

CONNECTION_LABELS = {
    "not_connected": "not connected",
    "connecting": "connecting — first frames arriving",
    "calibrating": "connected · calibrating — keep the room empty",
    "connected_live": "connected · live",
    "degraded": "connection degraded — frames slow or intermittent",
    "disconnected": "disconnected — no frames for 5 s",
}

STATE_LABELS = {
    "waiting": "waiting for data",
    "calibrating": "connected — calibrating, keep the room empty",
    "warming_up": "calibrated — collecting samples",
    "empty": "live — room empty",
    "presence_still": "live — still presence",
    "movement": "live — movement",
    "intrusion_alert": "INTRUSION ALERT",
    "device_anomaly": "device anomaly",
    "offline": "offline (no frames for 5 s)",
}


def simulation(devices: list[Device]):
    """Yield one interleaved batch per 50 ms, with a separate radio profile per sensor."""
    sims = [CSISimulator(seed=42 + i) for i in range(len(devices))]
    cycle = (Scenario.EMPTY_ROOM, Scenario.PERSON_STILL, Scenario.WALKING,
             Scenario.INTRUSION, Scenario.DEVICE_ANOMALY)
    block = 0
    while True:
        batches = []
        for i, sim in enumerate(sims):
            scenario = cycle[0] if not block else cycle[(i + block - 1) % len(cycle)]
            batches.append(sim.generate(scenario, duration_s=10, start_time=10 * block,
                                        seed_offset=block))
        for frames in zip(*batches):
            yield [replace(f, device_id=d.id) for d, f in zip(devices, frames)]
        block += 1


class ConsoleReporter:
    """Human-readable connection lifecycle for the terminal.

    Fed by ``RoomMonitor`` state-change events plus periodic snapshots.
    ``emit`` is injectable so tests can capture lines without a terminal.
    """

    def __init__(self, devices: list[Device], live: bool, emit=print):
        self.devices = {d.id: d for d in devices}
        self.live = live
        self.emit = emit
        self.seen: set[str] = set()
        self._hinted: dict[str, float] = {}
        self._last_frames = 0
        self._last_status_at: float | None = None

    def banner(self, udp_port: int | None, url: str) -> None:
        if self.live:
            self.emit("RoomSense CSI receiver — LIVE mode (ESP32)")
            self.emit(f"Listening for ESP32 CSI frames on UDP port {udp_port} "
                      f"(all interfaces).")
            self.emit(f"Dashboard: {url}")
            names = ", ".join(f"{d.id} ({d.room} · {d.name})"
                              for d in self.devices.values())
            self.emit(f"Configured devices: {names}")
            self.emit("Waiting for ESP32 device(s)… power on a flashed board "
                      "pointed at this machine. Ctrl+C stops.")
        else:
            self.emit("RoomSense CSI receiver — SIMULATION mode (no hardware)")
            self.emit(f"Dashboard: {url}")
            self.emit("Data is simulated and labeled as such. "
                      "Run without --simulate to connect a real ESP32.")

    def on_event(self, event: dict) -> None:
        device = self.devices.get(event["id"])
        label = f"{event['room']} · {event['name']} ({event['id']})"
        state = event["state"]
        if event.get("kind") == "connection":
            connection = event["connection_state"]
            line = CONNECTION_LABELS.get(connection, connection)
            fps = event.get("frames_per_second")
            if connection in ("connected_live", "degraded") and fps:
                line += f" ({fps:.0f} frames/s)"
            if connection == "connecting" and event.get("previous_state") == "disconnected":
                line = "reconnecting — frames arriving again"
            self.emit(f"[{label}] {line}")
            return
        if state == "calibrating" and event["id"] not in self.seen:
            self.seen.add(event["id"])
            self.emit(f"[{label}] device connected — calibrating on the first "
                      f"{CALIBRATION} frames; keep the room empty.")
            return
        if device is not None:
            self.emit(f"[{label}] {STATE_LABELS.get(state, state)}")

    def rejected(self, what: str, now: float) -> None:
        """Throttled hint for frames we cannot use (unknown ID, bad JSON…)."""
        if now - self._hinted.get(what, -60) < 30:
            return
        if len(self._hinted) >= 256:
            self._hinted = {k: v for k, v in self._hinted.items()
                            if now - v < 30} or {}
        self._hinted[what] = now
        self.emit(f"  ! Ignoring {what}. Check the board's DEVICE_ID matches "
                  f"rooms.json and it sends to this machine's IP.")

    def status_line(self, snapshot: dict, now: float) -> str | None:
        """One line every ~10 s: per-device state and aggregate frames/sec."""
        total = sum(d["frames"] for d in snapshot["devices"])
        if self._last_status_at is None:
            self._last_status_at, self._last_frames = now, total
            return None
        elapsed = now - self._last_status_at
        if elapsed < 10:
            return None
        aggregate_fps = (total - self._last_frames) / elapsed
        self._last_status_at, self._last_frames = now, total
        parts = []
        for d in snapshot["devices"]:
            connection = d.get("connection_state")
            if connection == "calibrating" or d["state"] == "calibrating":
                parts.append(f"{d['id']}: calibrating "
                             f"{d['buffered']}/{snapshot['calibration_frames']}")
            elif connection:
                part = f"{d['id']}: {CONNECTION_LABELS.get(connection, connection)}"
                if connection == "connected_live":
                    part += f" ({STATE_LABELS.get(d['state'], d['state'])})"
                device_fps = d.get("frames_per_second")
                if device_fps:
                    part += f" {device_fps:.0f} fps"
                parts.append(part)
            elif d["frames"] == 0:
                parts.append(f"{d['id']}: waiting")
            else:
                parts.append(f"{d['id']}: {STATE_LABELS.get(d['state'], d['state'])}")
        line = f"Status: {' · '.join(parts)} · {aggregate_fps:.0f} frames/s"
        if snapshot["rejected"]:
            line += f" · {snapshot['rejected']} rejected"
        self.emit(line)
        return line


def handler_for(monitor: RoomMonitor, page: bytes, self_monitor: SelfMonitor | None = None):
    class Handler(BaseHTTPRequestHandler):
        timeout = 5.0  # bound slow/partial requests on loopback

        def end_headers(self):
            # Security headers on every response, including send_error().
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy",
                             "geolocation=(), camera=(), microphone=()")
            self.send_header("Content-Security-Policy", CSP)
            super().end_headers()

        def do_GET(self):
            port = self.server.server_port
            if self.headers.get('Host') not in (f"127.0.0.1:{port}", f"localhost:{port}"):
                self.send_error(403)
                return
            if self.path == "/":
                body = page
                mime = "text/html"
            elif self.path == "/snapshot.json":
                try:
                    now = time.monotonic()
                    snapshot = monitor.snapshot(now)
                    if self_monitor is not None:
                        snapshot["health"] = self_monitor.check(snapshot, now)
                    body = json.dumps(snapshot, allow_nan=False,
                                      separators=(",", ":")).encode("utf-8")
                except Exception:
                    # Never leak exception details or crash the request thread.
                    self.send_error(500)
                    return
                mime = "application/json"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                # Client disconnected/timed out; request thread exits quietly.
                pass

        def log_message(self, *args):
            pass

    return Handler


def run_live(monitor: RoomMonitor, reporter: ConsoleReporter, udp_port: int, *,
             auth_keys: dict[str, DeviceAuth] | None = None,
             require_auth: bool = False) -> None:
    """Receive ESP32 frames until Ctrl+C, narrating as devices come and go."""
    last_status_check = 0.0
    limiter = IngressLimiter()
    if auth_keys is not None or require_auth:
        receiver = UDPReceiver(port=udp_port, auth_keys=auth_keys,
                               require_auth=require_auth)
    else:
        receiver = UDPReceiver(port=udp_port)
    with receiver as rx:
        while True:
            try:
                frame, address = rx.recv_with_peer(timeout_s=1.0)
            except socket.timeout:
                frame = None
            except FrameParseError:
                with monitor.lock:
                    monitor.rejected += 1
                reporter.rejected(
                    "a datagram that is not a valid CSI frame or failed authentication",
                    time.monotonic())
                frame = None
            except OSError:
                # Transient socket errors must not terminate monitoring.
                with monitor.lock:
                    monitor.rejected += 1
                reporter.rejected("a datagram after a transient socket error",
                                  time.monotonic())
                time.sleep(0.05)
                frame = None
            if frame is not None:
                now = time.monotonic()
                if not limiter.allow(frame.device_id, address, now):
                    with monitor.lock:
                        monitor.rejected += 1
                    reporter.rejected("rate-limited frames (over ingress limit)", now)
                else:
                    try:
                        accepted = monitor.feed(frame, address, now)
                    except Exception as exc:  # never let one frame kill the loop
                        with monitor.lock:
                            monitor.rejected += 1
                        reporter.rejected(
                            f"a frame that caused an internal error ({type(exc).__name__})",
                            now)
                        accepted = None
                    if accepted is False:
                        reporter.rejected(
                            f"frames from {frame.device_id!r} at {address} "
                            f"(unknown ID, wrong source, or conflicting sender)",
                            time.monotonic())
            now = time.monotonic()
            if now - last_status_check >= 1.0:
                last_status_check = now
                reporter.status_line(monitor.snapshot(now), now)


def _alert_state_for_event(event: dict) -> str:
    """Use connection_state for connection events, detection state otherwise.

    Connection events carry the detection state too (e.g. offline); selecting
    alerts by connection_state makes configured ``disconnected``/``degraded``
    states fire on the transition they name.
    """
    if event.get("kind") == "connection":
        connection_state = event.get("connection_state")
        if isinstance(connection_state, str):
            return connection_state
    state = event.get("state", "")
    return state if isinstance(state, str) else ""


def _diagnostic_message(diagnostics: object) -> str:
    """Compact plain-text diagnostics for alert bodies (bounded/finite only)."""
    if not isinstance(diagnostics, dict):
        return ""
    fields = (("step_change", "step", 4), ("motion_energy", "motion", 5),
              ("relative_variance", "variance", 5), ("rssi_shift_db", "rssi_shift", 2),
              ("mean_shift", "mean_shift", 4), ("board_timestamp", "board_ts", 3))
    parts = []
    for key, label, digits in fields:
        value = diagnostics.get(key)
        if (isinstance(value, (int, float)) and not isinstance(value, bool)
                and math.isfinite(float(value))):
            parts.append(f"{label}={float(value):.{digits}f}")
    return "Diagnostics: " + " ".join(parts) if parts else ""


def _resolve_live_auth(args, parser, devices: list[Device]):
    """Return (DeviceAuth map or None, require_auth, expected_peers)."""
    try:
        auth_config, require_auth = resolve_auth_config(
            args.auth_keys, args.allow_unauthenticated_udp, ROOT)
    except AuthConfigError as err:
        parser.error(str(err))
    expected_peers: dict[str, str] = {}
    if auth_config:
        configured = {d.id for d in devices}
        unknown = sorted(set(auth_config) - configured)
        if unknown:
            parser.error("auth key file has entries for unconfigured device(s): "
                         + ", ".join(unknown))
        expected_peers = {device_id: entry.peer
                          for device_id, entry in auth_config.items()
                          if entry.peer is not None}
    return auth_config, require_auth, expected_peers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "rooms.json")
    parser.add_argument("--udp-port", type=int, default=DEFAULT_UDP_PORT,
                        help=f"UDP port for ESP32 frames (default {DEFAULT_UDP_PORT})")
    parser.add_argument("--simulate", action="store_true",
                        help="demo with simulated data instead of a real ESP32")
    parser.add_argument("--port", type=int, default=8765, help="local dashboard port")
    parser.add_argument("--auth-keys", type=Path, default=None,
                        help="per-device HMAC key file (default: $CSI_FRAME_AUTH_KEYS_FILE or auth-keys.json)")
    parser.add_argument("--allow-unauthenticated-udp", action="store_true",
                        help="explicitly allow live frames without HMAC keys (trusted LAN only)")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be in 0..65535")
    if not 1 <= args.udp_port <= 65535:
        parser.error("--udp-port must be in 1..65535")
    try:
        devices = _load_rooms(args.config)
    except (ValueError, OSError, UnicodeDecodeError) as err:
        parser.error(str(err))
    try:
        page = (ROOT / "RoomSense-CSI.html").read_bytes()
    except OSError:
        # The offline bundle is a generated, gitignored artifact. The
        # receiver (UDP ingest + snapshot API) must still start without it
        # (fresh clone / CI before the dashboard build); serve a minimal
        # placeholder at / instead of refusing to run.
        print("RoomSense-CSI.html not found; serving placeholder page. "
              "Build dashboard/ then run python3 build_offline.py for the "
              "full dashboard.", flush=True)
        page = (b"<!DOCTYPE html><html><head><title>RoomSense CSI</title>"
                b"</head><body><h1>RoomSense CSI receiver running</h1>"
                b"<p>Dashboard bundle not built yet. Live data: "
                b"<a href=\"/snapshot.json\">/snapshot.json</a></p>"
                b"</body></html>")
    page = page.replace(b"<head>", b'<head><meta name="csi-receiver" content="local">', 1)
    live = not args.simulate
    auth_config = None
    require_auth = False
    expected_peers: dict[str, str] = {}
    if live:
        auth_config, require_auth, expected_peers = _resolve_live_auth(
            args, parser, devices)
    try:
        notifier = AlertNotifier.from_env()
    except AlertConfigError as err:
        # Alerts fail closed (disabled) while monitoring continues.
        print(f"Alert notifications disabled: invalid configuration ({err}).",
              flush=True)
        notifier = AlertNotifier(AlertConfig())
    if notifier.enabled:
        print(f"Alert notifications on ({', '.join(notifier.channels())}), "
              f"cooldown {notifier.config.cooldown_seconds:.0f}s.", flush=True)

    source_label = "esp32" if live else "simulated"

    def on_self_warning(kind: str, message: str) -> None:
        print(f"[SELF-MONITOR] {message}", flush=True)
        if notifier.enabled:
            notifier.notify("self_monitor", device_id="SELF-MONITOR",
                            device_name="receiver", room="receiver",
                            source=source_label, message=message,
                            now=time.monotonic())

    try:
        silence_threshold = float(os.environ.get("CSI_SELF_MONITOR_SILENCE_SECONDS", "21600"))
        if not math.isfinite(silence_threshold) or silence_threshold <= 0:
            silence_threshold = 6 * 3600.0
    except ValueError:
        silence_threshold = 6 * 3600.0
    self_monitor = SelfMonitor(silence_threshold_s=silence_threshold,
                               on_warning=on_self_warning)
    reporter = ConsoleReporter(devices, live,
                               emit=lambda line: print(line, flush=True))

    def on_event(event):
        reporter.on_event(event)
        if notifier.enabled:
            sent = notifier.notify(_alert_state_for_event(event), device_id=event["id"],
                                   device_name=event["name"], room=event["room"],
                                   source=event["source"], score=event.get("score"),
                                   message=_diagnostic_message(event.get("diagnostics")))
            if sent:
                self_monitor.note_alert(time.monotonic())

    monitor = RoomMonitor(devices, source_label,
                          on_event=on_event, started_at=time.monotonic(),
                          expected_peers=expected_peers or None)
    try:
        http = LocalHTTPServer(("127.0.0.1", args.port),
                               handler_for(monitor, page, self_monitor))
    except OSError as err:
        parser.error(f"cannot bind 127.0.0.1:{args.port}: {err.strerror or err} "
                     "(is another receiver already running?)")
    audit_path_env = os.environ.get("CSI_AUDIT_LOG")
    if audit_path_env is None:
        audit_path = ROOT / "config-audit.log"
    elif audit_path_env.strip().lower() in ("", "off", "none", "0"):
        audit_path = None
    else:
        audit_path = Path(audit_path_env)
    audit = AuditTrail(audit_path)
    alert_cfg_path = os.environ.get("CSI_ALERT_CONFIG", "").strip()
    audited_files = {"rooms.json": args.config}
    if alert_cfg_path:
        audited_files["alerts.json"] = Path(alert_cfg_path)
    audit.record("receiver_start", mode=source_label,
                 rooms_file=args.config.name, rooms_sha256=file_sha256(args.config),
                 devices=len(devices),
                 alert_config_file=Path(alert_cfg_path).name if alert_cfg_path else "env/disabled",
                 alert_config_sha256=file_sha256(alert_cfg_path) if alert_cfg_path else None)
    config_watcher = ConfigWatcher(audit, audited_files)
    stop_self_monitor = threading.Event()

    def self_monitor_loop() -> None:
        while not stop_self_monitor.wait(5.0):
            now = time.monotonic()
            try:
                self_monitor.check(monitor.snapshot(now), now)
                changed = config_watcher.poll()
                for label in changed:
                    print(f"[SELF-MONITOR] {label} changed on disk; audited, "
                          "restart receiver to apply", flush=True)
            except Exception as exc:  # self-monitoring must never stop the receiver
                print(f"[SELF-MONITOR] internal loop error: {type(exc).__name__}",
                      flush=True)

    with http:
        reporter.banner(args.udp_port if live else None,
                        f"http://127.0.0.1:{http.server_port}/")
        if live:
            if require_auth:
                print(f"UDP frame authentication: HMAC-SHA256 required "
                      f"({len(auth_config or {})} key(s) loaded).", flush=True)
            else:
                print("WARNING: UDP frame authentication is disabled "
                      "(--allow-unauthenticated-udp). Use only on a trusted LAN "
                      "with consent; LAN peers can spoof frames.", flush=True)
        threading.Thread(target=http.serve_forever, daemon=True).start()
        threading.Thread(target=self_monitor_loop, daemon=True).start()
        try:
            if live:
                run_live(monitor, reporter, args.udp_port, auth_keys=auth_config,
                         require_auth=require_auth)
            else:
                deadline = time.monotonic()
                for tick, batch in enumerate(simulation(devices)):
                    for frame in batch:
                        monitor.feed(frame, "simulation", time.monotonic())
                    if tick % 20 == 0:  # 1 s: drive connection transitions
                        now = time.monotonic()
                        reporter.status_line(monitor.snapshot(now), now)
                    deadline += 0.05
                    time.sleep(max(0, deadline - time.monotonic()))
        except KeyboardInterrupt:
            print("\nStopped.", flush=True)
        finally:
            stop_self_monitor.set()
            http.shutdown()


if __name__ == "__main__":
    main()
