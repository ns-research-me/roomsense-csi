"""Live penetration test against a running RoomSense receiver.

Runs a real receiver subprocess (live HMAC UDP + loopback HTTP with temp
config/keys/audit log) and attacks it from loopback across surface classes:

* UDP authentication/frame-envelope attacks (unsigned, wrong key, tampered,
  malformed, oversized, duplicate keys, NaN, deep nesting, unknown/missing
  device, bad source, uppercase/auth-envelope defects, replay/old/duplicate
  timestamps)
* Valid signed empty + intrusion feed proving normal monitoring still works
* UDP junk flood concurrent with HTTP snapshot requests (availability/latency)
* Raw HTTP parser/path/method/Host attacks and header checks, plus secret scan
* Malformed config startup matrix (fail closed, clean errors, no tracebacks)
* Audit-log/secret scan (no key/peer leakage in snapshot or audit log)

Output JSON lists every attack with pass/fail and category counts. Exit 0 only
if every check holds (zero survivors).
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import replace
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from csi.esp32_receiver import encode_frame  # noqa: E402
from csi.simulator import CSIFrame, CSISimulator, Scenario  # noqa: E402

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'none'",
}


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def fetch(port: int, path: str = "/snapshot.json", host: str | None = None,
          timeout: float = 4.0) -> tuple[int, dict, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    conn.request("GET", path, headers={"Host": host or f"127.0.0.1:{port}"})
    resp = conn.getresponse()
    headers = {k: v for k, v in resp.getheaders()}
    body = resp.read()
    status = resp.status
    conn.close()
    return status, headers, body


def raw_http(port: int, request: bytes, timeout: float = 3.0) -> tuple[int, bytes]:
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        sock.sendall(request)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass  # server still answered before close
        chunks = []
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
    finally:
        sock.close()
    first = data.split(b"\r\n", 1)[0].split()
    status = int(first[1]) if len(first) >= 2 and first[1].isdigit() else 0
    return status, data


def wait_snapshot(port: int, timeout: float = 12.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            status, _, body = fetch(port, timeout=1.0)
            if status == 200:
                return json.loads(body)
        except (OSError, ValueError, http.client.HTTPException):
            time.sleep(0.15)
    raise RuntimeError("receiver HTTP did not become ready")


def _sender(udp_port: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    target = ("127.0.0.1", udp_port)

    def send(data: bytes) -> None:
        try:
            sock.sendto(data, target)
        except OSError:
            pass
    return sock, send


def _tampered_signed(signed: bytes) -> bytes:
    idx = signed.rindex(b',"auth":"')
    body = bytearray(signed[:idx])
    pos = body.find(b'"rssi":')
    if pos == -1:
        return body + b" " + signed[idx:]
    num = pos + len(b'"rssi":')
    while num < len(body) and body[num:num + 1] in (b" ", b"-"):
        num += 1
    if num < len(body) and chr(body[num]).isdigit():
        body[num] = ord("9") if body[num] != ord("9") else ord("8")
    return bytes(body) + signed[idx:]


def _envelope_defects(signed: bytes, key: str) -> list[tuple[str, bytes]]:
    idx = signed.rindex(b',"auth":"')
    body = signed[:idx]
    auth = signed[idx:]
    hex_digits = auth.split(b'"')[3].decode("ascii")
    upper = body + b',"auth":"' + hex_digits.upper().encode() + b'"}'
    short = body + b',"auth":"' + hex_digits[:-1].encode() + b'"}'
    long_tag = body + b',"auth":"' + (hex_digits + "0").encode() + b'"}'
    nonhex = body + b',"auth":"' + ("g" + hex_digits[1:]).encode() + b'"}'
    not_last = body[:-1] + b',"auth":"' + hex_digits.encode() + b'","extra":1}'
    duplicate_auth = body + b',"auth":"' + hex_digits.encode() + b'","auth":"' + hex_digits.encode() + b'"}'
    return [
        ("uppercase_auth_hex", upper),
        ("truncated_auth_tag", short),
        ("overlong_auth_tag", long_tag),
        ("nonhex_auth_tag", nonhex),
        ("auth_not_last_member", not_last),
        ("duplicate_auth_member", duplicate_auth),
    ]


def _malformed_config_checks(quick: bool) -> list[dict]:
    cases = [
        ("truncated_json", '[{"id":"CSI-01"'),
        ("empty_device_list", "[]"),
        ("duplicate_case_ids", json.dumps([
            {"id": "CSI-01", "name": "A", "room": "R"},
            {"id": "csi-01", "name": "B", "room": "R"}])),
        ("too_many_devices", json.dumps([
            {"id": f"D-{i}", "name": f"N{i}", "room": "R"} for i in range(257)])),
        ("long_device_id", json.dumps([{"id": "A" * 33, "name": "N", "room": "R"}])),
        ("control_char_label", '[{"id":"CSI-01","name":"x\\u0007y","room":"R"}]'),
        ("width_overflow_name", json.dumps([{"id": "CSI-01", "name": "A" * 49, "room": "R"}])),
        ("nan_token", '[{"id":"CSI-01","name":"A","room":"R","x":NaN}]'),
    ]
    if quick:
        cases = cases[:4]
    results = []
    with tempfile.TemporaryDirectory(prefix="pen-cfg-") as tmp:
        for name, text in cases:
            path = Path(tmp) / f"{name}.json"
            path.write_text(text, encoding="utf8")
            proc = subprocess.run(
                [sys.executable, "rooms.py", "--simulate", "--port", str(free_port()),
                 "--config", str(path)], cwd=ROOT, capture_output=True, text=True,
                encoding="utf8", errors="replace", timeout=15)
            output = proc.stdout + proc.stderr
            results.append({
                "category": "config", "name": name,
                "ok": proc.returncode != 0 and "Traceback" not in output,
                "detail": f"rc={proc.returncode}",
            })
    return results


def run(quick: bool = False) -> dict:
    started = time.time()
    checks: list[dict] = []

    def record(category: str, name: str, ok: bool, detail: str | None = None) -> None:
        item = {"category": category, "name": name, "ok": bool(ok)}
        if detail:
            item["detail"] = detail[:200]
        checks.append(item)

    key = secrets.token_urlsafe(32)
    other_key = secrets.token_urlsafe(32)
    sim = CSISimulator(seed=42)
    empty = sim.generate(Scenario.EMPTY_ROOM, duration_s=10.0, start_time=0.0)
    intrusion = sim.generate(Scenario.INTRUSION, duration_s=5.0, start_time=10.0)
    frames = [replace(f, source="esp32", device_id="CSI-01") for f in empty + intrusion]
    signed_frames = [encode_frame(f, key) for f in frames]
    unsigned = json.dumps(frames[0].to_dict(), separators=(",", ":")).encode()

    with tempfile.TemporaryDirectory(prefix="pen-live-") as tmp:
        tmp_path = Path(tmp)
        rooms_path = tmp_path / "rooms.json"
        keys_path = tmp_path / "auth-keys.json"
        audit_path = tmp_path / "audit.log"
        log_path = tmp_path / "receiver.log"
        rooms_path.write_text(json.dumps([
            {"id": "CSI-01", "name": "Office", "room": "Office"}]), encoding="utf8")
        keys_path.write_text(json.dumps({
            "CSI-01": {"key": key, "peer": "127.0.0.1"}}), encoding="utf8")
        http_port = free_port()
        udp_port = free_port()
        env = dict(os.environ, CSI_AUDIT_LOG=str(audit_path),
                   PYTHONIOENCODING="utf8")
        for env_key in list(env):
            if env_key.startswith("CSI_ALERT"):
                env.pop(env_key, None)
        log_handle = log_path.open("w", encoding="utf8")
        proc = subprocess.Popen(
            [sys.executable, "rooms.py", "--config", str(rooms_path),
             "--auth-keys", str(keys_path), "--udp-port", str(udp_port),
             "--port", str(http_port)], cwd=ROOT, env=env,
            stdout=log_handle, stderr=subprocess.STDOUT)
        try:
            baseline = wait_snapshot(http_port)
            record("http", "baseline_snapshot_200_health_finite",
                   "health" in baseline and baseline["devices"][0]["id"] == "CSI-01")
            status, headers, body = fetch(http_port)
            headers_ok = all(
                headers.get(k, "").startswith(v) for k, v in SECURITY_HEADERS.items())
            record("http", "security_headers_on_200", status == 200 and headers_ok,
                   ",".join(sorted(headers)))

            sock, send = _sender(udp_port)
            # ---- UDP invalid attack wave (before any valid frame) ----
            wrong_key = encode_frame(frames[0], other_key)
            tampered = _tampered_signed(signed_frames[0])
            duplicate_key = (b'{"rssi":-47,"rssi":-46,"timestamp":1,'
                             b'"amplitudes":[1],"phases":[0],"source":"esp32",'
                             b'"device_id":"CSI-01"}')
            nan_raw = json.dumps({
                "timestamp": 1, "amplitudes": [10.0], "phases": [0.0],
                "rssi": float("nan"), "source": "esp32", "device_id": "CSI-01"},
                allow_nan=True).encode()
            deep = b"[" * 1500 + b"]" * 1500
            unknown_device = encode_frame(replace(frames[0], device_id="CSI-99"), key)
            missing_device = json.dumps({
                "timestamp": 1, "amplitudes": [10.0], "phases": [0.0],
                "rssi": -45, "source": "esp32"}, separators=(",", ":")).encode()
            bad_source = encode_frame(replace(frames[0], source="attacker"), key)
            invalid_wire = [
                ("unsigned_frame", unsigned),
                ("wrong_key_signature", wrong_key),
                ("tampered_amplitude", tampered),
                ("malformed_json", b"{not json"),
                ("oversized_datagram", b"{" + b"x" * 17000 + b"}"),
                ("duplicate_json_key", duplicate_key),
                ("nan_token", nan_raw),
                ("deep_nesting", deep),
                ("unknown_device_id", unknown_device),
                ("missing_device_id", missing_device),
                ("invalid_source_value", bad_source),
                ("truncated_json", b'{"timestamp":1'),
            ]
            invalid_wire += _envelope_defects(signed_frames[0], key)
            for name, raw in invalid_wire:
                send(raw)
                time.sleep(0.008)
            time.sleep(1.3)
            after_invalid = fetch(http_port)[2]
            snap_invalid = json.loads(after_invalid)
            rejected_after_invalid = snap_invalid.get("rejected", 0)
            received_after_invalid = snap_invalid["devices"][0]["frames"]
            record("udp_auth", "invalid_wave_all_rejected_no_state_change",
                   rejected_after_invalid >= len(invalid_wire)
                   and received_after_invalid == 0,
                   f"rejected={rejected_after_invalid} "
                   f"expected>={len(invalid_wire)} frames={received_after_invalid}")

            # ---- Valid signed empty + intrusion feed ----
            for raw in signed_frames:
                send(raw)
                time.sleep(0.002)
            snap_valid = None
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                snap_valid = json.loads(fetch(http_port)[2])
                dev = snap_valid["devices"][0]
                if dev["frames"] >= 300 and dev["state"] == "intrusion_alert":
                    break
                time.sleep(0.15)
            dev = snap_valid["devices"][0] if snap_valid else {}
            record("valid_feed", "signed_empty_and_intrusion_detected",
                   dev.get("frames") == 300 and dev.get("state") == "intrusion_alert"
                   and dev.get("connection_state") == "connected_live",
                   f"frames={dev.get('frames')} state={dev.get('state')} "
                   f"conn={dev.get('connection_state')}")
            rejected_before_replay = snap_valid.get("rejected", 0) if snap_valid else 0

            # ---- Replay / timestamp attacks after valid session ----
            last_ts = frames[-1].timestamp
            old_frame = replace(frames[0], timestamp=max(0.0, last_ts - 1.0))
            equal_frame = replace(frames[-1], timestamp=last_ts)
            fresh_future = replace(frames[-1], timestamp=last_ts + 5.0)
            replay_wire = [
                ("replay_first_signed", signed_frames[0]),
                ("old_timestamp_signed", encode_frame(old_frame, key)),
                ("duplicate_timestamp_signed", encode_frame(equal_frame, key)),
            ]
            for _, raw in replay_wire:
                send(raw)
                time.sleep(0.02)
            time.sleep(1.2)
            snap_replay = json.loads(fetch(http_port)[2])
            record("udp_replay", "replay_old_duplicate_rejected",
                   snap_replay.get("rejected", 0) >= rejected_before_replay + len(replay_wire)
                   and snap_replay["devices"][0]["frames"] == 300,
                   f"rejected={snap_replay.get('rejected')} "
                   f"frames={snap_replay['devices'][0]['frames']}")

            # ---- Flood + concurrent HTTP latency ----
            flood_n = 200 if quick else 800
            junk = [b"{" + b"x" * (200 + (i % 20) * 50) for i in range(flood_n)]
            latencies: list[float] = []
            http_errors: list[str] = []

            def http_probe():
                for _ in range(6):
                    t0 = time.monotonic()
                    try:
                        status, _, body = fetch(http_port, timeout=4.0)
                        if status != 200:
                            http_errors.append(f"status={status}")
                        else:
                            json.loads(body)
                    except (OSError, ValueError, http.client.HTTPException) as exc:
                        http_errors.append(type(exc).__name__)
                    latencies.append(round(time.monotonic() - t0, 3))
                    time.sleep(0.03)

            probe = threading.Thread(target=http_probe)
            probe.start()
            for raw in junk:
                send(raw)
            probe.join(timeout=15)
            time.sleep(1.3)
            snap_flood = json.loads(fetch(http_port)[2])
            http_ok = not http_errors and len(latencies) == 6
            rejected_delta = snap_flood.get("rejected", 0) - snap_replay.get("rejected", 0)
            record("flood", "junk_flood_http_responsive",
                   http_ok and rejected_delta >= max(20, flood_n // 5),
                   f"sent={flood_n} rejected_delta={rejected_delta} "
                   f"http_errors={http_errors} max_latency={max(latencies or [0])}")
            # Receiver still accepts a fresh valid frame after the flood.
            send(encode_frame(fresh_future, key))
            time.sleep(0.8)
            snap_recovered = json.loads(fetch(http_port)[2])
            record("flood", "valid_frame_accepted_after_flood",
                   snap_recovered["devices"][0]["frames"] == 301,
                   f"frames={snap_recovered['devices'][0]['frames']}")
            sock.close()

            # ---- Raw HTTP parser / path / Host / method attacks ----
            port = http_port
            host = f"127.0.0.1:{port}"
            get = lambda path, host_header=host, ver="HTTP/1.1": (  # noqa: E731
                f"GET {path} {ver}\r\nHost: {host_header}\r\nConnection: close\r\n\r\n").encode()
            http_cases: list[tuple[str, bytes, set[int]]] = [
                ("http10_missing_host", b"GET /snapshot.json HTTP/1.0\r\n\r\n", {403}),
                ("http11_empty_host", get("/snapshot.json", host_header=""), {400, 403}),
                ("evil_host", get("/snapshot.json", host_header="evil.example"), {403}),
                ("host_no_port", get("/snapshot.json", host_header="127.0.0.1"), {403}),
                ("host_trailing_dot", get("/snapshot.json", host_header=f"localhost.:{port}"), {403}),
                ("host_uppercase", get("/snapshot.json", host_header=f"LOCALHOST:{port}"), {403}),
                ("host_userinfo", get("/snapshot.json", host_header=f"127.0.0.1:{port}@evil"), {403}),
                ("absolute_uri_target", b"GET http://example.invalid/snapshot.json HTTP/1.1\r\n"
                                        b"Host: " + host.encode() + b"\r\nConnection: close\r\n\r\n", {404}),
                ("query_on_snapshot", get("/snapshot.json?x=1"), {404}),
                ("fragment_on_snapshot", get("/snapshot.json#x"), {404}),
                ("semicolon_on_snapshot", get("/snapshot.json;x"), {404}),
                ("encoded_dot_snapshot", get("/snapshot%2ejson"), {404}),
                ("encoded_traversal_rooms", get("/..%2f..%2frooms.json"), {404}),
                ("dotgit_config", get("/.git/config"), {404}),
                ("dashboard_directory", get("/dashboard/"), {404}),
                ("null_byte_path", get("/snapshot.json%00"), {400, 404}),
                ("method_post", b"POST /snapshot.json HTTP/1.1\r\nHost: " + host.encode()
                 + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", {501}),
                ("method_delete", b"DELETE /snapshot.json HTTP/1.1\r\nHost: " + host.encode()
                 + b"\r\nConnection: close\r\n\r\n", {501}),
                ("method_trace", b"TRACE / HTTP/1.1\r\nHost: " + host.encode()
                 + b"\r\nConnection: close\r\n\r\n", {501}),
                ("method_propfind", b"PROPFIND /snapshot.json HTTP/1.1\r\nHost: " + host.encode()
                 + b"\r\nConnection: close\r\n\r\n", {501}),
                ("oversized_request_line", b"GET /" + b"A" * 70000 + b" HTTP/1.1\r\nHost: "
                 + host.encode() + b"\r\nConnection: close\r\n\r\n", {414}),
                ("bad_http_version", get("/snapshot.json", ver="HTTP/9.9"), {0, 400, 505}),
            ]
            for name, request, expected in http_cases:
                try:
                    status, response = raw_http(port, request)
                    ok = status in expected
                    if name == "evil_host":
                        ok = ok and b"default-src 'none'" in response
                    detail = f"status={status}"
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    ok = False
                    detail = type(exc).__name__
                record("http_raw", name, ok, detail)
            # Slow/partial request then server still serves.
            partial = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            partial.sendall(f"GET / HTTP/1.1\r\nHost: {host}".encode())
            partial.close()
            time.sleep(0.1)
            status_after_http, _, body_after_http = fetch(port)
            record("http_raw", "server_alive_after_partial_request",
                   status_after_http == 200 and json.loads(body_after_http)["devices"][0]["id"] == "CSI-01")

            # ---- Secret scan: snapshot, audit log, receiver log ----
            snapshot_text = body_after_http.decode("utf8", errors="replace")
            audit_text = audit_path.read_text(encoding="utf8") if audit_path.exists() else ""
            log_title = log_path.read_text(encoding="utf8", errors="replace")
            record("secrets", "snapshot_has_no_key_or_peer",
                   key not in snapshot_text and "peer" not in snapshot_text)
            record("secrets", "audit_log_has_start_and_no_key",
                   "receiver_start" in audit_text and key not in audit_text
                   and "rooms_sha256" in audit_text)
            record("secrets", "receiver_log_no_key",
                   key not in log_title and "Traceback" not in log_title)
            proc_alive = proc.poll() is None
            record("availability", "receiver_process_still_alive", proc_alive)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            log_handle.close()

    checks.extend(_malformed_config_checks(quick))
    categories = Counter(c["category"] for c in checks)
    passed_by_cat = Counter(c["category"] for c in checks if c["ok"])
    survivors = [c for c in checks if not c["ok"]]
    return {
        "mode": "quick" if quick else "full",
        "attacks_checks": len(checks),
        "passed": sum(1 for c in checks if c["ok"]),
        "survivors": len(survivors),
        "pass": not survivors,
        "by_category": {cat: f"{passed_by_cat[cat]}/{categories[cat]}"
                        for cat in sorted(categories)},
        "checks": checks,
        "wall_seconds": round(time.time() - started, 2),
        "limits": [
            "loopback-only attacker (no LAN/ARP/real board traffic)",
            "single receiver instance; one device CSI-01",
            "flood is localhost UDP junk, not kernel/network saturation",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RoomSense live penetration test")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args(argv)
    result = run(quick=args.quick)
    if args.out:
        args.out.write_text(json.dumps(result, indent=2), encoding="utf8")
    print(json.dumps({k: result[k] for k in (
        "mode", "attacks_checks", "passed", "survivors", "pass",
        "by_category", "wall_seconds")}, indent=2))
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
