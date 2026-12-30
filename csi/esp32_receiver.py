"""Ingestion of real ESP32 CSI frames over UDP or serial.

UNTESTED WITHOUT HARDWARE: no ESP32 was available while writing this.
The parsing/transport code is unit-tested with mock sockets/streams, and the
firmware encoder is compile- and host-tested, but the end-to-end RF path has
never run against a real device.

Frame protocol (one JSON object per UDP datagram / per serial line)
--------------------------------------------------------------------
::

    {
      "timestamp": 1234.567,          // seconds, device monotonic clock
      "amplitudes": [12.3, ...],      // per-subcarrier amplitude (>= 0)
      "phases":     [0.42, ...],      // per-subcarrier phase, radians
      "rssi": -47,                    // dBm
      "source": "esp32",              // optional; defaults to "esp32"
      "device_id": "CSI-01",          // required for multi-device routing
      "auth": "<64 lowercase hex>"    // optional HMAC-SHA256 (see csi/auth.py)
    }

Frames are validated strictly and fail closed:

* UTF-8 JSON object, at most ``MAX_FRAME_BYTES`` bytes, no duplicate keys,
  no ``NaN``/``Infinity`` constants, bounded nesting (no RecursionError leak).
* ``timestamp``/``rssi`` must be JSON numbers (not strings or booleans);
  ``amplitudes``/``phases`` must be equal-length JSON number arrays of
  1..``MAX_SUBCARRIERS`` elements.
* Values are finite and bounded so float64 DSP math cannot overflow to
  inf/NaN (see ``csi.simulator`` constants).
* When per-device keys are supplied, the trailing ``auth`` member must be a
  valid HMAC-SHA256 over the unsigned frame bytes; ``require_auth`` rejects
  unauthenticated or keyless devices.  An optional pinned peer IP in the key
  file is enforced by ``RoomMonitor``.

No hardware is required to import this module: ``pyserial`` is only needed
if you open a real serial port by name, and it is imported lazily.
"""

from __future__ import annotations

import json
import logging
import socket
from typing import BinaryIO, Iterable, Iterator, Mapping

from .auth import (AuthConfigError, DeviceAuth, _key_lookup, coerce_auth_key,
                   sign_frame, verify_frame)
from .simulator import CSIFrame

DEFAULT_UDP_PORT = 5500
MAX_DATAGRAM_BYTES = 65535          # protocol maximum kept for callers
MAX_FRAME_BYTES = 16384             # accepted JSON frame size (UDP or serial)
RECV_BUFFER_BYTES = MAX_FRAME_BYTES + 1


class FrameParseError(ValueError):
    """A datagram/line was not a valid CSI frame."""


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON constant: {token}")


def parse_frame(
    data: bytes | str | dict,
    source: str = "esp32",
    *,
    auth_keys: Mapping[str, bytes | str | DeviceAuth] | None = None,
    require_auth: bool = False,
) -> CSIFrame:
    """Parse, bound, and optionally authenticate one JSON CSI frame."""
    raw: bytes | None = None
    if isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_FRAME_BYTES:
            raise FrameParseError(f"frame exceeds {MAX_FRAME_BYTES} bytes")
        raw = bytes(data).strip()
        if not raw:
            raise FrameParseError("empty frame")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FrameParseError(f"frame is not UTF-8: {exc}") from exc
        try:
            parsed = json.loads(text, object_pairs_hook=_no_duplicates,
                                parse_constant=_reject_constant)
        except (ValueError, RecursionError) as exc:
            raise FrameParseError(f"frame is not valid JSON: {exc}") from exc
    elif isinstance(data, str):
        if len(data) > MAX_FRAME_BYTES:  # UTF-8 bytes >= code points
            raise FrameParseError(f"frame exceeds {MAX_FRAME_BYTES} bytes")
        try:
            raw = data.encode("utf-8").strip()
        except UnicodeEncodeError as exc:
            raise FrameParseError(f"frame is not valid UTF-8 text: {exc}") from exc
        if len(raw) > MAX_FRAME_BYTES:
            raise FrameParseError(f"frame exceeds {MAX_FRAME_BYTES} bytes")
        if not raw:
            raise FrameParseError("empty frame")
        try:
            parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates,
                                parse_constant=_reject_constant)
        except (ValueError, RecursionError, UnicodeDecodeError) as exc:
            raise FrameParseError(f"frame is not valid JSON: {exc}") from exc
    elif isinstance(data, dict):
        parsed = data
    else:
        raise FrameParseError(f"frame must be bytes, str or dict, got {type(data).__name__}")

    if not isinstance(parsed, dict):
        raise FrameParseError(f"frame must be a JSON object, got {type(parsed).__name__}")
    missing = [k for k in ("timestamp", "amplitudes", "phases", "rssi") if k not in parsed]
    if missing:
        raise FrameParseError(f"frame missing field(s): {', '.join(missing)}")
    origin = parsed.get("source", source)
    if not isinstance(origin, str) or origin not in ("esp32", "simulated"):
        raise FrameParseError("expected source esp32 or simulated")

    device_id = parsed.get("device_id")
    if device_id is not None and not isinstance(device_id, str):
        raise FrameParseError("device_id must be a string")
    if auth_keys and device_id is None:
        # Keyed deployments route by DEVICE_ID; a missing ID must never bypass
        # the key lookup and look like a valid (unauthenticated) frame.
        raise FrameParseError("device_id is required when authentication keys are configured")
    try:
        key = _key_lookup(auth_keys, device_id)
    except AuthConfigError as exc:
        raise FrameParseError(f"invalid auth-key configuration: {exc}") from exc
    if key is not None:
        if raw is None:
            raise FrameParseError("authenticated frames must be bytes or str, not dict")
        try:
            verify_frame(raw, key)
        except ValueError as exc:
            raise FrameParseError(f"frame authentication failed: {exc}") from exc
    elif require_auth:
        raise FrameParseError(
            f"authentication required for device {device_id!r}" if device_id
            else "authentication required and frame has no device_id")

    try:
        return CSIFrame.from_dict(parsed, source=origin)
    except (TypeError, ValueError, OverflowError) as exc:
        raise FrameParseError(f"invalid frame fields: {exc}") from exc


def encode_frame(frame: CSIFrame, auth_key: bytes | str | DeviceAuth | None = None) -> bytes:
    """Serialise a frame to the wire protocol, optionally HMAC-signing it."""
    raw = json.dumps(frame.to_dict(), allow_nan=False, separators=(",", ":")).encode("utf-8")
    if auth_key is not None:
        raw = sign_frame(raw, coerce_auth_key(auth_key))
    return raw


class UDPReceiver:
    """Receives CSI frames as UDP datagrams (one JSON object each).

    Pass ``sock`` to inject a mock/fake socket in tests; otherwise a real
    UDP socket is bound to ``(host, port)``.
    """

    def __init__(
        self,
        host: str = "0.0.0.0",  # nosec B104 - UDP listener must accept LAN board frames
        port: int = DEFAULT_UDP_PORT,
        sock: socket.socket | None = None,
        *,
        auth_keys: Mapping[str, bytes | str | DeviceAuth] | None = None,
        require_auth: bool = False,
    ) -> None:
        if sock is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                # Burst tolerance: default buffers drop datagrams when a
                # board (or pen test) sends frames back-to-back.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            except OSError:
                pass
            try:
                sock.bind((host, port))
            except OSError:
                sock.close()
                raise
        self._sock = sock
        self.host, self.port = host, port
        self._auth_keys = dict(auth_keys) if auth_keys else None
        self._require_auth = bool(require_auth)

    @property
    def address(self) -> tuple[str, int]:
        return self._sock.getsockname()

    def recv_one(self, timeout_s: float | None = None) -> CSIFrame:
        """Block for one authenticated/valid frame; raises socket.timeout on timeout."""
        return self.recv_with_peer(timeout_s)[0]

    def recv_with_peer(self, timeout_s: float | None = None) -> tuple[CSIFrame, str]:
        """Return the sending address separately from self-reported metadata."""
        self._sock.settimeout(timeout_s)
        data, addr = self._sock.recvfrom(RECV_BUFFER_BYTES)
        frame = parse_frame(data, auth_keys=self._auth_keys,
                            require_auth=self._require_auth)
        return frame, addr[0] if addr else ""

    def frames(self, timeout_s: float | None = None) -> Iterator[CSIFrame]:
        """Yield frames forever (or until the socket errors/times out)."""
        while True:
            yield self.recv_one(timeout_s=timeout_s)

    def monitoring_frames(self) -> Iterator[CSIFrame]:
        """Stay on the first stream format. A format change needs recalibration."""
        expected = None
        skipped = 0
        while True:
            try:
                frame, peer = self.recv_with_peer()
                signature = (frame.source, frame.n_subcarriers, frame.device_id, peer)
                if expected is None:
                    expected = signature
                elif signature != expected:
                    raise FrameParseError(f"expected {expected}, got {signature}")
            except FrameParseError as exc:
                skipped += 1
                # Invalid datagrams are cheap to send; do not let warning I/O
                # amplify a junk flood into unbounded logging.
                if skipped <= 5 or skipped % 100 == 0:
                    logging.warning("Skipping incompatible CSI frame (%d so far): %s",
                                    skipped, exc)
                continue
            yield frame

    def close(self) -> None:
        self._sock.close()

    def __enter__(self) -> "UDPReceiver":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class SerialReceiver:
    """Receives CSI frames as newline-delimited JSON over serial.

    Pass ``stream`` (any binary file-like object, or an iterable of
    bytes/str lines) to inject a mock in tests.  With ``port`` instead, a
    real serial port is opened via pyserial (``pip install pyserial``), imported
    lazily so this module works without it.  Reads are bounded to
    ``MAX_FRAME_BYTES + 1`` so an unterminated line cannot exhaust memory.
    """

    def __init__(
        self,
        port: str | None = None,
        baudrate: int = 115200,
        stream: BinaryIO | Iterable[bytes | str] | None = None,
        *,
        auth_keys: Mapping[str, bytes | str | DeviceAuth] | None = None,
        require_auth: bool = False,
    ) -> None:
        if stream is None:
            if port is None:
                raise ValueError("SerialReceiver needs either port= or stream=")
            try:
                import serial  # pyserial, optional dependency
            except ImportError as exc:
                raise ImportError(
                    "pyserial is required for real serial ports: pip install pyserial"
                ) from exc
            stream = serial.Serial(port, baudrate, timeout=1.0)
        self._stream = stream if callable(getattr(stream, "readline", None)) else iter(stream)
        self._auth_keys = dict(auth_keys) if auth_keys else None
        self._require_auth = bool(require_auth)

    def _raw_lines(self) -> Iterator[bytes | str]:
        readline = getattr(self._stream, "readline", None)
        if callable(readline):
            while True:
                line = readline(RECV_BUFFER_BYTES)
                if not line:
                    return
                yield line
        else:
            for line in self._stream:  # type: ignore[union-attr]
                yield line

    def frames(self, *, skip_invalid: bool = False) -> Iterator[CSIFrame]:
        """Yield frames, skipping blank lines.

        With ``skip_invalid=False`` (default) a bad line raises
        ``FrameParseError``.  ``skip_invalid=True`` (and
        :meth:`monitoring_frames`) logs a rate-limited warning and continues,
        which is what a long-running serial monitor should use.
        """
        skipped = 0
        for line in self._raw_lines():
            if isinstance(line, (bytes, str)) and not line.strip():
                continue
            try:
                yield parse_frame(line, auth_keys=self._auth_keys,
                                  require_auth=self._require_auth)
            except FrameParseError as exc:
                if not skip_invalid:
                    raise
                skipped += 1
                if skipped <= 5 or skipped % 100 == 0:
                    logging.warning("Skipping invalid serial CSI line (%d so far): %s",
                                    skipped, exc)

    def monitoring_frames(self) -> Iterator[CSIFrame]:
        """Yield valid serial frames, skipping malformed/oversized lines."""
        return self.frames(skip_invalid=True)

    def recv_one(self) -> CSIFrame:
        return next(self.frames())

    def close(self) -> None:
        close = getattr(self._stream, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> "SerialReceiver":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
