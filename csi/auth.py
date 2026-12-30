"""Frame authentication for the UDP/serial trust boundary.

UDP source addresses are not authenticated by the network, so a LAN peer can
spoof a configured ``DEVICE_ID``.  When an authentication key is configured
for a device, every frame must carry an HMAC-SHA256 tag produced over the
canonical frame bytes.  The tag is transported as the final JSON member::

    {"device_id":"CSI-01",...,"rssi":-47,"source":"esp32","auth":"<64 hex>"}

The signed bytes are exactly the JSON bytes before ``,"auth":"..."}`` with the
closing ``}`` restored (the unsigned frame).  Requiring the member to be last
lets the receiver authenticate the raw datagram without re-serialising numbers,
so ESP32 and Python encoders cannot disagree on float formatting.

Keys are high-entropy secrets.  They are stored in a local, gitignored JSON
file (``auth-keys.json`` by default) and never logged.  An optional ``peer``
address pins the expected source IP, preventing a replay from another host
from claiming a sensor before its real board connects.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from .simulator import DEVICE_ID

DEFAULT_AUTH_KEYS_FILENAME = "auth-keys.json"
AUTH_KEYS_ENV = "CSI_FRAME_AUTH_KEYS_FILE"

MAX_AUTH_CONFIG_BYTES = 64 * 1024
MIN_KEY_BYTES = 16
MAX_KEY_BYTES = 256
AUTH_HEX_LEN = 64
_AUTH_SUFFIX = re.compile(rb',"auth":"([0-9a-f]{64})"\}$')
_PLACEHOLDER_MARKERS = ("REPLACE", "CHANGE_ME", "CHANGEME", "YOUR_KEY", "EXAMPLE")


class AuthConfigError(ValueError):
    """The local frame-auth key file is missing, unsafe, or malformed."""


@dataclass(frozen=True)
class DeviceAuth:
    """Authentication material for one DEVICE_ID (key hidden from repr)."""

    key: bytes = field(repr=False)
    peer: str | None = None


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key: {key!r}")
        result[key] = value
    return result


def _reject_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON constant: {token}")


def _validate_key(value: object) -> bytes:
    if not isinstance(value, str):
        raise AuthConfigError("auth key must be a string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise AuthConfigError("auth key must not contain control characters")
    key = value.encode("utf-8")
    if not MIN_KEY_BYTES <= len(key) <= MAX_KEY_BYTES:
        raise AuthConfigError(
            f"auth key must be {MIN_KEY_BYTES}..{MAX_KEY_BYTES} bytes")
    upper = value.upper()
    if any(marker in upper for marker in _PLACEHOLDER_MARKERS):
        raise AuthConfigError("auth key still contains an example placeholder")
    return key


def load_auth_keys(path: str | Path) -> dict[str, DeviceAuth]:
    """Load and validate per-device keys and optional pinned peer IPs."""
    path = Path(path)
    try:
        stat = path.stat()
    except OSError as exc:
        raise AuthConfigError(f"cannot read auth key file {path.name}: {exc.strerror or exc}") from exc
    if not path.is_file():
        raise AuthConfigError("auth key path must be a regular file")
    if stat.st_size > MAX_AUTH_CONFIG_BYTES:
        raise AuthConfigError(
            f"auth key file exceeds {MAX_AUTH_CONFIG_BYTES} bytes")
    try:
        raw = path.read_bytes().decode("utf-8")
        data = json.loads(raw, object_pairs_hook=_no_duplicates,
                          parse_constant=_reject_constant)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise AuthConfigError(f"invalid auth key file: {exc}") from exc
    if not isinstance(data, dict) or not data:
        raise AuthConfigError("auth key file must be a non-empty JSON object")
    if len(data) > 1024:
        raise AuthConfigError("auth key file has too many entries")
    result: dict[str, DeviceAuth] = {}
    for device_id, entry in data.items():
        if not isinstance(device_id, str) or not DEVICE_ID.fullmatch(device_id):
            raise AuthConfigError(f"invalid device ID in auth key file: {device_id!r}")
        peer: str | None = None
        if isinstance(entry, str):
            key = _validate_key(entry)
        elif isinstance(entry, dict):
            unknown = set(entry) - {"key", "peer"}
            if unknown:
                raise AuthConfigError(
                    f"unknown auth key field(s) for {device_id}: {sorted(unknown)}")
            if "key" not in entry:
                raise AuthConfigError(f"missing key for {device_id}")
            key = _validate_key(entry["key"])
            if "peer" in entry:
                if not isinstance(entry["peer"], str):
                    raise AuthConfigError(f"peer for {device_id} must be a string")
                try:
                    # The receiver's UDP socket is AF_INET; an IPv6 pin could
                    # never match and would silently reject the real board.
                    peer = str(ipaddress.IPv4Address(entry["peer"].strip()))
                except ValueError as exc:
                    raise AuthConfigError(
                        f"invalid IPv4 peer address for {device_id}: {entry['peer']!r}") from exc
        else:
            raise AuthConfigError(
                f"entry for {device_id} must be a key string or object")
        result[device_id] = DeviceAuth(key=key, peer=peer)
    return result


def resolve_auth_config(
    explicit_path: str | Path | None,
    allow_unauthenticated: bool,
    root: str | Path,
) -> tuple[dict[str, DeviceAuth] | None, bool]:
    """Resolve the live-UDP auth mode, failing closed unless explicitly opened.

    Order: ``--auth-keys``, ``$CSI_FRAME_AUTH_KEYS_FILE``, then
    ``<root>/auth-keys.json`` if it exists.  With no key file, live mode is
    refused unless ``allow_unauthenticated`` is set explicitly.
    """
    env_path = os.environ.get(AUTH_KEYS_ENV, "").strip()
    if len(env_path) > 4096:
        raise AuthConfigError(f"{AUTH_KEYS_ENV} path is too long")
    path: Path | None
    if explicit_path is not None:
        path = Path(explicit_path)
    elif env_path:
        path = Path(env_path)
    else:
        candidate = Path(root) / DEFAULT_AUTH_KEYS_FILENAME
        path = candidate if candidate.exists() else None
    if path is None:
        if allow_unauthenticated:
            return None, False
        raise AuthConfigError(
            "UDP frame authentication is required in live mode: pass --auth-keys "
            f"FILE (or set {AUTH_KEYS_ENV}, or create {DEFAULT_AUTH_KEYS_FILENAME}); "
            "for a trusted lab LAN only, pass --allow-unauthenticated-udp")
    config = load_auth_keys(path)
    return config, not allow_unauthenticated


def coerce_auth_key(entry: bytes | str | DeviceAuth) -> bytes:
    if isinstance(entry, DeviceAuth):
        return entry.key
    if isinstance(entry, str):
        return _validate_key(entry)
    if isinstance(entry, (bytes, bytearray)):
        key = bytes(entry)
        if not MIN_KEY_BYTES <= len(key) <= MAX_KEY_BYTES:
            raise AuthConfigError(
                f"auth key must be {MIN_KEY_BYTES}..{MAX_KEY_BYTES} bytes")
        return key
    raise AuthConfigError("unsupported auth key type")


def _key_lookup(auth_keys: Mapping[str, bytes | str | DeviceAuth] | None,
                device_id: str | None) -> bytes | None:
    if not auth_keys or device_id is None:
        return None
    entry = auth_keys.get(device_id)
    if entry is None:
        return None
    return coerce_auth_key(entry)


def sign_frame(raw_unsigned: bytes, key: bytes) -> bytes:
    """Append an HMAC tag to a complete unsigned JSON frame (ending in ``}``)."""
    if not raw_unsigned.endswith(b"}"):
        raise ValueError("unsigned frame must end with '}'")
    if b'"auth"' in raw_unsigned:
        raise ValueError("unsigned frame already contains an auth member")
    tag = hmac.new(key, raw_unsigned, hashlib.sha256).hexdigest().encode("ascii")
    return raw_unsigned[:-1] + b',"auth":"' + tag + b'"}'
    # Note: signed bytes are raw_unsigned exactly: raw_without_tag + b"}".


def verify_frame(raw: bytes, key: bytes) -> tuple[bytes, bytes]:
    """Verify the trailing HMAC member; return (auth_tag_hex, unsigned_bytes)."""
    match = _AUTH_SUFFIX.search(raw)
    if match is None:
        raise ValueError("missing or malformed auth member")
    unsigned = raw[:match.start()] + b"}"
    expected = hmac.new(key, unsigned, hashlib.sha256).hexdigest().encode("ascii")
    if not hmac.compare_digest(match.group(1), expected):
        raise ValueError("bad frame authentication tag")
    return match.group(1), unsigned
