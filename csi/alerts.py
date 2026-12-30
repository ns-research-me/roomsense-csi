"""Optional alert notifications (Telegram / email) for detector events.

Disabled by default: with no configuration, :class:`AlertNotifier` sends
nothing and the rest of the system behaves exactly as before. Configure via
environment variables (see ``.env.example``) or a JSON file named by
``CSI_ALERT_CONFIG`` (see ``alerts.example.json``). Secrets belong in the
environment or in a local, gitignored config file -- never in the repo.

Security properties
-------------------
* Configuration is parsed fail-closed: missing/malformed/oversized files,
  wrong types, unknown fields, negative/NaN cooldowns, and invalid states
  raise :class:`AlertConfigError` instead of crashing the receiver or
  silently bypassing the cooldown.  Callers disable alerting on that error.
* SMTP STARTTLS uses ``ssl.create_default_context()`` (certificate and
  hostname verification enabled).  Credentials are never sent without
  STARTTLS.
* Secrets are hidden from ``repr(config)`` and redacted from delivery-error
  logs.
* Alert text built from room/sensor names is single-line sanitized and
  length-capped; SMTP headers and Telegram plain text cannot be injected.
* Background dispatch uses one bounded queue and one worker thread, so an
  unresponsive Telegram/SMTP endpoint or a burst of events cannot create
  unbounded threads or block the receiver loop.

Honesty: the message text carries the data source. An alert raised on
simulated frames is labeled ``[SIMULATED]`` so a test run can never be
mistaken for a real intrusion.
"""
from __future__ import annotations

import json
import math
import os
import re
import smtplib
import ssl
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path
from typing import Callable, Mapping

DEFAULT_ALERT_STATES = ("intrusion_alert", "device_anomaly")
DEFAULT_COOLDOWN_SECONDS = 300.0
MAX_CONFIG_FILE_BYTES = 64 * 1024
MAX_COOLDOWN_SECONDS = 24 * 60 * 60.0
MAX_ALERT_QUEUE = 16
MAX_TRACKED_KEYS = 1024
MAX_CONFIG_PATH_CHARS = 4096
MIN_REDACT_CHARS = 3

# Every state RoomMonitor can emit (detection states + connection states).
ALLOWED_ALERT_STATES = frozenset({
    "waiting", "calibrating", "warming_up", "empty", "presence_still",
    "movement", "intrusion_alert", "device_anomaly", "offline",
    "not_connected", "connecting", "connected_live", "degraded", "disconnected",
    # receiver self-monitoring warnings (optional; not in DEFAULT_ALERT_STATES)
    "self_monitor",
})

_TOKEN_RE = re.compile(r"^[A-Za-z0-9:_-]{1,256}$")
_CHAT_ID_RE = re.compile(r"^[A-Za-z0-9_@-]{1,64}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.:_\[\]-]{1,253}$")
_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$")

Sender = Callable[[str, str], None]  # (subject, body) -> None; raises on failure


class AlertConfigError(ValueError):
    """Alert configuration is missing, malformed, or unsafe; alerts stay off."""


def _single_line(value: object, name: str, max_len: int, *, allow_empty: bool = True,
                 pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str):
        raise AlertConfigError(f"{name} must be a string")
    if len(value) > max_len:
        raise AlertConfigError(f"{name} exceeds {max_len} characters")
    if not allow_empty and not value:
        raise AlertConfigError(f"{name} must not be empty")
    if any(not ch.isprintable() for ch in value):
        raise AlertConfigError(f"{name} must not contain control characters")
    if pattern is not None and value and not pattern.fullmatch(value):
        raise AlertConfigError(f"{name} contains unsupported characters")
    return value


def _validate_email(value: object, name: str) -> str:
    value = _single_line(value, name, 254)
    if value and not _EMAIL_RE.fullmatch(value):
        raise AlertConfigError(f"{name} is not a plain email address")
    return value


def _split_recipients(value: str) -> tuple[str, ...]:
    if not value:
        return ()
    parts = [part.strip() for part in value.split(",")]
    if len(parts) > 50:
        raise AlertConfigError("smtp_to lists more than 50 recipients")
    if any(not part for part in parts):
        raise AlertConfigError("smtp_to contains an empty recipient")
    return tuple(_validate_email(part, "smtp_to") for part in parts)


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key: {key!r}")
        result[key] = value
    return result


def _reject_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON constant: {token}")


def _read_config_file(path: Path, known: set[str]) -> dict:
    try:
        stat = path.stat()
    except OSError as exc:
        raise AlertConfigError(
            f"cannot read CSI_ALERT_CONFIG {path.name}: {exc.strerror or exc}") from exc
    if not path.is_file():
        raise AlertConfigError("CSI_ALERT_CONFIG must be a regular file")
    if stat.st_size > MAX_CONFIG_FILE_BYTES:
        raise AlertConfigError(
            f"CSI_ALERT_CONFIG exceeds {MAX_CONFIG_FILE_BYTES} bytes")
    try:
        data = json.loads(path.read_bytes().decode("utf-8"),
                           object_pairs_hook=_no_duplicates,
                           parse_constant=_reject_constant)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise AlertConfigError(f"invalid CSI_ALERT_CONFIG JSON: {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise AlertConfigError("CSI_ALERT_CONFIG must contain a JSON object")
    unknown = sorted(set(data) - known)
    if unknown:
        raise AlertConfigError(f"unknown CSI_ALERT_CONFIG field(s): {', '.join(unknown)}")
    return data


def _parse_bool(raw: str) -> bool:
    lowered = raw.strip().lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off"):
        return False
    raise AlertConfigError("smtp_starttls must be a boolean")


def _parse_int(raw: str, name: str) -> int:
    if len(raw) > 12:
        raise AlertConfigError(f"{name} is not a valid integer")
    try:
        return int(raw, 10)
    except ValueError as exc:
        raise AlertConfigError(f"{name} is not a valid integer") from exc


def _parse_float(raw: str, name: str) -> float:
    if len(raw) > 32:
        raise AlertConfigError(f"{name} is not a valid number")
    try:
        value = float(raw)
    except ValueError as exc:
        raise AlertConfigError(f"{name} is not a valid number") from exc
    if not math.isfinite(value):
        raise AlertConfigError(f"{name} must be finite")
    return value


@dataclass(frozen=True)
class AlertConfig:
    telegram_bot_token: str = field(default="", repr=False)
    telegram_chat_id: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = field(default="", repr=False)
    smtp_password: str = field(default="", repr=False)
    smtp_from: str = ""
    smtp_to: str = ""  # comma-separated recipients
    smtp_starttls: bool = True
    cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS
    states: tuple[str, ...] = DEFAULT_ALERT_STATES

    def __post_init__(self) -> None:
        _single_line(self.telegram_bot_token, "telegram_bot_token", 256,
                     pattern=_TOKEN_RE)
        _single_line(self.telegram_chat_id, "telegram_chat_id", 64,
                     pattern=_CHAT_ID_RE)
        _single_line(self.smtp_host, "smtp_host", 253, pattern=_HOST_RE)
        if isinstance(self.smtp_port, bool) or not isinstance(self.smtp_port, int):
            raise AlertConfigError("smtp_port must be an integer")
        if not 1 <= self.smtp_port <= 65535:
            raise AlertConfigError("smtp_port must be in 1..65535")
        _single_line(self.smtp_username, "smtp_username", 256)
        _single_line(self.smtp_password, "smtp_password", 1024)
        _validate_email(self.smtp_from, "smtp_from")
        _split_recipients(_single_line(self.smtp_to, "smtp_to", 4096))
        if not isinstance(self.smtp_starttls, bool):
            raise AlertConfigError("smtp_starttls must be a boolean")
        if isinstance(self.cooldown_seconds, bool) or not isinstance(self.cooldown_seconds, (int, float)):
            raise AlertConfigError("cooldown_seconds must be a number")
        cooldown = float(self.cooldown_seconds)
        if not math.isfinite(cooldown) or not 0.0 <= cooldown <= MAX_COOLDOWN_SECONDS:
            raise AlertConfigError(
                f"cooldown_seconds must be finite and in 0..{MAX_COOLDOWN_SECONDS:g}")
        object.__setattr__(self, "cooldown_seconds", cooldown)
        if isinstance(self.states, str) or not isinstance(self.states, (list, tuple)):
            raise AlertConfigError("states must be a list of state names")
        states: list[str] = []
        for state in self.states:
            if not isinstance(state, str) or state not in ALLOWED_ALERT_STATES:
                raise AlertConfigError(f"unsupported alert state: {state!r}")
            if state not in states:
                states.append(state)
        if len(states) > 32:
            raise AlertConfigError("too many alert states")
        object.__setattr__(self, "states", tuple(states))

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_chat_id)

    @property
    def email_enabled(self) -> bool:
        return bool(self.smtp_host and self.smtp_from and self.smtp_to)

    @property
    def enabled(self) -> bool:
        return self.telegram_enabled or self.email_enabled

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AlertConfig":
        env = os.environ if env is None else env
        known = {f for f in cls.__dataclass_fields__}
        values: dict = {}
        raw_path = env.get("CSI_ALERT_CONFIG", "")
        if not isinstance(raw_path, str):
            raise AlertConfigError("CSI_ALERT_CONFIG must be a string")
        config_path = raw_path.strip()
        if config_path:
            if len(config_path) > MAX_CONFIG_PATH_CHARS:
                raise AlertConfigError("CSI_ALERT_CONFIG path is too long")
            values.update(_read_config_file(Path(config_path), known))
        # Environment variable NAMES only here (B105 false positive on keys).
        env_map = {  # nosec B105
            "CSI_ALERT_TELEGRAM_BOT_TOKEN": "telegram_bot_token",
            "CSI_ALERT_TELEGRAM_CHAT_ID": "telegram_chat_id",
            "CSI_ALERT_SMTP_HOST": "smtp_host",
            "CSI_ALERT_SMTP_PORT": "smtp_port",
            "CSI_ALERT_SMTP_USERNAME": "smtp_username",
            "CSI_ALERT_SMTP_PASSWORD": "smtp_password",
            "CSI_ALERT_SMTP_FROM": "smtp_from",
            "CSI_ALERT_SMTP_TO": "smtp_to",
            "CSI_ALERT_SMTP_STARTTLS": "smtp_starttls",
            "CSI_ALERT_COOLDOWN_SECONDS": "cooldown_seconds",
            "CSI_ALERT_STATES": "states",
        }
        env_values: dict[str, str] = {}
        for env_name, field_name in env_map.items():
            raw = env.get(env_name, "")
            if not isinstance(raw, str):
                raise AlertConfigError(f"{env_name} must be a string")
            if raw.strip():
                if len(raw) > 8192:
                    raise AlertConfigError(f"{env_name} is too long")
                env_values[field_name] = raw.strip()
        # Environment wins over the file, so secrets can stay out of files.
        values.update(env_values)
        if "smtp_port" in env_values:
            values["smtp_port"] = _parse_int(env_values["smtp_port"], "smtp_port")
        if "cooldown_seconds" in env_values:
            values["cooldown_seconds"] = _parse_float(
                env_values["cooldown_seconds"], "cooldown_seconds")
        if "smtp_starttls" in env_values:
            values["smtp_starttls"] = _parse_bool(env_values["smtp_starttls"])
        if "states" in env_values:
            raw_states = env_values["states"]
            if len(raw_states) > 2048:
                raise AlertConfigError("CSI_ALERT_STATES is too long")
            parts = [s.strip() for s in raw_states.split(",")]
            if any(not s for s in parts):
                raise AlertConfigError("CSI_ALERT_STATES contains an empty state")
            values["states"] = parts
        return cls(**values)


def _redact(text: str, config: AlertConfig) -> str:
    """Remove configured secrets and control characters from error text."""
    secrets = [config.telegram_bot_token, config.smtp_password,
               urllib.parse.quote(config.telegram_bot_token, safe=":"),
               urllib.parse.quote(config.smtp_password, safe="")]
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    # Very short configured values (single-char test fixtures) would otherwise
    # mangle ordinary error words; real secrets are much longer.
    for secret in sorted({s for s in secrets if len(s) >= MIN_REDACT_CHARS},
                         key=len, reverse=True):
        cleaned = cleaned.replace(secret, "***")
    cleaned = " ".join(cleaned.split())
    return cleaned[:240]


def _clean_line(value: object, max_len: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in value)
    return " ".join(cleaned.split())[:max_len]


def _tls_context() -> ssl.SSLContext:
    """Verifying TLS context; optionally adds an operator-supplied CA bundle.

    ``SSL_CERT_FILE`` is the standard OpenSSL/requests override (also used by
    local fake-endpoint tests and private CAs).  It only ADDS a trust anchor
    from the local environment; hostname and certificate verification remain
    enabled.  A bad path raises at send time (delivery fails closed/redacted).
    """
    context = ssl.create_default_context()
    ca_file = os.environ.get("SSL_CERT_FILE", "").strip()
    if ca_file:
        context.load_verify_locations(cafile=ca_file)
    return context


def _telegram_sender(config: AlertConfig) -> Sender:
    def send(subject: str, body: str) -> None:
        payload = json.dumps({
            "chat_id": config.telegram_chat_id,
            "text": f"{subject}\n\n{body}",
        }).encode("utf8")
        token = urllib.parse.quote(config.telegram_bot_token, safe=":")
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        context = _tls_context()
        # URL is a fixed HTTPS endpoint; token charset is validated (no URL
        # delimiters) and percent-quoted, so no file:/custom scheme is reachable.
        with urllib.request.urlopen(request, timeout=10, context=context) as response:  # nosec B310
            response.read(65536)
    return send


def _email_sender(config: AlertConfig) -> Sender:
    def send(subject: str, body: str) -> None:
        message = EmailMessage()
        message["Subject"] = _clean_line(subject, 200)
        message["From"] = config.smtp_from
        message["To"] = config.smtp_to
        message.set_content(body)
        if config.smtp_username and not config.smtp_starttls:
            raise AlertConfigError(
                "refusing to send SMTP credentials without STARTTLS")
        context = _tls_context()
        with smtplib.SMTP(config.smtp_host, config.smtp_port, timeout=15) as smtp:
            if config.smtp_starttls:
                smtp.starttls(context=context)
            if config.smtp_username:
                smtp.login(config.smtp_username, config.smtp_password)
            smtp.send_message(message)
    return send


@dataclass
class AlertNotifier:
    """Rate-limited alert dispatcher. No config -> no notifications.

    Cooldown is per (device, state): a sensor stuck in ``intrusion_alert``
    re-notifies at most once per ``cooldown_seconds``, while a different
    room or a different alert state notifies immediately.  Background
    delivery is queued to one daemon worker with a bounded queue.
    """

    config: AlertConfig = field(default_factory=AlertConfig)
    senders: list[Sender] | None = None  # injectable for tests
    background: bool = True  # send off-thread so monitoring never blocks
    _last_sent: dict[tuple[str, str], float] = field(default_factory=dict, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    # Bounded priority buffer: (priority, seq, subject, body); priority 0 is
    # intrusion_alert so a flood of lower-severity alerts cannot evict or block
    # a real intrusion notification. Protected by _lock/_wake.
    _pending: list[tuple[int, int, str, str]] = field(default_factory=list,
                                                      init=False, repr=False)
    _seq: int = field(default=0, init=False, repr=False)
    _wake: threading.Condition | None = field(default=None, init=False, repr=False)
    _worker: threading.Thread | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.senders is None:
            self.senders = []
            if self.config.telegram_enabled:
                self.senders.append(_telegram_sender(self.config))
            if self.config.email_enabled:
                self.senders.append(_email_sender(self.config))
        if self.background and self.senders:
            self._wake = threading.Condition(self._lock)
            self._worker = threading.Thread(
                target=self._worker_loop, name="roomsense-alert",
                daemon=True)
            self._worker.start()

    @property
    def enabled(self) -> bool:
        return bool(self.senders)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AlertNotifier":
        return cls(AlertConfig.from_env(env))

    def channels(self) -> list[str]:
        names = []
        if self.config.telegram_enabled:
            names.append("telegram")
        if self.config.email_enabled:
            names.append("email")
        return names

    def notify(self, state: str, *, device_id: str = "", device_name: str = "",
               room: str = "", source: str = "simulated",
               score: float | None = None, message: str = "",
               now: float | None = None) -> bool:
        """Queue or send an alert for ``state`` if configured and outside cooldown.

        Returns True when a notification was dispatched (or queued).
        """
        if not self.enabled or not isinstance(state, str):
            return False
        if state not in ALLOWED_ALERT_STATES or state not in self.config.states:
            return False
        now_value = time.monotonic() if now is None else float(now)
        if not math.isfinite(now_value):
            return False
        room_text = _clean_line(room, 64)
        name_text = _clean_line(device_name, 64)
        id_text = _clean_line(device_id, 32)
        source_text = source if source in ("simulated", "esp32") else "unknown"
        key = (id_text or name_text or room_text or "default", state)
        label = "[SIMULATED] " if source_text == "simulated" else ""
        where = " / ".join(p for p in (room_text, name_text, id_text) if p)
        subject = (f"{label}CSI alert: {state}" +
                   (f" in {room_text}" if room_text else ""))
        lines = [
            f"{label}RoomSense CSI alert",
            f"State: {state}",
        ]
        if where:
            lines.append(f"Sensor: {where}")
        if score is not None:
            try:
                score_value = float(score)
            except (TypeError, ValueError):
                score_value = float("nan")
            if math.isfinite(score_value):
                lines.append(f"Anomaly score: {score_value:.2f}")
        lines.append(f"Data source: {source_text}")
        if source_text == "simulated":
            lines.append("This alert came from simulated data, not a real room.")
        if message:
            try:
                text = _clean_line(str(message), 512)
            except Exception:
                text = ""
            if text:
                lines.append(text)
        body = "\n".join(lines)
        with self._lock:
            last = self._last_sent.get(key)
            if last is not None and 0.0 <= now_value - last < self.config.cooldown_seconds:
                return False
            if self.background:
                if self._wake is None:
                    return False
                priority = 0 if state == "intrusion_alert" else 1
                item = (priority, self._seq, subject, body)
                if len(self._pending) >= MAX_ALERT_QUEUE:
                    worst_idx = max(range(len(self._pending)),
                                    key=lambda i: (self._pending[i][0], self._pending[i][1]))
                    worst = self._pending[worst_idx]
                    if priority < worst[0]:
                        # Evict the newest lower-priority alert to reserve room
                        # for an intrusion alert (alert-fatigue defense).
                        self._pending.pop(worst_idx)
                    else:
                        print("alert queue full; dropping notification", flush=True)
                        return False
                self._pending.append(item)
                self._seq += 1
                self._wake.notify()
            self._last_sent[key] = now_value
            if len(self._last_sent) > MAX_TRACKED_KEYS:
                oldest = min(self._last_sent, key=self._last_sent.get)
                self._last_sent.pop(oldest, None)
        if not self.background:
            self._dispatch(subject, body)
        return True

    def _worker_loop(self) -> None:
        wake = self._wake
        if wake is None:  # defensive: worker is only started with a condition
            return
        while True:
            with wake:
                while not self._pending:
                    wake.wait()
                best_idx = min(range(len(self._pending)),
                               key=lambda i: (self._pending[i][0], self._pending[i][1]))
                _priority, _seq, subject, body = self._pending.pop(best_idx)
            try:
                self._dispatch(subject, body)
            except Exception as exc:  # pragma: no cover - _dispatch catches senders
                print(f"alert worker error ({type(exc).__name__})", flush=True)

    def _dispatch(self, subject: str, body: str) -> None:
        for sender in self.senders or []:
            try:
                sender(subject, body)
            except Exception as err:  # never let alerting break monitoring
                detail = _redact(str(err), self.config)
                print(f"alert delivery failed ({type(err).__name__}): {detail}",
                      flush=True)
