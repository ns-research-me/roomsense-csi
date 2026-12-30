"""Receiver self-monitoring and local configuration audit trail.

Two independent self-protection mechanisms:

* :class:`SelfMonitor` watches the detector's own behaviour from snapshots:
  all rooms silent/empty for a long threshold ("detector watching the
  detector"), low frame rates on live devices, rapid state churn and alert
  volume spikes.  Warnings are surfaced in ``/snapshot.json`` (``health``),
  console, and optionally the alert notifier (state ``self_monitor``).
* :class:`AuditTrail` + :class:`ConfigWatcher` append JSONL audit records for
  receiver start and external config file changes (rooms.json / alert config)
  with UTC timestamps and SHA-256 digests.  Only basenames and digests are
  recorded -- never credentials or alert secrets.

Nothing here performs network I/O or mutates configuration files.
"""
from __future__ import annotations
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
import threading
import time
from typing import Callable

LOG = logging.getLogger(__name__)

DEFAULT_SILENCE_THRESHOLD_S = 6 * 3600.0
DEFAULT_CHURN_WINDOW_S = 60.0
DEFAULT_CHURN_LIMIT = 20
DEFAULT_ALERT_WINDOW_S = 60.0
DEFAULT_ALERT_LIMIT = 20
DEFAULT_MIN_LIVE_FPS = 1.0
QUIET_STATES = frozenset({"empty", "waiting", "offline", "calibrating", "warming_up"})


def file_sha256(path: str | Path) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


@dataclass
class SelfMonitor:
    silence_threshold_s: float = DEFAULT_SILENCE_THRESHOLD_S
    churn_window_s: float = DEFAULT_CHURN_WINDOW_S
    churn_limit: int = DEFAULT_CHURN_LIMIT
    alert_window_s: float = DEFAULT_ALERT_WINDOW_S
    alert_limit: int = DEFAULT_ALERT_LIMIT
    min_live_fps: float = DEFAULT_MIN_LIVE_FPS
    on_warning: Callable[[str, str], None] | None = None
    _last_state: dict[str, str] = field(default_factory=dict, repr=False)
    _state_changes: deque[float] = field(default_factory=deque, repr=False)
    _alerts: deque[float] = field(default_factory=deque, repr=False)
    _last_activity_at: float | None = field(default=None, repr=False)
    _seen_live: bool = field(default=False, repr=False)
    _active: set[str] = field(default_factory=set, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self) -> None:
        self._state_changes = deque(maxlen=max(64, self.churn_limit * 4))
        self._alerts = deque(maxlen=max(64, self.alert_limit * 4))

    def _emit(self, warnings: dict[str, str]) -> None:
        newly = [k for k in warnings if k not in self._active]
        self._active = set(warnings)
        if self.on_warning is not None:
            for key in newly:
                try:
                    self.on_warning(key, warnings[key])
                except Exception as exc:  # self-monitoring must never break monitoring
                    LOG.warning("self-monitor warning callback failed: %s",
                                type(exc).__name__)

    def check(self, snapshot: dict, now: float) -> dict:
        """Observe one snapshot; return finite JSON-safe health summary."""
        warnings: dict[str, str] = {}
        devices = snapshot.get("devices", []) if isinstance(snapshot, dict) else []
        live = [d for d in devices if d.get("connection_state") == "connected_live"]
        with self._lock:
            if live and not self._seen_live:
                self._seen_live = True
                self._last_activity_at = now
            active = any(d.get("state") not in QUIET_STATES for d in devices)
            if active:
                self._last_activity_at = now
            if self._seen_live and self._last_activity_at is not None:
                silent_for = max(0.0, now - self._last_activity_at)
                if silent_for >= self.silence_threshold_s:
                    warnings["detector_silent"] = (
                        f"all rooms have been empty/quiet with no state activity for "
                        f"{silent_for:.0f}s (threshold {self.silence_threshold_s:.0f}s); "
                        "verify sensors, calibration and traffic")
            low_fps = []
            for d in live:
                fps = d.get("frames_per_second")
                if isinstance(fps, (int, float)) and fps < self.min_live_fps:
                    low_fps.append(str(d.get("id", "?")))
            if low_fps:
                warnings["low_frame_rate"] = (
                    f"live device(s) below {self.min_live_fps:g} fps: {', '.join(sorted(low_fps))}")
            for d in devices:
                did = str(d.get("id", "?"))
                state = str(d.get("state", "?"))
                prev = self._last_state.get(did)
                if prev is not None and prev != state:
                    self._state_changes.append(now)
                self._last_state[did] = state
            while self._state_changes and self._state_changes[0] < now - self.churn_window_s:
                self._state_changes.popleft()
            while self._alerts and self._alerts[0] < now - self.alert_window_s:
                self._alerts.popleft()
            if len(self._state_changes) > self.churn_limit:
                warnings["state_churn"] = (
                    f"{len(self._state_changes)} state transitions in "
                    f"{self.churn_window_s:.0f}s (limit {self.churn_limit})")
            if len(self._alerts) > self.alert_limit:
                warnings["alert_volume_spike"] = (
                    f"{len(self._alerts)} alerts in {self.alert_window_s:.0f}s "
                    f"(limit {self.alert_limit})")
            self._emit(warnings)
            activity_age = None if self._last_activity_at is None else round(max(0.0, now - self._last_activity_at), 1)
            return {
                "status": "warning" if warnings else "ok",
                "warnings": warnings,
                "metrics": {
                    "live_devices": len(live),
                    "last_detection_activity_age_s": activity_age,
                    "state_transitions_window": len(self._state_changes),
                    "alerts_window": len(self._alerts),
                    "alerts_recorded_total": self._alerts_total,
                },
            }

    _alerts_total: int = field(default=0, repr=False)

    def note_alert(self, now: float) -> None:
        with self._lock:
            self._alerts.append(now)
            self._alerts_total += 1
            self._last_activity_at = now


@dataclass
class AuditTrail:
    """Append-only JSONL audit records with UTC timestamps and digests only."""
    path: Path | None = None
    _entries: deque[dict] = field(default_factory=lambda: deque(maxlen=500), repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def record(self, event: str, **fields) -> dict:
        entry = {
            "ts_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": str(event)[:64],
        }
        for key, value in fields.items():
            if isinstance(value, (str, int, float, bool)) or value is None:
                entry[str(key)[:40]] = value if not isinstance(value, str) else value[:200]
        with self._lock:
            self._entries.append(entry)
            if self.path is not None:
                try:
                    with self.path.open("a", encoding="utf8") as fh:
                        fh.write(json.dumps(entry, allow_nan=False) + "\n")
                except OSError as exc:  # audit logging failure must not crash monitoring
                    LOG.warning("config audit log write failed: %s", type(exc).__name__)
        return entry

    def entries(self) -> list[dict]:
        with self._lock:
            return list(self._entries)


class ConfigWatcher:
    """Detect external edits to config files and append audit records.

    The receiver is deliberately read-once at startup; edits while running are
    audited and surfaced as warnings, never hot-reloaded (no surprise state).
    """

    def __init__(self, trail: AuditTrail, files: dict[str, str | Path]):
        self.trail = trail
        self._files = {label: Path(p) for label, p in files.items()}
        self._digests = {label: file_sha256(p) for label, p in self._files.items()}

    def poll(self) -> list[str]:
        changed = []
        for label, path in self._files.items():
            new = file_sha256(path)
            old = self._digests.get(label)
            if new != old:
                self._digests[label] = new
                changed.append(label)
                self.trail.record("config_file_changed_external", file=path.name,
                                  label=label, sha256=new, previous_sha256=old)
        return changed
