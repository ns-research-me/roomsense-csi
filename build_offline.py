"""Bundle the Vite build and the recorded Python run as a portable HTML file.

Security notes for this build step
----------------------------------
* The bundle is produced by ``npm ci`` + ``npm run build`` from the committed
  ``package-lock.json``; this script only reads ``dashboard/dist``.
* The JavaScript module, stylesheet and embedded JSON are validated before
  interpolation.  The replay JSON is re-serialised (never pasted verbatim)
  and ``<``, ``>``, ``&`` are escaped as JSON unicode escapes, so no crafted
  replay string can close ``<script>`` or open an HTML comment / nested
  ``<script>`` parser state.
* Asset text that could break its raw-text HTML context is rejected.
* The output carries a restrictive Content-Security-Policy meta tag for
  offline use; the live receiver adds the same policy as an HTTP header.
"""
from __future__ import annotations

from base64 import b64encode
import json
import math
from pathlib import Path

CSP = ("default-src 'none'; script-src 'unsafe-inline'; "
       "style-src 'unsafe-inline'; img-src data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'")
MAX_REPLAY_BYTES = 8 * 1024 * 1024
MAX_DECISIONS = 20000
MAX_SEGMENTS = 256
MAX_EVENTS = 2000
MAX_AMPLITUDES = 256


class BuildError(ValueError):
    """An asset is missing or unsafe to embed in the offline HTML page."""


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise BuildError(f"replay JSON has duplicate key: {key!r}")
        result[key] = value
    return result


def _reject_constant(token: str) -> None:
    raise BuildError(f"replay JSON has invalid constant: {token}")


def _finite_number(value: object, name: str, *, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BuildError(f"replay field {name} must be a number")
    value = float(value)
    if not math.isfinite(value) or not low <= value <= high:
        raise BuildError(f"replay field {name} is out of range")
    return value


def validate_replay(data: object) -> dict:
    """Validate the recorded run shape needed by the Replay dashboard."""
    if not isinstance(data, dict):
        raise BuildError("replay-run.json must contain a JSON object")
    required = ("label", "honesty", "seed", "duration_s", "calibration_s",
                "baseline_mean_amplitude", "ground_truth_segments",
                "ground_truth_events", "detection_events", "metrics_summary",
                "decisions")
    missing = [key for key in required if key not in data]
    if missing:
        raise BuildError(f"replay-run.json missing field(s): {', '.join(missing)}")
    for key in ("label", "honesty"):
        if not isinstance(data[key], str) or len(data[key]) > 500:
            raise BuildError(f"replay field {key} must be a short string")
    _finite_number(data["seed"], "seed", low=-1e12, high=1e12)
    duration = _finite_number(data["duration_s"], "duration_s", low=0.001, high=86400)
    _finite_number(data["calibration_s"], "calibration_s", low=0, high=duration)
    baseline = data["baseline_mean_amplitude"]
    if (not isinstance(baseline, list) or not 1 <= len(baseline) <= MAX_AMPLITUDES
            or any(isinstance(x, bool) or not isinstance(x, (int, float))
                   or not math.isfinite(float(x)) or abs(float(x)) > 1e6 for x in baseline)):
        raise BuildError("replay baseline_mean_amplitude is invalid")
    decisions = data["decisions"]
    if not isinstance(decisions, list) or not 1 <= len(decisions) <= MAX_DECISIONS:
        raise BuildError("replay decisions must be a non-empty bounded list")
    for i, decision in enumerate(decisions):
        if not isinstance(decision, dict):
            raise BuildError(f"replay decision {i} must be an object")
        _finite_number(decision.get("t"), f"decisions[{i}].t", low=-1e6, high=86400)
        _finite_number(decision.get("anomaly_score"), f"decisions[{i}].anomaly_score",
                       low=-1e9, high=1e9)
        amps = decision.get("amplitudes")
        if (not isinstance(amps, list) or len(amps) != len(baseline)
                or any(isinstance(x, bool) or not isinstance(x, (int, float))
                       or not math.isfinite(float(x)) or abs(float(x)) > 1e6 for x in amps)):
            raise BuildError(f"replay decision {i} amplitudes are invalid")
        if not isinstance(decision.get("classification"), str):
            raise BuildError(f"replay decision {i} classification is invalid")
        if not isinstance(decision.get("features"), dict):
            raise BuildError(f"replay decision {i} features are invalid")
    for key, limit in (("ground_truth_segments", MAX_SEGMENTS),
                       ("ground_truth_events", MAX_EVENTS),
                       ("detection_events", MAX_EVENTS)):
        if not isinstance(data[key], list) or len(data[key]) > limit:
            raise BuildError(f"replay {key} must be a bounded list")
    if not isinstance(data["metrics_summary"], dict):
        raise BuildError("replay metrics_summary must be an object")
    return data


def script_json(data: object) -> str:
    """Serialise JSON for a raw-text <script> block without HTML breakouts."""
    text = json.dumps(validate_replay(data), separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)
    return (text.replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026").replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029"))


def check_asset_text(text: str, kind: str) -> None:
    """Reject sequences that could terminate/confuse a raw-text HTML element."""
    lowered = text.lower()
    if kind == "js":
        if "</script" in lowered:
            raise BuildError("JavaScript bundle contains </script")
    elif kind == "css":
        if "</style" in lowered:
            raise BuildError("stylesheet contains </style")
    else:
        raise BuildError(f"unknown asset kind: {kind}")
    if "<!--" in lowered:
        raise BuildError(f"{kind} asset contains an HTML comment opener")


def render_html(js: str, css: str, icon_b64: str, replay: dict) -> str:
    check_asset_text(js, "js")
    check_asset_text(css, "css")
    embedded = script_json(replay)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RoomSense CSI · Rooms &amp; devices</title>
<link rel="icon" href="data:image/svg+xml;base64,{icon_b64}">
<style>{css}</style></head>
<body><div id="root"></div>
<script id="recorded-run" type="application/json">{embedded}</script>
<script type="module">{js}</script></body></html>
"""


def build(root: Path) -> Path:
    root = Path(root)
    dist = root / "dashboard" / "dist"
    scripts = list((dist / "assets").glob("*.js"))
    styles = list((dist / "assets").glob("*.css"))
    if len(scripts) != 1 or len(styles) != 1:
        raise BuildError("expected exactly one JS and one CSS asset; run npm ci && npm run build")
    replay_path = dist / "replay-run.json"
    if not replay_path.is_file():
        raise BuildError("dashboard/dist/replay-run.json missing; run verify_simulation.py then rebuild")
    if replay_path.stat().st_size > MAX_REPLAY_BYTES:
        raise BuildError("replay-run.json exceeds size limit")
    try:
        replay = json.loads(replay_path.read_text(encoding="utf8"),
                            object_pairs_hook=_no_duplicates,
                            parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise BuildError(f"replay-run.json is not valid JSON: {exc}") from exc
    validate_replay(replay)
    icon_b64 = b64encode((dist / "favicon.svg").read_bytes()).decode("ascii")
    html = render_html(scripts[0].read_text(encoding="utf8"),
                       styles[0].read_text(encoding="utf8"),
                       icon_b64, replay)
    out = root / "RoomSense-CSI.html"
    tmp = out.with_suffix(".html.tmp")
    tmp.write_text(html, encoding="utf8")
    tmp.replace(out)
    return out


def main() -> int:
    root = Path(__file__).resolve().parent
    try:
        out = build(root)
    except (BuildError, OSError) as exc:
        raise SystemExit(f"offline build failed: {exc}")
    print(f"Created {out.name} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
