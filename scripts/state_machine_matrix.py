"""Formal state x event model for csi.connection.ConnectionTracker.

Used by tests/test_state_machine.py to exhaustively verify every matrix cell
and by the audit to generate the states x events deliverable.  Pure stdlib;
no imports from csi so it is an independent specification model.

States: not_connected, connecting, calibrating, connected_live, degraded,
disconnected.

Events (60 total):
  FRAME(calibrated, window_ready, history, session_lt5)  -> 2*2*4*2 = 32
    accepted frame: note_frame(now) then evaluate(now, calibrated, window_ready)
    history in {few, fast, slow, mixed} describes arrivals/gaps after append:
      few:   <3 gaps (slow=False, healthy=False)
      fast:  gaps 0.05s (slow=False, healthy=True)
      slow:  gaps [.6,.6,.6,.6,1.2,.6] (slow=True, healthy=False)
      mixed: gaps [.05,.05,.05,.05,1.2,.05] (slow=False, healthy=False)
  TICK(calibrated, window_ready, timing) -> 4*7 = 28
    evaluate(now, calibrated, window_ready) with no new frame:
      timing in {ok, mixed, slow, gap3, stale15, recover10, heartbeat5}
      ages: .05, .05, .05, 3.0, 1.5, 1.0, 5.0 seconds; histories fast except
      mixed/slow as named.
"""
from __future__ import annotations
from collections import deque
from itertools import product

STATES = ("not_connected", "connecting", "calibrating", "connected_live",
          "degraded", "disconnected")
HISTORIES = ("few", "fast", "slow", "mixed")
HISTORY_GAPS = {
    "few": None,
    "fast": [0.05, 0.05, 0.05, 0.05, 0.05, 0.05],
    "slow": [0.6, 0.6, 0.6, 0.6, 1.2, 0.6],
    "mixed": [0.05, 0.05, 0.05, 0.05, 1.2, 0.05],
}
HISTORY_PROPS = {
    "few": (False, False), "fast": (False, True),
    "slow": (True, False), "mixed": (False, False),
}
TICK_TIMINGS = {
    "ok": (0.05, "fast"),
    "mixed": (0.05, "mixed"),
    "slow": (0.05, "slow"),
    "gap3": (3.0, "fast"),
    "stale15": (1.5, "fast"),
    "recover10": (1.0, "fast"),
    "heartbeat5": (5.0, "fast"),
}
HEARTBEAT = 5.0
DEGRADED_GAP = 2.5
RECOVER_GAP = 1.0
MIN_SESSION_FRAMES = 5

FRAME_EVENTS = [("F", cal, win, hist, lt5)
                for cal, win, hist, lt5 in product((False, True), (False, True),
                                                   HISTORIES, (False, True))]
TICK_EVENTS = [("T", cal, win, timing)
               for cal, win, timing in product((False, True), (False, True),
                                               TICK_TIMINGS)]
EVENTS = FRAME_EVENTS + TICK_EVENTS


def _live_or_degraded(age, slow):
    return "degraded" if (age > DEGRADED_GAP or slow) else "connected_live"


def model_transition(state, event):
    """Return the specified destination state for one states x events cell."""
    if event[0] == "F":
        _, cal, win, hist, lt5 = event
        if state in ("not_connected", "disconnected"):
            state2, session, eff_hist = "connecting", 1, "few"
        else:
            state2 = state
            session = (4 if lt5 else 10) + 1
            eff_hist = hist
        slow, healthy = HISTORY_PROPS[eff_hist]
        age = 0.0
        if state2 == "connecting":
            if session < MIN_SESSION_FRAMES:
                return "connecting"
            if not cal:
                return "calibrating"
            if not win:
                return "connecting"
            return _live_or_degraded(age, slow)
        if state2 == "calibrating":
            return _live_or_degraded(age, slow) if (cal and win) else "calibrating"
        if state2 == "connected_live":
            return "degraded" if slow else "connected_live"
        if state2 == "degraded":
            return "connected_live" if (age <= RECOVER_GAP and healthy) else "degraded"
        return state2  # defensive; frame events never leave disconnected here
    # TICK
    _, cal, win, timing = event
    age, hist = TICK_TIMINGS[timing]
    if state == "not_connected":
        return "not_connected"  # ever_seen false: evaluate returns early
    if age >= HEARTBEAT:
        return "disconnected"
    slow, healthy = HISTORY_PROPS[hist]
    if state == "connecting":
        if not cal:
            return "calibrating"
        if not win:
            return "connecting"
        return _live_or_degraded(age, slow)
    if state == "calibrating":
        return _live_or_degraded(age, slow) if (cal and win) else "calibrating"
    if state == "connected_live":
        return "degraded" if (age > DEGRADED_GAP or slow) else "connected_live"
    if state == "degraded":
        return "connected_live" if (age <= RECOVER_GAP and healthy) else "degraded"
    return state  # disconnected: heartbeat branch stays disconnected


def event_id(event):
    if event[0] == "F":
        _, cal, win, hist, lt5 = event
        return f"F(c{int(cal)} w{int(win)} {hist} {'<5' if lt5 else '>=5'})"
    _, cal, win, timing = event
    return f"T(c{int(cal)} w{int(win)} {timing})"


def events_for_state(state):
    return {event_id(e): model_transition(state, e) for e in EVENTS}


def reachability():
    """BFS over the specified transition relation from not_connected."""
    from collections import defaultdict
    adj = defaultdict(list)
    for s in STATES:
        for e in EVENTS:
            adj[s].append((e, model_transition(s, e)))
    parent = {"not_connected": None}
    queue = deque(["not_connected"])
    while queue:
        s = queue.popleft()
        for e, t in adj[s]:
            if t not in parent:
                parent[t] = (s, e)
                queue.append(t)
    witnesses = {}
    for s in STATES:
        if s not in parent:
            continue
        path = []
        cur = s
        while parent[cur] is not None:
            prev, ev = parent[cur]
            path.append((ev, cur))
            cur = prev
        path.reverse()
        witnesses[s] = [(event_id(e), t) for e, t in path]
    dead = {}
    for s in STATES:
        unchanged = [event_id(e) for e in EVENTS if model_transition(s, e) == s]
        dead[s] = unchanged
    return {"reachable": list(witnesses), "witnesses": witnesses, "ignored": dead}


def render_markdown():
    reach = reachability()
    lines = ["# Connection State-Machine Matrix (exhaustive)", "",
             "Model: `scripts/state_machine_matrix.py`; implementation: `csi/connection.py`; "
             "exhaustive test: `tests/test_state_machine.py` (every cell executed against real ConnectionTracker).",
             "", "## Event legend", "",
             "- `F(cC wW H S)` = accepted frame (`note_frame(now)` + `evaluate(now, calibrated=C, window_ready=W)`), "
             "history H ∈ {few, fast, slow, mixed} as defined in script docstring; S is `session_lt5` (`<5`/`>=5`) before append.",
             "- `T(cC wW T)` = snapshot/tick `evaluate(now, calibrated=C, window_ready=W)` with timing T: "
             "`ok`(age .05, fast), `mixed`(age .05, mixed gaps), `slow`(age .05, slow gaps), "
             "`gap3`(age 3 s), `stale15`(age 1.5 s), `recover10`(age 1.0 s), `heartbeat5`(age 5.0 s).",
             "- Cell value = destination state; `= same state (ignored/self-loop)` is shown as the state name.",
             "", "## Full states × events matrix (6 states × 60 events = 360 cells)", "",
             "| Event | " + " | ".join(STATES) + " |", "|---|" + "---|" * len(STATES)]
    for e in EVENTS:
        cells = []
        for s in STATES:
            t = model_transition(s, e)
            cells.append(s if t == s else f"**{t}**")
        lines.append(f"| `{event_id(e)}` | " + " | ".join(cells) + " |")
    lines += ["", "Bold = state change; plain = self-loop/ignored. All 360 cells are executed "
              "against the real ConnectionTracker in `tests/test_state_machine.py::test_exhaustive_states_x_events_matrix`.", "",
              "## Reachability from `not_connected` (BFS witnesses)", ""]
    for s in STATES:
        if s in reach["witnesses"]:
            path = " → ".join([f"`{e}`→{t}" for e, t in reach["witnesses"][s]]) or "(start)"
            lines.append(f"- **{s}**: {path}")
        else:
            lines.append(f"- **{s}**: UNREACHABLE (finding)")
    lines += ["", "All six states are reachable; no unreachable state exists.", "",
              "## Ignored events / dead transitions (documented)", ""]
    for s in STATES:
        lines.append(f"- From **{s}**, {len(reach['ignored'][s])} of {len(EVENTS)} events leave the state "
                     f"unchanged (self-loop/ignored); they are listed explicitly in the matrix column and "
                     f"counted in the exhaustive test.")
    lines += ["", "Notable dead/unreachable *direct* transitions:",
              "- `not_connected` can ONLY move to `connecting` via a frame event; all 28 tick events are ignored "
              "(ever_seen=false early return), so direct `not_connected→calibrating/live/degraded/disconnected` is dead.",
              "- `disconnected` can ONLY exit via a frame event to `connecting` (session reset); all tick events stay "
              "`disconnected` (heartbeat branch is idempotent), so direct `disconnected→calibrating/live/degraded` is dead.",
              "- `connecting→calibrating` requires `calibrated=false` after ≥5 session frames; `connecting→live/degraded` "
              "requires ≥5 frames, calibrated=true, window_ready=true and not slow (or tick with same guards).",
              "- `degraded→live` requires `age<=RECOVER_GAP_SECONDS` AND healthy recent gaps (max<=1.0 s); frames while "
              "degraded with healthy gaps heal (age 0), but slow/mixed history does not.",
              "- `calibrating` never auto-completes on a tick unless calibrated+window_ready are supplied by RoomMonitor; "
              "tick with calibrated=false is ignored (stays calibrating).",
              "- Guard combinations that may not occur in normal flow (e.g., reconnect with `window_ready=true` while "
              "`session<5`, or `calibrated=false, window_ready=true`) are still specified and tested; they never "
              "produce an undefined state."]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    import sys
    from pathlib import Path
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    text = render_markdown()
    if out:
        out.write_text(text, encoding="utf8")
        print("wrote", out)
    else:
        print(text)
