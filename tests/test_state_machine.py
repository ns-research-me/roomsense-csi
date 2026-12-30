"""Round 4 formal state-machine verification: exhaustive states x events matrix,
reachability, reconnect-mid-calibration, and property-based state safety."""
from __future__ import annotations
from collections import deque
from pathlib import Path
import sys
import unittest

from hypothesis import given, settings, strategies as st

from csi.connection import CONNECTION_STATES, ConnectionTracker

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import state_machine_matrix as sm  # noqa: E402


def arrival_times_ending(end, hist, include_end):
    gaps = sm.HISTORY_GAPS[hist]
    if not gaps:
        return [end] if include_end else []
    start = end - sum(gaps)
    times = [start]
    for g in gaps:
        times.append(times[-1] + g)
    times[-1] = end
    return times if include_end else times[:-1]


def apply_cell(source_state, event):
    """Build a real ConnectionTracker in source_state and execute one event."""
    tr = ConnectionTracker()
    tr.start(0.0)
    tr.state = source_state
    tr.since = 0.0
    tr.ever_seen = source_state != "not_connected"
    tr.session_started_at = 0.0
    tr.reconnects = 1 if source_state == "disconnected" else 0
    if event[0] == "F":
        _, cal, win, hist, lt5 = event
        now = 10.0
        tr.last_frame_at = 9.95 if tr.ever_seen else None
        tr.session_frames = 4 if lt5 else 10
        tr.arrivals = deque(maxlen=4096)
        if source_state not in ("not_connected", "disconnected"):
            tr.arrivals.extend(arrival_times_ending(now, hist, include_end=False))
        tr.note_frame(now)
        tr.evaluate(now, calibrated=cal, window_ready=win)
    else:
        _, cal, win, timing = event
        age, hist = sm.TICK_TIMINGS[timing]
        now = 100.0
        last = now - age
        tr.last_frame_at = last if tr.ever_seen else None
        tr.session_frames = 10
        tr.arrivals = deque(maxlen=4096)
        if tr.ever_seen:
            tr.arrivals.extend(arrival_times_ending(last, hist, include_end=True))
        tr.evaluate(now, calibrated=cal, window_ready=win)
    return tr


class TestFormalStateMachine(unittest.TestCase):
    def test_exhaustive_states_x_events_matrix_all_360_cells(self):
        cells = 0
        for state in sm.STATES:
            for event in sm.EVENTS:
                with self.subTest(state=state, event=sm.event_id(event)):
                    expected = sm.model_transition(state, event)
                    tr = apply_cell(state, event)
                    self.assertIn(tr.state, CONNECTION_STATES)
                    self.assertEqual(tr.state, expected)
                    cells += 1
        self.assertEqual(len(sm.STATES) * len(sm.EVENTS), 360)
        self.assertEqual(cells, 360)

    def test_model_and_implementation_state_sets_match(self):
        self.assertEqual(tuple(sm.STATES), tuple(CONNECTION_STATES))
        self.assertEqual(len(sm.EVENTS), 60)

    def test_every_state_reachable_from_not_connected(self):
        reach = sm.reachability()
        self.assertEqual(set(reach["reachable"]), set(sm.STATES))
        # Concrete witness sequences through the real implementation.
        tr = ConnectionTracker(); tr.start(0.0)
        self.assertEqual(tr.state, "not_connected")
        tr.note_frame(0.0)
        self.assertEqual(tr.state, "connecting")
        for i in range(1, 5):
            tr.note_frame(i * 0.05)
            tr.evaluate(i * 0.05, calibrated=False, window_ready=False)
        self.assertEqual(tr.state, "calibrating")
        for i in range(5, 6):
            tr.note_frame(i * 0.05)
            tr.evaluate(i * 0.05, calibrated=True, window_ready=True)
        self.assertEqual(tr.state, "connected_live")
        last = 5 * 0.05
        tr.evaluate(last + 3.0, calibrated=True, window_ready=True)
        self.assertEqual(tr.state, "degraded")
        tr.evaluate(last + 30.0, calibrated=True, window_ready=True)
        self.assertEqual(tr.state, "disconnected")

    def test_reconnect_mid_calibration_and_edges(self):
        tr = ConnectionTracker(); tr.start(0.0)
        for i in range(80):  # partial calibration (fewer than 200 frames)
            tr.note_frame(i * 0.05)
            tr.evaluate(i * 0.05, calibrated=False, window_ready=False)
        self.assertEqual(tr.state, "calibrating")
        tr.evaluate(80 * 0.05 + 6.0, calibrated=False, window_ready=False)
        self.assertEqual(tr.state, "disconnected")
        self.assertTrue(tr.note_frame(5.0))
        self.assertEqual(tr.state, "connecting")
        self.assertEqual(tr.reconnects, 1)  # reconnect from disconnected increments once
        self.assertEqual(tr.session_frames, 1)  # partial calibration reset on reconnect
        # RECOVER_GAP_SECONDS and DEGRADED_GAP_SECONDS boundary checks via matrix
        for s in sm.STATES:
            for e in sm.EVENTS:
                self.assertIn(sm.model_transition(s, e), CONNECTION_STATES)

    @settings(max_examples=120, deadline=None, database=None, derandomize=True)
    @given(events=st.lists(st.sampled_from(sm.EVENTS), max_size=80))
    def test_property_no_undefined_state_any_event_sequence(self, events):
        state = "not_connected"
        seen = {state}
        for event in events:
            state = sm.model_transition(state, event)
            self.assertIn(state, CONNECTION_STATES)
            seen.add(state)
        self.assertTrue(seen <= set(CONNECTION_STATES))

    def test_ignored_and_dead_transition_documentation(self):
        reach = sm.reachability()
        # not_connected: all ticks ignored; only frame events go to connecting.
        for e in sm.TICK_EVENTS:
            self.assertEqual(sm.model_transition("not_connected", e), "not_connected")
        for e in sm.FRAME_EVENTS:
            self.assertEqual(sm.model_transition("not_connected", e), "connecting")
        # disconnected: ticks ignored, frames only to connecting.
        for e in sm.TICK_EVENTS:
            self.assertEqual(sm.model_transition("disconnected", e), "disconnected")
        for e in sm.FRAME_EVENTS:
            self.assertEqual(sm.model_transition("disconnected", e), "connecting")
        # Every state has documented ignored cells.
        for s in sm.STATES:
            self.assertGreater(len(reach["ignored"][s]), 0)


if __name__ == "__main__":
    unittest.main()
