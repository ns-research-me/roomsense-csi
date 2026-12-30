import test from 'node:test';
import assert from 'node:assert/strict';
import { parseReplayData, ReplayValidationError } from '../src/sim/replay.ts';

function sample() {
  const decision = (t: number, cls = 'empty') => ({
    t,
    classification: cls,
    anomaly_score: 0.1,
    mean_shift: 0.01,
    rssi_shift_db: 0,
    confidence: 0.9,
    features: {
      relative_variance: 0.001,
      motion_energy: 0.001,
      step_change: 0.001,
      breathing_band_ratio: 0.5,
      motion_band_ratio: 0.2,
      dominant_frequency_hz: 0.25,
      mean_rssi: -45,
    },
    ground_truth: 'empty',
    amplitudes: [20, 21],
  });
  return {
    label: 'Replay of recorded Python pipeline run (simulated CSI)',
    honesty: 'SIMULATED ONLY',
    seed: 42,
    duration_s: 600,
    calibration_s: 30,
    baseline_mean_amplitude: [20, 21],
    ground_truth_segments: [{ start_s: 0, end_s: 600, ground_truth: 'empty' }],
    ground_truth_events: [{ t: 450, event: 'INTRUSION entry <img src=x onerror=alert(1)>' }],
    detection_events: [{ t: 452.45, classification: 'intrusion_alert', anomaly_score: 4.4, ground_truth: 'intrusion' }],
    metrics_summary: {
      overall_accuracy_all: 0.97,
      quiet_decisions_scored: 650,
      overall_accuracy_grace_excluded: 1,
      false_alerts_quiet: 0,
    },
    decisions: [decision(30.45), decision(452.45, 'intrusion_alert')],
  };
}

test('accepts a valid recorded run and keeps markup as inert text', () => {
  const parsed = parseReplayData(sample());
  assert.equal(parsed.decisions.length, 2);
  assert.equal(parsed.ground_truth_events[0].event,
    'INTRUSION entry <img src=x onerror=alert(1)>');
  assert.equal(parsed.duration_s, 600);
});

test('sorts shuffled decisions and strips control characters', () => {
  const data = sample();
  data.decisions.reverse();
  data.ground_truth_segments[0].ground_truth = 'empty\u0000\u001b[31m';
  const parsed = parseReplayData(data);
  assert.deepEqual(parsed.decisions.map(d => d.t), [30.45, 452.45]);
  assert.equal(parsed.ground_truth_segments[0].ground_truth, 'empty [31m');
});

test('rejects missing top-level fields and wrong types', () => {
  for (const mutate of [
    (d: any) => { delete d.duration_s; },
    (d: any) => { d.duration_s = '600'; },
    (d: any) => { d.duration_s = 0; },
    (d: any) => { d.decisions = []; },
    (d: any) => { d.metrics_summary = null; },
    (d: any) => { d.decisions[0].amplitudes = [true, 2]; },
    (d: any) => { d.decisions[0].features.step_change = NaN; },
    (d: any) => { d.decisions[0].classification = 'root'; },
    (d: any) => { d.decisions[0].amplitudes = [1, 2, 3]; },
    (d: any) => { d.ground_truth_segments[0].end_s = -1; },
  ]) {
    const data = sample();
    mutate(data);
    assert.throws(() => parseReplayData(data), ReplayValidationError);
  }
});

test('rejects oversized arrays and long strings without crashing', () => {
  const data = sample();
  data.decisions = Array.from({ length: 20001 }, (_, i) => ({
    ...(sample().decisions[0] as any), t: i * 0.01,
  }));
  assert.throws(() => parseReplayData(data), /more than 20000/);
  const longString = sample();
  longString.label = 'x'.repeat(301);
  assert.throws(() => parseReplayData(longString), ReplayValidationError);
});

test('rejects non-object roots', () => {
  for (const bad of [null, [], 'x', 42, true]) {
    assert.throws(() => parseReplayData(bad), ReplayValidationError);
  }
});
