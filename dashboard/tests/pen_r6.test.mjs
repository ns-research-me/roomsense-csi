import test from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { parseReplayData, ReplayValidationError } from '../src/sim/replay.ts';
import { parseSnapshot } from '../src/sim/snapshot.ts';

function replay() {
  const decision = (t, cls = 'empty') => ({
    t, classification: cls, anomaly_score: 0.1, mean_shift: 0.01,
    rssi_shift_db: 0, confidence: 0.9,
    features: {
      relative_variance: 0.001, motion_energy: 0.001, step_change: 0.001,
      breathing_band_ratio: 0.5, motion_band_ratio: 0.2,
      dominant_frequency_hz: 0.25, mean_rssi: -45,
    },
    ground_truth: 'empty', amplitudes: [20, 21],
  });
  return {
    label: 'Replay', honesty: 'SIMULATED ONLY', seed: 42,
    duration_s: 600, calibration_s: 30, baseline_mean_amplitude: [20, 21],
    ground_truth_segments: [{ start_s: 0, end_s: 600, ground_truth: 'empty' }],
    ground_truth_events: [{ t: 450, event: 'entry' }],
    detection_events: [{ t: 452.45, classification: 'intrusion_alert',
      anomaly_score: 4.4, ground_truth: 'intrusion' }],
    metrics_summary: {
      overall_accuracy_all: 0.97, quiet_decisions_scored: 650,
      overall_accuracy_grace_excluded: 1, false_alerts_quiet: 0,
    },
    decisions: [decision(30.45), decision(452.45, 'intrusion_alert')],
  };
}

function snapshot() {
  return {
    source: 'esp32', rejected: 0, calibration_frames: 200,
    devices: [{
      id: 'CSI-01', name: 'Sofa', room: 'Living room', state: 'empty',
      age: 0.1, score: 0.12, rssi: -45, frames: 250, calibrated: true,
      buffered: 100, connection_state: 'connected_live', time_in_state_s: 3.2,
      last_frame_age_s: 0.1, frames_per_second: 20, ever_connected: true,
      reconnects: 0,
    }],
    events: [{
      id: 'CSI-01', name: 'Sofa', room: 'Living room', state: 'empty',
      age: 0.1, kind: 'detection', connection_state: 'connected_live',
      previous_state: 'calibrating',
    }],
  };
}

test('pen: __proto__/constructor keys cannot pollute prototypes or bypass parsers', () => {
  const hostileReplay = JSON.parse('{"__proto__":{"polluted":true},"constructor":{"x":1}}');
  Object.assign(hostileReplay, replay());
  const parsedReplay = parseReplayData(hostileReplay);
  assert.equal(parsedReplay.decisions.length, 2);
  assert.equal(({}).polluted, undefined);

  const hostileSnap = JSON.parse('{"__proto__":{"polluted":true}}');
  Object.assign(hostileSnap, snapshot());
  hostileSnap.devices[0].extra = '<svg/onload=alert(1)>';
  hostileSnap.devices[0].connection_state = '__proto__';
  hostileSnap.devices[0].state = '__proto__';
  assert.equal(parseSnapshot(hostileSnap), null);
  assert.equal(({}).polluted, undefined);

  const clean = parseSnapshot(snapshot());
  assert.ok(clean);
  assert.equal(clean.devices[0].extra, undefined);
});

test('pen: XSS/control payload matrix stays inert data and oversized strings reject', () => {
  const payloads = [
    '<img src=x onerror=alert(1)>',
    '"><svg/onload=alert(2)>',
    '</script><script>alert(3)</script>',
    '\u2028\u2029javascript:alert(4)',
    'a\u0000b\u001bc\u007fd',
  ];
  for (const payload of payloads) {
    const data = replay();
    data.label = payload;
    data.ground_truth_events[0].event = payload;
    data.ground_truth_segments[0].ground_truth = payload;
    const parsed = parseReplayData(data);
    assert.equal(typeof parsed.label, 'string');
    assert.ok(!/[\u0000-\u001f\u007f]/.test(parsed.ground_truth_events[0].event));
    assert.ok(parsed.label.length <= payload.length);
  }
  const long = replay();
  long.decisions[0].ground_truth = 'x'.repeat(65);
  assert.throws(() => parseReplayData(long), ReplayValidationError);
  const longBanner = replay();
  longBanner.honesty = 'y'.repeat(301);
  assert.throws(() => parseReplayData(longBanner), ReplayValidationError);
});

test('pen: hostile numeric/array boundaries fail closed without hanging', () => {
  const cases = [
    d => { d.decisions[0].anomaly_score = NaN; },
    d => { d.decisions[0].mean_shift = Infinity; },
    d => { d.decisions[0].features.mean_rssi = -Infinity; },
    d => { d.decisions[0].amplitudes = []; },
    d => { d.decisions[0].amplitudes = [20, 21, 22]; },
    d => { d.decisions[0].amplitudes = ['20', 21]; },
    d => { d.decisions = new Array(20001).fill(d.decisions[0]); },
    d => { d.ground_truth_events = new Array(2001).fill(d.ground_truth_events[0]); },
    d => { d.ground_truth_segments = new Array(257).fill(d.ground_truth_segments[0]); },
    d => { d.baseline_mean_amplitude = Array(257).fill(1); },
    d => { d.duration_s = 86401; },
    d => { d.calibration_s = 601; },
    d => { d.seed = 1e13; },
    d => { d.detection_events[0].classification = 'constructor'; },
  ];
  for (const mutate of cases) {
    const data = replay();
    mutate(data);
    assert.throws(() => parseReplayData(data), ReplayValidationError);
  }
});

test('pen: hostile snapshot fields/labels reject or sanitize; no unsafe sink patterns added', async () => {
  const bad = snapshot();
  bad.devices[0].room = 'R'.repeat(49);
  assert.equal(parseSnapshot(bad), null);
  const bad2 = snapshot();
  bad2.devices[0].connection_state = 'hasOwnProperty';
  assert.equal(parseSnapshot(bad2), null);
  const bad3 = snapshot();
  bad3.events = new Array(5000).fill(bad3.events[0]);
  assert.equal(parseSnapshot(bad3), null);

  const forbidden = [
    /dangerouslySetInnerHTML/, /\.innerHTML\s*=/, /\.outerHTML\s*=/,
    /document\.write\s*\(/, /insertAdjacentHTML\s*\(/, /\beval\s*\(/,
    /new\s+Function\s*\(/, /\.srcdoc\s*=/, /document\.cookie\s*=/,
  ];
  async function walk(dir) {
    const out = [];
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...await walk(full));
      else if (/\.(ts|tsx|js|jsx|mjs)$/.test(entry.name)) out.push(full);
    }
    return out;
  }
  const hits = [];
  for (const file of await walk(path.resolve('src'))) {
    const text = await readFile(file, 'utf8');
    for (const pattern of forbidden) {
      if (pattern.test(text)) hits.push(`${path.relative('src', file)}: ${pattern}`);
    }
  }
  assert.deepEqual(hits, []);
});
