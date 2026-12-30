import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSnapshot } from '../src/sim/snapshot.ts';

function valid() {
  return {
    source: 'esp32',
    rejected: 0,
    calibration_frames: 200,
    devices: [{
      id: 'CSI-01', name: 'Sofa', room: 'Living room', state: 'empty',
      age: 0.1, score: 0.12, rssi: -45, frames: 250, calibrated: true,
      buffered: 100, connection_state: 'connected_live', time_in_state_s: 3.2,
      last_frame_age_s: 0.1, frames_per_second: 20, ever_connected: true, reconnects: 0,
    }],
    events: [{
      id: 'CSI-01', name: 'Sofa', room: 'Living room', state: 'empty', age: 0.1,
      kind: 'detection', connection_state: 'connected_live', previous_state: 'calibrating',
    }],
  };
}

test('accepts a valid snapshot and strips unknown properties', () => {
  const raw: any = valid();
  (raw.devices[0] as any).extra = '<script>';
  const parsed = parseSnapshot(raw);
  assert.ok(parsed);
  assert.equal(parsed.devices.length, 1);
  assert.equal((parsed.devices[0] as any).extra, undefined);
  assert.equal(parsed.devices[0].connection_state, 'connected_live');
});

test('rejects malformed devices, wrong types and oversized payloads', () => {
  const mutations: Array<(d: any) => void> = [
    d => { d.devices = null; },
    d => { d.devices = 'x'; },
    d => { d.devices[0].score = 'nan'; },
    d => { d.devices[0].rssi = Infinity; },
    d => { d.devices[0].frames = -1; },
    d => { d.devices[0].calibrated = 'yes'; },
    d => { d.devices[0].connection_state = '__proto__'; },
    d => { d.devices[0].connection_state = 'toString'; },
    d => { d.devices[0].id = 'bad id'; },
    d => { delete d.calibration_frames; },
    d => { d.source = 'attacker'; },
    d => { d.events[0].connection_state = 'constructor'; },
    d => { d.events = new Array(1001).fill(d.events[0]); },
    d => { d.devices = new Array(257).fill(d.devices[0]); },
  ];
  for (const mutate of mutations) {
    const raw = valid();
    mutate(raw);
    assert.equal(parseSnapshot(raw), null);
  }
});

test('bounds string lengths and handles null optional numbers', () => {
  const ok = valid();
  ok.devices[0].last_frame_age_s = null as any;
  ok.devices[0].frames_per_second = null as any;
  assert.ok(parseSnapshot(ok));
  const long = valid();
  long.devices[0].room = 'r'.repeat(49);
  assert.equal(parseSnapshot(long), null);
});
