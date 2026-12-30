import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

// Bundle the pure TS simulator+detector once for these regression tests.
const temp = await mkdtemp(path.join(tmpdir(), 'csi-detector-test-'));
const outfile = path.join(temp, 'sim.mjs');
await build({
  stdin: {
    contents: "export { Detector, BaselineCalibrator } from './src/sim/detector.ts'; export { CsiSimulator } from './src/sim/simulator.ts';",
    resolveDir: process.cwd(), loader: 'ts',
  },
  bundle: true, format: 'esm', platform: 'node', outfile, logLevel: 'silent',
});
const { Detector, BaselineCalibrator, CsiSimulator } =
  await import(pathToFileURL(outfile).href);
test.after(async () => { await rm(temp, { recursive: true, force: true }); });

function makeDetector(id = 'CSI-01') {
  const sim = new CsiSimulator(id);
  const pre = [];
  for (let i = 0; i < 240; i++) pre.push(sim.next(1 / 15));
  const cal = new BaselineCalibrator();
  for (const f of pre) cal.add(f);
  const detector = new Detector(cal.finish());
  for (const f of pre) detector.update(f, 1 / 15);
  return { sim, detector };
}

test('dashboard simulator scenarios still classify as labelled', () => {
  for (const [scenario, expected] of [
    ['empty', 'empty'], ['presence', 'presence'], ['walking', 'movement'],
    ['intrusion', 'intrusion'], ['device-anomaly', 'device-anomaly'],
  ]) {
    const { sim, detector } = makeDetector();
    sim.setScenario(scenario);
    let raised = false;
    for (let i = 0; i < 300; i++) {
      const r = detector.update(sim.next(1 / 15), 1 / 15);
      if (r.alertActive) raised = true;
    }
    assert.equal(detector.current, expected, scenario);
    assert.equal(raised, scenario === 'intrusion', `${scenario} alert latch`);
  }
});

test('packet-loss walking is not misclassified as intrusion', () => {
  const { sim, detector } = makeDetector();
  sim.setScenario('walking');
  let previousT = null;
  let raised = false;
  let t = 0;
  for (let i = 0; i < 360; i++) {
    const frame = sim.next(1 / 15);
    t += 1 / 15;
    if (i % 7 === 3) continue;  // drop every 7th frame
    const dt = previousT === null ? 1 / 15 : t - previousT;
    previousT = t;
    const r = detector.update({ ...frame, t }, Math.max(1 / 200, dt));
    if (r.alertActive) raised = true;
  }
  assert.equal(raised, false);
  assert.equal(detector.current, 'movement');
});

test('severe packet loss (2 of 3 walking frames dropped) is not intrusion', () => {
  const { sim, detector } = makeDetector();
  sim.setScenario('walking');
  let previousT = null;
  let raised = false;
  let t = 0;
  for (let i = 0; i < 900; i++) {
    const frame = sim.next(1 / 15);
    t += 1 / 15;
    if (i % 3 !== 0) continue;  // deliver one frame per 0.2 s
    const dt = previousT === null ? 1 / 15 : t - previousT;
    previousT = t;
    const r = detector.update({ ...frame, t }, Math.max(1 / 200, dt));
    if (r.alertActive) raised = true;
  }
  assert.equal(raised, false);
  assert.equal(detector.current, 'movement');
});

test('static jump with rising RSSI (Python signature) is a device anomaly', () => {
  const { detector } = makeDetector();
  let current = null;
  for (let i = 0; i < 300; i++) {
    const amps = new Float32Array(64);
    for (let k = 0; k < 64; k++) {
      amps[k] = (1.0 + 0.15 * Math.sin(k * 0.4)) * (i < 10 ? 1.0 : 1.25);
    }
    current = detector.update({
      t: i / 20, amplitudes: amps, rssi: i < 10 ? -45 : -37,
      noiseFloor: -95, seq: i,
    }, 1 / 20);
  }
  assert.equal(current.classification, 'device-anomaly');
  assert.equal(current.alertActive, false);
});
