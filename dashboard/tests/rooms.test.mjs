import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

// Node harness for the dashboard device Site (two tabs / rapid edits chaos).
const store = new Map();
globalThis.localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => { store.set(k, String(v)); },
  removeItem: (k) => { store.delete(k); },
};
globalThis.location = { search: '' };

const temp = await mkdtemp(path.join(tmpdir(), 'csi-rooms-test-'));
const outfile = path.join(temp, 'rooms.mjs');
await build({
  entryPoints: ['src/sim/rooms.ts'], bundle: true, format: 'esm',
  platform: 'node', outfile, logLevel: 'silent',
});
const { Site, validate } = await import(pathToFileURL(outfile).href);
test.after(async () => { await rm(temp, { recursive: true, force: true }); });

test('two dashboard tabs editing simultaneously: last writer wins without corruption', () => {
  store.clear();
  const tabA = new Site();
  const tabB = new Site(); // both loaded defaults before either saved
  assert.equal(tabA.sensors.length, 4);
  tabA.configure({ id: 'CSI-05', name: 'Tab A sensor', room: 'Office' });
  tabB.configure({ id: 'CSI-06', name: 'Tab B sensor', room: 'Office' });
  const stored = JSON.parse(store.get('csi.devices.v1'));
  // Documented last-write-wins semantics (no cross-tab merge): B overwrote A's
  // new device, but storage remains a complete valid config array.
  assert.equal(stored.length, 5);
  assert.ok(stored.some(d => d.id === 'CSI-06'));
  assert.ok(!stored.some(d => d.id === 'CSI-05'));
  for (let i = 0; i < stored.length; i++) {
    assert.equal(validate(stored[i], stored.slice(0, i)), '');
  }
  // A fresh tab reloads the stored config cleanly.
  const fresh = new Site();
  assert.equal(fresh.sensors.length, 5);
  assert.equal(fresh.sensors.at(-1).config.id, 'CSI-06');
});

test('rapid configure/change/calibrate/advance edits while streaming stay valid', () => {
  store.clear();
  const site = new Site();
  for (let i = 0; i < 30; i++) {
    const id = `CSI-${String(10 + i).padStart(2, '0')}`;
    site.configure({ id, name: `Sensor ${i}`, room: i % 2 ? 'Office' : 'Lab' });
    site.changeScenario(i % 2 ? 'walking' : 'empty');
    if (i % 3 === 0) site.calibrate();
    for (const sensor of site.sensors) sensor.advance();
  }
  const stored = JSON.parse(store.get('csi.devices.v1'));
  assert.ok(stored.length <= 34);
  for (let i = 0; i < stored.length; i++) {
    assert.equal(validate(stored[i], stored.slice(0, i)), '');
  }
  for (const sensor of site.sensors) {
    assert.ok(Number.isFinite(sensor.snapshot.result.anomalyScore));
  }
});
