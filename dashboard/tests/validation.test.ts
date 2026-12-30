import test from 'node:test';
import assert from 'node:assert/strict';
import { isValidLabel, validate } from '../src/sim/validation.ts';

const base = { id: 'CSI-01', name: 'Sofa', room: 'Living room' };

test('accepts printable Unicode names and astral emoji counted as code points', () => {
  for (const label of ['Café 传感器', '🚪 Front', '<img src=x onerror=alert(1)>',
    'A' + '🚪'.repeat(47)]) {
    assert.equal(isValidLabel(label), true, label);
    assert.equal(validate({ ...base, name: label, room: 'Office' }, []), '', label);
  }
});

test('rejects Unicode separators/format chars exactly like Python isprintable()', () => {
  for (const label of ['a\u00a0b', 'a\u2028b', 'a\u2029b', 'a\u3000b',
    'a\u200bb', '👩\u200d💻', 'a\tb', 'a\u0000b', '']) {
    assert.equal(isValidLabel(label), false, JSON.stringify(label));
    assert.notEqual(validate({ ...base, name: label }, []), '', JSON.stringify(label));
  }
  assert.equal(isValidLabel('A' + '🚪'.repeat(48)), false); // 49 code points
  assert.equal(isValidLabel('   Sofa   '), true); // trimmed like server
});

test('keeps ID and duplicate rules', () => {
  assert.notEqual(validate({ ...base, id: 'bad id' }, []), '');
  assert.notEqual(validate({ ...base, id: 'csi-01' }, [{ ...base, id: 'CSI-01' }]), '');
  assert.equal(validate({ ...base, id: 'CSI-02' }, [{ ...base, id: 'CSI-01' }]), '');
});
