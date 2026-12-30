/**
 * Runtime validation for /snapshot.json consumed by the live Receiver view.
 * The Python receiver is trusted same-origin, but a truncated/buggy/corrupt
 * response must fail closed (show "Receiver unavailable", retry) instead of
 * crashing React on undefined fields or rendering prototype-key states.
 */

export interface Reading {
  id: string;
  name: string;
  room: string;
  state: string;
  age: number | null;
  score: number | null;
  rssi: number | null;
  frames: number;
  calibrated: boolean;
  buffered: number;
  connection_state?: string;
  time_in_state_s?: number;
  last_frame_age_s?: number | null;
  frames_per_second?: number | null;
  ever_connected?: boolean;
  reconnects?: number;
}

export interface SnapshotEvent {
  id: string;
  name: string;
  room: string;
  state: string;
  age: number;
  kind?: string;
  connection_state?: string;
  previous_state?: string | null;
}

export interface Snapshot {
  source: 'simulated' | 'esp32';
  devices: Reading[];
  rejected: number;
  calibration_frames: number;
  events: SnapshotEvent[];
  system?: { state: string; live: number; total: number };
}

export const CONNECTION_STATES = new Set<string>([
  'not_connected', 'connecting', 'calibrating', 'connected_live', 'degraded', 'disconnected',
]);
const DEVICE_ID = /^[A-Za-z0-9_-]{1,32}$/;
const MAX_DEVICES = 256;
const MAX_EVENTS = 1000;

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function num(v: unknown, lo: number, hi: number): number | null {
  return typeof v === 'number' && Number.isFinite(v) && v >= lo && v <= hi ? v : null;
}
function int(v: unknown, lo: number, hi: number): number | null {
  const n = num(v, lo, hi);
  return n !== null && Number.isInteger(n) ? n : null;
}
function text(v: unknown, max: number): string | null {
  if (typeof v !== 'string' || v.length > max) return null;
  return v.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
}
function optNum(v: unknown, lo: number, hi: number): number | null | undefined {
  if (v === undefined) return undefined;
  if (v === null) return null;
  const n = num(v, lo, hi);
  return n === null ? undefined : n;
}

function parseDevice(raw: unknown): Reading | null {
  if (!isObj(raw)) return null;
  const id = text(raw.id, 32);
  const name = text(raw.name, 48);
  const room = text(raw.room, 48);
  const state = text(raw.state, 32);
  const age = raw.age === null ? null : num(raw.age, 0, 1e12);
  const score = raw.score === null ? null : num(raw.score, -1e12, 1e12);
  const rssi = raw.rssi === null ? null : num(raw.rssi, -1e4, 1e4);
  const frames = int(raw.frames, 0, 1e15);
  const buffered = int(raw.buffered, 0, 1e6);
  if (!id || !DEVICE_ID.test(id) || name === null || !name || room === null || !room
      || state === null || !state || age === null && raw.age !== null || score === null && raw.score !== null
      || rssi === null && raw.rssi !== null || frames === null || buffered === null
      || typeof raw.calibrated !== 'boolean') return null;
  const device: Reading = {
    id, name, room, state, age, score, rssi, frames, buffered, calibrated: raw.calibrated,
  };
  if (raw.connection_state !== undefined) {
    const cs = text(raw.connection_state, 32);
    if (cs === null || !CONNECTION_STATES.has(cs)) return null;
    device.connection_state = cs;
  }
  const tis = optNum(raw.time_in_state_s, 0, 1e12);
  if (raw.time_in_state_s !== undefined && tis === undefined) return null;
  if (tis !== undefined) device.time_in_state_s = tis as number;
  const lfa = optNum(raw.last_frame_age_s, 0, 1e12);
  if (raw.last_frame_age_s !== undefined && lfa === undefined) return null;
  if (lfa !== undefined) device.last_frame_age_s = lfa;
  const fps = optNum(raw.frames_per_second, 0, 1e9);
  if (raw.frames_per_second !== undefined && fps === undefined) return null;
  if (fps !== undefined) device.frames_per_second = fps;
  if (raw.ever_connected !== undefined) {
    if (typeof raw.ever_connected !== 'boolean') return null;
    device.ever_connected = raw.ever_connected;
  }
  if (raw.reconnects !== undefined) {
    const r = int(raw.reconnects, 0, 1e9);
    if (r === null) return null;
    device.reconnects = r;
  }
  return device;
}

function parseEvent(raw: unknown): SnapshotEvent | null {
  if (!isObj(raw)) return null;
  const id = text(raw.id, 32);
  const name = text(raw.name, 48);
  const room = text(raw.room, 48);
  const state = text(raw.state, 32);
  const age = num(raw.age, 0, 1e12);
  if (!id || !name || !room || !state || age === null) return null;
  const event: SnapshotEvent = { id, name, room, state, age };
  if (raw.kind !== undefined) {
    const kind = text(raw.kind, 32);
    if (kind === null) return null;
    event.kind = kind;
  }
  if (raw.connection_state !== undefined) {
    const cs = text(raw.connection_state, 32);
    if (cs === null || !CONNECTION_STATES.has(cs)) return null;
    event.connection_state = cs;
  }
  if (raw.previous_state !== undefined) {
    if (raw.previous_state === null) event.previous_state = null;
    else {
      const prev = text(raw.previous_state, 32);
      if (prev === null || !CONNECTION_STATES.has(prev)) return null;
      event.previous_state = prev;
    }
  }
  return event;
}

export function parseSnapshot(input: unknown): Snapshot | null {
  if (!isObj(input)) return null;
  if (input.source !== 'simulated' && input.source !== 'esp32') return null;
  if (!Array.isArray(input.devices) || input.devices.length > MAX_DEVICES) return null;
  if (!Array.isArray(input.events) || input.events.length > MAX_EVENTS) return null;
  const rejected = num(input.rejected, 0, 1e15);
  const calibration_frames = int(input.calibration_frames, 1, 100000);
  if (rejected === null || calibration_frames === null) return null;
  const devices: Reading[] = [];
  for (const raw of input.devices) {
    const d = parseDevice(raw);
    if (!d) return null;
    devices.push(d);
  }
  const events: SnapshotEvent[] = [];
  for (const raw of input.events) {
    const e = parseEvent(raw);
    if (!e) return null;
    events.push(e);
  }
  return { source: input.source, devices, rejected, calibration_frames, events };
}
