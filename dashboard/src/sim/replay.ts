/**
 * Runtime validation for Replay mode data (replay-run.json or the embedded
 * recording in RoomSense-CSI.html).  Everything rendered by ReplayPanel goes
 * through parseReplayData first: malformed, oversized, non-finite or
 * wrong-typed files fail closed with a ReplayValidationError instead of
 * crashing the React tree or the canvas effects.
 *
 * Strings remain untrusted data -- React escapes them at render time; here
 * they are only type-checked, control-stripped, and length-capped.
 */

export type ReplayClass =
  | 'empty'
  | 'presence_still'
  | 'movement'
  | 'intrusion_alert'
  | 'device_anomaly';

export interface Decision {
  t: number;
  classification: ReplayClass;
  anomaly_score: number;
  mean_shift: number;
  rssi_shift_db: number;
  confidence: number;
  features: {
    relative_variance: number;
    motion_energy: number;
    step_change: number;
    breathing_band_ratio: number;
    motion_band_ratio: number;
    dominant_frequency_hz: number;
    mean_rssi: number;
  };
  ground_truth: string;
  amplitudes: number[];
}

export interface ReplayData {
  label: string;
  honesty: string;
  seed: number;
  duration_s: number;
  calibration_s: number;
  baseline_mean_amplitude: number[];
  ground_truth_segments: {
    start_s: number; end_s: number; ground_truth: string;
  }[];
  ground_truth_events: { t: number; event: string }[];
  detection_events: {
    t: number; classification: string; anomaly_score: number;
    ground_truth: string;
  }[];
  metrics_summary: {
    overall_accuracy_all: number;
    quiet_decisions_scored: number;
    overall_accuracy_grace_excluded: number;
    false_alerts_quiet: number;
  };
  decisions: Decision[];
}

export class ReplayValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReplayValidationError';
  }
}

const CLASSES = new Set<string>([
  'empty', 'presence_still', 'movement', 'intrusion_alert', 'device_anomaly',
]);
const MAX_DURATION_S = 86400;
const MAX_DECISIONS = 20000;
const MAX_SEGMENTS = 256;
const MAX_EVENTS = 2000;
const MAX_AMPLITUDES = 256;

function fail(path: string, message: string): never {
  throw new ReplayValidationError(`${path}: ${message}`);
}

function asObject(value: unknown, path: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    fail(path, 'expected an object');
  }
  return value as Record<string, unknown>;
}

function asArray(value: unknown, path: string, max: number): unknown[] {
  if (!Array.isArray(value)) fail(path, 'expected an array');
  if (value.length > max) fail(path, `more than ${max} entries`);
  return value;
}

function asNumber(value: unknown, path: string, low: number, high: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    fail(path, 'expected a finite number');
  }
  if (value < low || value > high) fail(path, 'number out of range');
  return value;
}

function asString(value: unknown, path: string, max: number): string {
  if (typeof value !== 'string') fail(path, 'expected a string');
  if (value.length > max) fail(path, `string longer than ${max} characters`);
  // Strip control characters; keep markup characters as inert data (React
  // renders them as text, never as HTML).
  return value.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
}

function asClass(value: unknown, path: string): ReplayClass {
  if (typeof value !== 'string' || !CLASSES.has(value)) {
    fail(path, 'unknown classification');
  }
  return value as ReplayClass;
}

function numberArray(value: unknown, path: string, max: number): number[] {
  const raw = asArray(value, path, max);
  return raw.map((item, i) => asNumber(item, `${path}[${i}]`, -1e6, 1e6));
}

export function parseReplayData(input: unknown): ReplayData {
  const root = asObject(input, 'replay');
  const label = asString(root.label, 'label', 300);
  const honesty = asString(root.honesty, 'honesty', 300);
  const seed = asNumber(root.seed, 'seed', -1e12, 1e12);
  const duration_s = asNumber(root.duration_s, 'duration_s', 0.001, MAX_DURATION_S);
  const calibration_s = asNumber(root.calibration_s, 'calibration_s', 0, duration_s);

  const baselineRaw = numberArray(root.baseline_mean_amplitude,
    'baseline_mean_amplitude', MAX_AMPLITUDES);
  if (baselineRaw.length < 1) fail('baseline_mean_amplitude', 'must not be empty');
  if (baselineRaw.some(v => v < 0)) fail('baseline_mean_amplitude', 'must be non-negative');

  const segmentRaw = asArray(root.ground_truth_segments, 'ground_truth_segments', MAX_SEGMENTS);
  const ground_truth_segments = segmentRaw.map((item, i) => {
    const seg = asObject(item, `ground_truth_segments[${i}]`);
    const start_s = asNumber(seg.start_s, `ground_truth_segments[${i}].start_s`, 0, duration_s);
    const end_s = asNumber(seg.end_s, `ground_truth_segments[${i}].end_s`, 0, duration_s);
    if (end_s < start_s) fail(`ground_truth_segments[${i}]`, 'end precedes start');
    return {
      start_s, end_s,
      ground_truth: asString(seg.ground_truth, `ground_truth_segments[${i}].ground_truth`, 64),
    };
  });

  const truthEventRaw = asArray(root.ground_truth_events, 'ground_truth_events', MAX_EVENTS);
  const ground_truth_events = truthEventRaw.map((item, i) => {
    const ev = asObject(item, `ground_truth_events[${i}]`);
    return {
      t: asNumber(ev.t, `ground_truth_events[${i}].t`, 0, duration_s),
      event: asString(ev.event, `ground_truth_events[${i}].event`, 64),
    };
  });

  const detectionRaw = asArray(root.detection_events, 'detection_events', MAX_EVENTS);
  const detection_events = detectionRaw.map((item, i) => {
    const ev = asObject(item, `detection_events[${i}]`);
    return {
      t: asNumber(ev.t, `detection_events[${i}].t`, 0, duration_s),
      classification: asClass(ev.classification, `detection_events[${i}].classification`),
      anomaly_score: asNumber(ev.anomaly_score, `detection_events[${i}].anomaly_score`, -1e9, 1e9),
      ground_truth: asString(ev.ground_truth, `detection_events[${i}].ground_truth`, 64),
    };
  });

  const metrics = asObject(root.metrics_summary, 'metrics_summary');
  const metrics_summary = {
    overall_accuracy_all: asNumber(metrics.overall_accuracy_all,
      'metrics_summary.overall_accuracy_all', -1e6, 1e6),
    quiet_decisions_scored: asNumber(metrics.quiet_decisions_scored,
      'metrics_summary.quiet_decisions_scored', 0, 1e9),
    overall_accuracy_grace_excluded: asNumber(metrics.overall_accuracy_grace_excluded,
      'metrics_summary.overall_accuracy_grace_excluded', -1e6, 1e6),
    false_alerts_quiet: asNumber(metrics.false_alerts_quiet,
      'metrics_summary.false_alerts_quiet', 0, 1e9),
  };

  const decisionRaw = asArray(root.decisions, 'decisions', MAX_DECISIONS);
  if (decisionRaw.length < 1) fail('decisions', 'must not be empty');
  const decisions: Decision[] = decisionRaw.map((item, i) => {
    const d = asObject(item, `decisions[${i}]`);
    const f = asObject(d.features, `decisions[${i}].features`);
    const amplitudes = numberArray(d.amplitudes, `decisions[${i}].amplitudes`, MAX_AMPLITUDES);
    if (amplitudes.length !== baselineRaw.length) {
      fail(`decisions[${i}].amplitudes`, 'length differs from baseline');
    }
    return {
      t: asNumber(d.t, `decisions[${i}].t`, 0, duration_s),
      classification: asClass(d.classification, `decisions[${i}].classification`),
      anomaly_score: asNumber(d.anomaly_score, `decisions[${i}].anomaly_score`, -1e9, 1e9),
      mean_shift: asNumber(d.mean_shift, `decisions[${i}].mean_shift`, -1e9, 1e9),
      rssi_shift_db: asNumber(d.rssi_shift_db, `decisions[${i}].rssi_shift_db`, -1e6, 1e6),
      confidence: asNumber(d.confidence, `decisions[${i}].confidence`, -1e6, 1e6),
      features: {
        relative_variance: asNumber(f.relative_variance,
          `decisions[${i}].features.relative_variance`, -1e9, 1e9),
        motion_energy: asNumber(f.motion_energy,
          `decisions[${i}].features.motion_energy`, -1e9, 1e9),
        step_change: asNumber(f.step_change,
          `decisions[${i}].features.step_change`, -1e9, 1e9),
        breathing_band_ratio: asNumber(f.breathing_band_ratio,
          `decisions[${i}].features.breathing_band_ratio`, -1e9, 1e9),
        motion_band_ratio: asNumber(f.motion_band_ratio,
          `decisions[${i}].features.motion_band_ratio`, -1e9, 1e9),
        dominant_frequency_hz: asNumber(f.dominant_frequency_hz,
          `decisions[${i}].features.dominant_frequency_hz`, -1e9, 1e9),
        mean_rssi: asNumber(f.mean_rssi,
          `decisions[${i}].features.mean_rssi`, -1e9, 1e9),
      },
      ground_truth: asString(d.ground_truth, `decisions[${i}].ground_truth`, 64),
      amplitudes,
    };
  });
  // Replay selection walks decisions in time order; sort instead of trusting
  // file order so a shuffled file cannot silently show the wrong state.
  decisions.sort((a, b) => a.t - b.t);

  return {
    label, honesty, seed, duration_s, calibration_s,
    baseline_mean_amplitude: baselineRaw,
    ground_truth_segments, ground_truth_events, detection_events,
    metrics_summary, decisions,
  };
}
