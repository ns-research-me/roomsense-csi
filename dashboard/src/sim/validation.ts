/**
 * Shared device-label validation (pure module, no React/DOM) so Node tests and
 * the dashboard use one rule set.  Must stay aligned with Python
 * `csi.rooms.devices_from_json`: ID `[A-Za-z0-9_-]{1,32}`, labels trimmed to
 * 1..48 Unicode code points, every character printable.
 *
 * Python `str.isprintable()` allows ASCII space but rejects Cc/Cf/Cs/Co/Cn
 * AND separators Zl/Zp and non-ASCII Zs (NBSP, U+2028, U+3000, ...).  The old
 * JS `/\p{C}/u` check accepted U+00A0/U+2028/U+3000 and counted UTF-16 code
 * units, so the dashboard could export rooms.json that Python rejected.
 */
export interface DeviceLike {
  id: string;
  room: string;
  name: string;
}

const DEVICE_ID = /^[A-Za-z0-9_-]{1,32}$/;

function isAllowedLabelChar(ch: string): boolean {
  if (/\p{C}/u.test(ch) || /\p{Zl}/u.test(ch) || /\p{Zp}/u.test(ch)) return false;
  if (/\p{Zs}/u.test(ch) && ch !== ' ') return false;
  return true;
}

export function isValidLabel(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  const points = Array.from(trimmed);
  return points.length >= 1 && points.length <= 48 && points.every(isAllowedLabelChar);
}

export function validate(d: DeviceLike, others: DeviceLike[]): string {
  if (!DEVICE_ID.test(d.id)) return 'Use 1–32 letters, digits, dashes or underscores for the ID.';
  if (others.some(o => o.id.toLowerCase() === d.id.toLowerCase())) return 'That device ID is already in use.';
  if (![d.room, d.name].every(isValidLabel))
    return 'Enter a room and device name of up to 48 characters each.';
  return '';
}
