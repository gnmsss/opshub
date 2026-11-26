const OCTAL_3_RE = /^[0-7]{3}$/;
const OCTAL_4_RE = /^[0-7]{4}$/;

/**
 * Normalize an octal permission string ("755" or "0755") into a 4-digit octal
 * representation ("0755"). Returns null when the input is invalid.
 */
export function normalizeOctalMode(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (OCTAL_3_RE.test(trimmed)) return `0${trimmed}`;
  if (OCTAL_4_RE.test(trimmed)) return trimmed;
  return null;
}

function digitToTriad(digit) {
  return {
    r: (digit & 4) !== 0,
    w: (digit & 2) !== 0,
    x: (digit & 1) !== 0,
  };
}

function triadToDigit(triad) {
  return (triad.r ? 4 : 0) + (triad.w ? 2 : 0) + (triad.x ? 1 : 0);
}

/**
 * Convert an octal mode string ("0755" / "755") to a 3x3 rwx permission matrix.
 * Returns null if the mode string is invalid.
 */
export function octalToMatrix(raw) {
  const norm = normalizeOctalMode(raw);
  if (!norm) return null;
  const special = parseInt(norm[0], 8);
  const owner = parseInt(norm[1], 8);
  const group = parseInt(norm[2], 8);
  const other = parseInt(norm[3], 8);
  return {
    special,
    owner: digitToTriad(owner),
    group: digitToTriad(group),
    other: digitToTriad(other),
  };
}

/**
 * Convert a 3x3 rwx permission matrix back to a 4-digit octal string ("0755").
 */
export function matrixToOctal(matrix) {
  const special = Number.isInteger(matrix?.special) && matrix.special >= 0 && matrix.special <= 7 ? matrix.special : 0;
  const owner = triadToDigit(matrix.owner);
  const group = triadToDigit(matrix.group);
  const other = triadToDigit(matrix.other);
  return `${special}${owner}${group}${other}`;
}

/**
 * Convert a 3x3 rwx permission matrix to a 9-character symbolic string (e.g. "rwxr-xr-x").
 */
export function matrixToSymbolic(matrix) {
  const fmt = (t) => `${t.r ? 'r' : '-'}${t.w ? 'w' : '-'}${t.x ? 'x' : '-'}`;
  return `${fmt(matrix.owner)}${fmt(matrix.group)}${fmt(matrix.other)}`;
}

/**
 * Return a new permission matrix with a single role/bit toggled.
 */
export function toggleMatrixBit(matrix, role, bit, checked) {
  return {
    special: matrix.special ?? 0,
    owner: { ...matrix.owner },
    group: { ...matrix.group },
    other: { ...matrix.other },
    [role]: {
      ...matrix[role],
      [bit]: Boolean(checked),
    },
  };
}
