import assert from 'node:assert/strict';
import test from 'node:test';
import {
  matrixToOctal,
  matrixToSymbolic,
  normalizeOctalMode,
  octalToMatrix,
  toggleMatrixBit,
} from '../src/chmodMatrix.mjs';

test('normalizeOctalMode normalizes 3-digit and 4-digit octal strings and rejects invalid inputs', () => {
  assert.equal(normalizeOctalMode('755'), '0755');
  assert.equal(normalizeOctalMode('0755'), '0755');
  assert.equal(normalizeOctalMode(' 644 '), '0644');
  assert.equal(normalizeOctalMode('4755'), '4755');
  assert.equal(normalizeOctalMode('0000'), '0000');

  for (const bad of ['', '75', '07555', '0888', 'rwx', '075a', null, undefined]) {
    assert.equal(normalizeOctalMode(bad), null, `expected ${String(bad)} to be invalid`);
  }
});

test('octal <-> 3x3 rwx matrix <-> symbolic round-trips common file modes', () => {
  const cases = [
    ['0755', 'rwxr-xr-x'],
    ['0644', 'rw-r--r--'],
    ['0600', 'rw-------'],
    ['0777', 'rwxrwxrwx'],
    ['0000', '---------'],
    ['750', 'rwxr-x---'],
  ];

  for (const [input, expectedSymbolic] of cases) {
    const matrix = octalToMatrix(input);
    assert.ok(matrix, `expected valid matrix for ${input}`);
    assert.equal(matrixToSymbolic(matrix), expectedSymbolic);
    assert.equal(matrixToOctal(matrix), normalizeOctalMode(input));
  }
});

test('toggleMatrixBit updates a single permission bit without mutating original matrix', () => {
  const start = octalToMatrix('0644');
  assert.ok(start);
  const withExec = toggleMatrixBit(start, 'owner', 'x', true);
  assert.equal(matrixToOctal(start), '0644');
  assert.equal(matrixToOctal(withExec), '0744');
  assert.equal(matrixToSymbolic(withExec), 'rwxr--r--');

  const withGroupExec = toggleMatrixBit(withExec, 'group', 'x', true);
  const withOtherExec = toggleMatrixBit(withGroupExec, 'other', 'x', true);
  assert.equal(matrixToOctal(withOtherExec), '0755');
  assert.equal(matrixToSymbolic(withOtherExec), 'rwxr-xr-x');
});
