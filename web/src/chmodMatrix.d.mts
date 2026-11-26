export type ChmodRole = 'owner' | 'group' | 'other';
export type ChmodBit = 'r' | 'w' | 'x';
export type ChmodTriad = { r: boolean; w: boolean; x: boolean };
export type ChmodMatrix = {
  special: number;
  owner: ChmodTriad;
  group: ChmodTriad;
  other: ChmodTriad;
};

export function normalizeOctalMode(raw: string): string | null;
export function octalToMatrix(raw: string): ChmodMatrix | null;
export function matrixToOctal(matrix: ChmodMatrix): string;
export function matrixToSymbolic(matrix: ChmodMatrix): string;
export function toggleMatrixBit(
  matrix: ChmodMatrix,
  role: ChmodRole,
  bit: ChmodBit,
  checked: boolean,
): ChmodMatrix;
