// Pure TypeScript ISO/IEC 18004 QR Code encoder (Versions 1-10, EC Level M, Byte mode).
// Zero external dependencies and zero external CDN calls.

interface QrVersionSpec {
  readonly version: number;
  readonly size: number;
  readonly byteCapacity: number;
  readonly ecCodewordsPerBlock: number;
  readonly group1Blocks: number;
  readonly group1DataCodewords: number;
  readonly group2Blocks: number;
  readonly group2DataCodewords: number;
  readonly alignmentCenters: readonly number[];
}

// ISO/IEC 18004 Table 9 & Table E.1 (Error Correction Level M, Versions 1..10).
const QR_SPECS_M: readonly QrVersionSpec[] = [
  { version: 1, size: 21, byteCapacity: 14, ecCodewordsPerBlock: 10, group1Blocks: 1, group1DataCodewords: 16, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [] },
  { version: 2, size: 25, byteCapacity: 26, ecCodewordsPerBlock: 16, group1Blocks: 1, group1DataCodewords: 28, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 18] },
  { version: 3, size: 29, byteCapacity: 42, ecCodewordsPerBlock: 26, group1Blocks: 1, group1DataCodewords: 44, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 22] },
  { version: 4, size: 33, byteCapacity: 62, ecCodewordsPerBlock: 18, group1Blocks: 2, group1DataCodewords: 32, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 26] },
  { version: 5, size: 37, byteCapacity: 84, ecCodewordsPerBlock: 24, group1Blocks: 2, group1DataCodewords: 43, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 30] },
  { version: 6, size: 41, byteCapacity: 106, ecCodewordsPerBlock: 16, group1Blocks: 4, group1DataCodewords: 27, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 34] },
  { version: 7, size: 45, byteCapacity: 122, ecCodewordsPerBlock: 18, group1Blocks: 4, group1DataCodewords: 31, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 22, 38] },
  { version: 8, size: 49, byteCapacity: 152, ecCodewordsPerBlock: 22, group1Blocks: 2, group1DataCodewords: 38, group2Blocks: 2, group2DataCodewords: 39, alignmentCenters: [6, 24, 42] },
  { version: 9, size: 53, byteCapacity: 180, ecCodewordsPerBlock: 22, group1Blocks: 3, group1DataCodewords: 36, group2Blocks: 2, group2DataCodewords: 37, alignmentCenters: [6, 26, 46] },
  { version: 10, size: 57, byteCapacity: 213, ecCodewordsPerBlock: 26, group1Blocks: 4, group1DataCodewords: 43, group2Blocks: 1, group2DataCodewords: 44, alignmentCenters: [6, 28, 50] },
];

// GF(256) arithmetic tables with primitive polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1).
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255] ?? 0;
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[(GF_LOG[a] ?? 0) + (GF_LOG[b] ?? 0)] ?? 0;
}

function buildRsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i] ?? 1;
    for (let j = 0; j < poly.length; j++) {
      const coeff = poly[j] ?? 0;
      next[j] = (next[j] ?? 0) ^ coeff;
      next[j + 1] = (next[j + 1] ?? 0) ^ gfMul(coeff, factor);
    }
    poly = next;
  }
  return poly;
}

export function computeReedSolomonRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = buildRsGenerator(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = (data[i] ?? 0) ^ (rem[0] ?? 0);
    for (let j = 0; j < ecCount - 1; j++) {
      rem[j] = rem[j + 1] ?? 0;
    }
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        rem[j] = (rem[j] ?? 0) ^ gfMul(gen[j + 1] ?? 0, factor);
      }
    }
  }
  return rem;
}

function pushBits(bits: number[], value: number, count: number): void {
  for (let i = count - 1; i >= 0; i--) {
    bits.push((value >>> i) & 1);
  }
}

export function encodeQrDataCodewords(bytes: Uint8Array, spec: QrVersionSpec): Uint8Array {
  const totalDataCodewords =
    spec.group1Blocks * spec.group1DataCodewords +
    spec.group2Blocks * spec.group2DataCodewords;
  const totalDataBits = totalDataCodewords * 8;
  const bits: number[] = [];

  // Mode indicator: Byte mode = 0100.
  pushBits(bits, 0b0100, 4);
  // Character count indicator: 8 bits for Versions 1..9, 16 bits for Version 10+.
  pushBits(bits, bytes.length, spec.version <= 9 ? 8 : 16);
  for (let i = 0; i < bytes.length; i++) {
    pushBits(bits, bytes[i] ?? 0, 8);
  }
  // Terminator (up to 4 zero bits).
  const terminatorLen = Math.min(4, totalDataBits - bits.length);
  for (let i = 0; i < terminatorLen; i++) {
    bits.push(0);
  }
  // Pad to byte boundary.
  while (bits.length % 8 !== 0) {
    bits.push(0);
  }

  const out = new Uint8Array(totalDataCodewords);
  const filledBytes = bits.length / 8;
  for (let i = 0; i < filledBytes; i++) {
    let b = 0;
    for (let bit = 0; bit < 8; bit++) {
      b = (b << 1) | (bits[i * 8 + bit] ?? 0);
    }
    out[i] = b;
  }
  // Alternate pad codewords 0xEC and 0x11.
  let padToggle = true;
  for (let i = filledBytes; i < totalDataCodewords; i++) {
    out[i] = padToggle ? 0xec : 0x11;
    padToggle = !padToggle;
  }
  return out;
}

function interleaveBlocks(dataCodewords: Uint8Array, spec: QrVersionSpec): Uint8Array {
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;

  for (let i = 0; i < spec.group1Blocks; i++) {
    const blk = dataCodewords.slice(offset, offset + spec.group1DataCodewords);
    offset += spec.group1DataCodewords;
    dataBlocks.push(blk);
    ecBlocks.push(computeReedSolomonRemainder(blk, spec.ecCodewordsPerBlock));
  }
  for (let i = 0; i < spec.group2Blocks; i++) {
    const blk = dataCodewords.slice(offset, offset + spec.group2DataCodewords);
    offset += spec.group2DataCodewords;
    dataBlocks.push(blk);
    ecBlocks.push(computeReedSolomonRemainder(blk, spec.ecCodewordsPerBlock));
  }

  const maxDataLen = Math.max(spec.group1DataCodewords, spec.group2DataCodewords);
  const totalBlocks = spec.group1Blocks + spec.group2Blocks;
  const totalBytes = dataCodewords.length + totalBlocks * spec.ecCodewordsPerBlock;
  const result = new Uint8Array(totalBytes);
  let pos = 0;

  for (let col = 0; col < maxDataLen; col++) {
    for (let b = 0; b < dataBlocks.length; b++) {
      const blk = dataBlocks[b];
      if (blk && col < blk.length) {
        result[pos++] = blk[col] ?? 0;
      }
    }
  }
  for (let col = 0; col < spec.ecCodewordsPerBlock; col++) {
    for (let b = 0; b < ecBlocks.length; b++) {
      const ec = ecBlocks[b];
      if (ec && col < ec.length) {
        result[pos++] = ec[col] ?? 0;
      }
    }
  }
  return result;
}

function bchFormatBitsLevelM(maskPattern: number): number {
  // EC Level M indicator = 00; 5-bit data = (0b00 << 3) | maskPattern.
  const data = maskPattern & 0x07;
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) {
      rem ^= 0x537 << (i - 10);
    }
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function golayVersionBits(version: number): number {
  let rem = version << 12;
  for (let i = 17; i >= 12; i--) {
    if ((rem >>> i) & 1) {
      rem ^= 0x1f25 << (i - 12);
    }
  }
  return (version << 12) | rem;
}

function maskCondition(mask: number, row: number, col: number): boolean {
  switch (mask) {
    case 0:
      return (row + col) % 2 === 0;
    case 1:
      return row % 2 === 0;
    case 2:
      return col % 3 === 0;
    case 3:
      return (row + col) % 3 === 0;
    case 4:
      return (Math.floor(row / 2) + Math.floor(col / 3)) % 2 === 0;
    case 5:
      return ((row * col) % 2) + ((row * col) % 3) === 0;
    case 6:
      return (((row * col) % 2) + ((row * col) % 3)) % 2 === 0;
    case 7:
      return (((row + col) % 2) + ((row * col) % 3)) % 2 === 0;
    default:
      return false;
  }
}

function evaluatePenalty(matrix: boolean[][]): number {
  const size = matrix.length;
  let penalty = 0;

  // Rule 1: Adjacent modules in row/column with same color (>= 5).
  for (let r = 0; r < size; r++) {
    let runColor = matrix[r]?.[0] ?? false;
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      const cur = matrix[r]?.[c] ?? false;
      if (cur === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = cur;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c++) {
    let runColor = matrix[0]?.[c] ?? false;
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      const cur = matrix[r]?.[c] ?? false;
      if (cur === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = cur;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 blocks of same color.
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = matrix[r]?.[c] ?? false;
      if (
        (matrix[r]?.[c + 1] ?? false) === v &&
        (matrix[r + 1]?.[c] ?? false) === v &&
        (matrix[r + 1]?.[c + 1] ?? false) === v
      ) {
        penalty += 3;
      }
    }
  }

  // Rule 3: Finder-like 1:1:3:1:1 patterns (10111010000 or 00001011101).
  const p1 = [true, false, true, true, true, false, true, false, false, false, false];
  const p2 = [false, false, false, false, true, false, true, true, true, false, true];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c <= size - 11; c++) {
      let m1 = true;
      let m2 = true;
      for (let k = 0; k < 11; k++) {
        const v = matrix[r]?.[c + k] ?? false;
        if (v !== p1[k]) m1 = false;
        if (v !== p2[k]) m2 = false;
      }
      if (m1 || m2) penalty += 40;
    }
  }
  for (let c = 0; c < size; c++) {
    for (let r = 0; r <= size - 11; r++) {
      let m1 = true;
      let m2 = true;
      for (let k = 0; k < 11; k++) {
        const v = matrix[r + k]?.[c] ?? false;
        if (v !== p1[k]) m1 = false;
        if (v !== p2[k]) m2 = false;
      }
      if (m1 || m2) penalty += 40;
    }
  }

  // Rule 4: Dark/light balance.
  let darkCount = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (matrix[r]?.[c]) darkCount++;
    }
  }
  const total = size * size;
  const pct = (darkCount * 100) / total;
  const k = Math.floor(Math.abs(pct - 50) / 5);
  penalty += k * 10;

  return penalty;
}

export interface QrMatrixResult {
  readonly version: number;
  readonly size: number;
  readonly quietZone: number;
  readonly maskPattern: number;
  readonly modules: readonly (readonly boolean[])[];
  readonly svgPath: string;
}

export function encodeQrMatrix(text: string): QrMatrixResult {
  const bytes = new TextEncoder().encode(text);
  const spec = QR_SPECS_M.find((s) => bytes.length <= s.byteCapacity);
  if (!spec) {
    throw new Error(`QR payload exceeds Version 10-M capacity (${bytes.length} > 213 bytes)`);
  }

  const size = spec.size;
  const dataCodewords = encodeQrDataCodewords(bytes, spec);
  const finalCodewords = interleaveBlocks(dataCodewords, spec);

  const modules: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const isFunction: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));

  const setFunction = (r: number, c: number, dark: boolean): void => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    const row = modules[r];
    const fRow = isFunction[r];
    if (row && fRow) {
      row[c] = dark;
      fRow[c] = true;
    }
  };

  // 1. Finder patterns (7x7) + 1-module white separators.
  const placeFinder = (top: number, left: number): void => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunction(r, c, inOuter && (onBorder || inCenter));
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  // 2. Timing patterns on row 6 and column 6.
  for (let i = 8; i < size - 8; i++) {
    const dark = i % 2 === 0;
    if (!isFunction[6]?.[i]) setFunction(6, i, dark);
    if (!isFunction[i]?.[6]) setFunction(i, 6, dark);
  }

  // 3. Alignment patterns (5x5) for Version >= 2.
  const centers = spec.alignmentCenters;
  for (let i = 0; i < centers.length; i++) {
    for (let j = 0; j < centers.length; j++) {
      const cr = centers[i] ?? 0;
      const cc = centers[j] ?? 0;
      const overlapsTopLeft = cr <= 8 && cc <= 8;
      const overlapsTopRight = cr <= 8 && cc >= size - 9;
      const overlapsBottomLeft = cr >= size - 9 && cc <= 8;
      if (overlapsTopLeft || overlapsTopRight || overlapsBottomLeft) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunction(cr + dr, cc + dc, dist === 0 || dist === 2);
        }
      }
    }
  }

  // 4. Reserve format information strips + fixed dark module at (4*version + 9, 8).
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFunction(8, i, false);
      setFunction(i, 8, false);
    }
  }
  for (let i = size - 8; i < size; i++) {
    setFunction(8, i, false);
    setFunction(i, 8, false);
  }
  setFunction(4 * spec.version + 9, 8, true);

  // 5. Version information blocks for Version >= 7.
  if (spec.version >= 7) {
    const vBits = golayVersionBits(spec.version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vBits >>> i) & 1) === 1;
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setFunction(r, c, bit);
      setFunction(c, r, bit);
    }
  }

  // 6. Place codeword bits in zigzag two-column scan skipping column 6.
  const totalCodewordBits = finalCodewords.length * 8;
  let bitIdx = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        if (isFunction[r]?.[c]) continue;
        let dark = false;
        if (bitIdx < totalCodewordBits) {
          const byteVal = finalCodewords[bitIdx >>> 3] ?? 0;
          dark = ((byteVal >>> (7 - (bitIdx & 7))) & 1) === 1;
          bitIdx++;
        }
        const row = modules[r];
        if (row) row[c] = dark;
      }
    }
    upward = !upward;
  }

  const writeFormat = (grid: boolean[][], mask: number): void => {
    const fmt = bchFormatBitsLevelM(mask);
    // Bit 14 (MSB) -> Bit 0 (LSB).
    const getBit = (idx: number): boolean => ((fmt >>> idx) & 1) === 1;

    // Copy 1: around top-left finder.
    const tlCoords: readonly (readonly [number, number])[] = [
      [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
      [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
    ];
    for (let i = 0; i < 15; i++) {
      const coord = tlCoords[i];
      if (!coord) continue;
      const [r, c] = coord;
      const row = grid[r];
      if (row) row[c] = getBit(14 - i);
    }

    // Copy 2: bottom-left (bits 14..8) and top-right (bits 7..0).
    for (let i = 0; i < 7; i++) {
      const row = grid[size - 1 - i];
      if (row) row[8] = getBit(14 - i);
    }
    for (let i = 0; i < 8; i++) {
      const row = grid[8];
      if (row) row[size - 8 + i] = getBit(7 - i);
    }
  };

  // 7. Evaluate all 8 mask patterns and pick the lowest penalty score.
  let bestMask = 0;
  let bestPenalty = Number.POSITIVE_INFINITY;
  let bestGrid: boolean[][] = modules;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = modules.map((row, r) =>
      row.map((val, c) => (isFunction[r]?.[c] ? val : maskCondition(mask, r, c) ? !val : val)),
    );
    writeFormat(candidate, mask);
    const penalty = evaluatePenalty(candidate);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestMask = mask;
      bestGrid = candidate;
    }
  }

  // 8. Build compact SVG path with 4-module quiet zone offset.
  const quietZone = 4;
  const parts: string[] = [];
  for (let r = 0; r < size; r++) {
    const row = bestGrid[r];
    if (!row) continue;
    let c = 0;
    while (c < size) {
      if (!row[c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < size && row[c]) c++;
      const width = c - start;
      parts.push(`M${start + quietZone} ${r + quietZone}h${width}v1h-${width}z`);
    }
  }

  return {
    version: spec.version,
    size,
    quietZone,
    maskPattern: bestMask,
    modules: bestGrid,
    svgPath: parts.join(''),
  };
}

/**
 * Parses either a raw pairing code (`YUE-XXXX-XX`) or a `yueguard://pair?code=...&server=...` URI.
 */
export function parsePairingInput(rawInput: string): { code: string; serverUrl?: string } {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { code: '' };
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const code = (parsed.searchParams.get('code') ?? '').trim().toUpperCase();
      const server = (parsed.searchParams.get('server') ?? '').trim();
      return server ? { code, serverUrl: server } : { code };
    } catch {
      return { code: trimmed.toUpperCase() };
    }
  }
  return { code: trimmed.toUpperCase() };
}
