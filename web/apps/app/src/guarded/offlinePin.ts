// Pure-TypeScript RFC 9106 Argon2id PHC verifier & 3-strike exponential PIN lockout engine.
// Zero external dependencies; matches backend/internal/auth/password.go,
// backend/internal/agent/pin_verify.go, and Android GuardianPinVerifier.kt.

export const MAX_PIN_FAILURES_BEFORE_LOCKOUT = 3;
export const PIN_LOCKOUT_DURATIONS_SEC: readonly [number, number, number] = [30, 120, 600];
export const MAX_ARGON2_MEMORY_KIB = 262_144; // 256 MiB OOM safety cap

// --- BLAKE2b-512 (RFC 7693) using 32-bit Uint32Array hi/lo arithmetic ---

const BLAKE2B_IV_LO = new Uint32Array([
  0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1,
  0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179,
]);

const BLAKE2B_IV_HI = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const BLAKE2B_SIGMA: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const B2_V_LO = new Uint32Array(16);
const B2_V_HI = new Uint32Array(16);
const B2_M_LO = new Uint32Array(16);
const B2_M_HI = new Uint32Array(16);

function b2G(
  a: number,
  b: number,
  c: number,
  d: number,
  xIdx: number,
  yIdx: number,
): void {
  // v[a] = v[a] + v[b] + m[x]
  let lo = B2_V_LO[a]! + B2_V_LO[b]! + B2_M_LO[xIdx]!;
  let hi = B2_V_HI[a]! + B2_V_HI[b]! + B2_M_HI[xIdx]! + Math.floor(lo / 0x100000000);
  B2_V_LO[a] = lo >>> 0;
  B2_V_HI[a] = hi >>> 0;

  // v[d] = ROR64(v[d] ^ v[a], 32)
  let xLo = (B2_V_LO[d]! ^ B2_V_LO[a]!) >>> 0;
  let xHi = (B2_V_HI[d]! ^ B2_V_HI[a]!) >>> 0;
  B2_V_LO[d] = xHi;
  B2_V_HI[d] = xLo;

  // v[c] = v[c] + v[d]
  lo = B2_V_LO[c]! + B2_V_LO[d]!;
  hi = B2_V_HI[c]! + B2_V_HI[d]! + (lo >= 0x100000000 ? 1 : 0);
  B2_V_LO[c] = lo >>> 0;
  B2_V_HI[c] = hi >>> 0;

  // v[b] = ROR64(v[b] ^ v[c], 24)
  xLo = (B2_V_LO[b]! ^ B2_V_LO[c]!) >>> 0;
  xHi = (B2_V_HI[b]! ^ B2_V_HI[c]!) >>> 0;
  B2_V_LO[b] = ((xLo >>> 24) | (xHi << 8)) >>> 0;
  B2_V_HI[b] = ((xHi >>> 24) | (xLo << 8)) >>> 0;

  // v[a] = v[a] + v[b] + m[y]
  lo = B2_V_LO[a]! + B2_V_LO[b]! + B2_M_LO[yIdx]!;
  hi = B2_V_HI[a]! + B2_V_HI[b]! + B2_M_HI[yIdx]! + Math.floor(lo / 0x100000000);
  B2_V_LO[a] = lo >>> 0;
  B2_V_HI[a] = hi >>> 0;

  // v[d] = ROR64(v[d] ^ v[a], 16)
  xLo = (B2_V_LO[d]! ^ B2_V_LO[a]!) >>> 0;
  xHi = (B2_V_HI[d]! ^ B2_V_HI[a]!) >>> 0;
  B2_V_LO[d] = ((xLo >>> 16) | (xHi << 16)) >>> 0;
  B2_V_HI[d] = ((xHi >>> 16) | (xLo << 16)) >>> 0;

  // v[c] = v[c] + v[d]
  lo = B2_V_LO[c]! + B2_V_LO[d]!;
  hi = B2_V_HI[c]! + B2_V_HI[d]! + (lo >= 0x100000000 ? 1 : 0);
  B2_V_LO[c] = lo >>> 0;
  B2_V_HI[c] = hi >>> 0;

  // v[b] = ROR64(v[b] ^ v[c], 63) == ROL64(..., 1)
  xLo = (B2_V_LO[b]! ^ B2_V_LO[c]!) >>> 0;
  xHi = (B2_V_HI[b]! ^ B2_V_HI[c]!) >>> 0;
  B2_V_LO[b] = ((xLo << 1) | (xHi >>> 31)) >>> 0;
  B2_V_HI[b] = ((xHi << 1) | (xLo >>> 31)) >>> 0;
}

function blake2bCompress(
  hLo: Uint32Array,
  hHi: Uint32Array,
  block: Uint8Array,
  offset: number,
  tLo: number,
  tHi: number,
  isLast: boolean,
): void {
  for (let i = 0; i < 8; i++) {
    B2_V_LO[i] = hLo[i]!;
    B2_V_HI[i] = hHi[i]!;
    B2_V_LO[i + 8] = BLAKE2B_IV_LO[i]!;
    B2_V_HI[i + 8] = BLAKE2B_IV_HI[i]!;
  }
  B2_V_LO[12] = (B2_V_LO[12]! ^ tLo) >>> 0;
  B2_V_HI[12] = (B2_V_HI[12]! ^ tHi) >>> 0;
  if (isLast) {
    B2_V_LO[14] = (~B2_V_LO[14]!) >>> 0;
    B2_V_HI[14] = (~B2_V_HI[14]!) >>> 0;
  }

  for (let i = 0; i < 16; i++) {
    const p = offset + i * 8;
    B2_M_LO[i] =
      (block[p]! |
        (block[p + 1]! << 8) |
        (block[p + 2]! << 16) |
        (block[p + 3]! << 24)) >>>
      0;
    B2_M_HI[i] =
      (block[p + 4]! |
        (block[p + 5]! << 8) |
        (block[p + 6]! << 16) |
        (block[p + 7]! << 24)) >>>
      0;
  }

  for (let r = 0; r < 12; r++) {
    const s = BLAKE2B_SIGMA[r % 10]!;
    b2G(0, 4, 8, 12, s[0]!, s[1]!);
    b2G(1, 5, 9, 13, s[2]!, s[3]!);
    b2G(2, 6, 10, 14, s[4]!, s[5]!);
    b2G(3, 7, 11, 15, s[6]!, s[7]!);
    b2G(0, 5, 10, 15, s[8]!, s[9]!);
    b2G(1, 6, 11, 12, s[10]!, s[11]!);
    b2G(2, 7, 8, 13, s[12]!, s[13]!);
    b2G(3, 4, 9, 14, s[14]!, s[15]!);
  }

  for (let i = 0; i < 8; i++) {
    hLo[i] = (hLo[i]! ^ B2_V_LO[i]! ^ B2_V_LO[i + 8]!) >>> 0;
    hHi[i] = (hHi[i]! ^ B2_V_HI[i]! ^ B2_V_HI[i + 8]!) >>> 0;
  }
}

export function blake2b(input: Uint8Array, outLen = 64): Uint8Array {
  const hLo = new Uint32Array(BLAKE2B_IV_LO);
  const hHi = new Uint32Array(BLAKE2B_IV_HI);
  hLo[0] = (hLo[0]! ^ (0x01010000 | (outLen & 0xff))) >>> 0;

  const len = input.length;
  let offset = 0;
  let tLo = 0;
  let tHi = 0;

  while (len - offset > 128) {
    const nextLo = tLo + 128;
    if (nextLo >= 0x100000000) tHi = (tHi + 1) >>> 0;
    tLo = nextLo >>> 0;
    blake2bCompress(hLo, hHi, input, offset, tLo, tHi, false);
    offset += 128;
  }

  const rem = len - offset;
  const lastBlock = new Uint8Array(128);
  if (rem > 0) {
    lastBlock.set(input.subarray(offset, len), 0);
  }
  const finalLo = tLo + rem;
  if (finalLo >= 0x100000000) tHi = (tHi + 1) >>> 0;
  tLo = finalLo >>> 0;
  blake2bCompress(hLo, hHi, lastBlock, 0, tLo, tHi, true);

  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    const wordIdx = i >>> 3;
    const byteInWord = i & 7;
    const val = byteInWord < 4 ? hLo[wordIdx]! : hHi[wordIdx]!;
    out[i] = (val >>> ((byteInWord & 3) * 8)) & 0xff;
  }
  return out;
}

function writeLE32(dst: Uint8Array, offset: number, val: number): void {
  dst[offset] = val & 0xff;
  dst[offset + 1] = (val >>> 8) & 0xff;
  dst[offset + 2] = (val >>> 16) & 0xff;
  dst[offset + 3] = (val >>> 24) & 0xff;
}

/** RFC 9106 §3.3 Variable-length hash function H'(X, tau). */
function blake2bLong(input: Uint8Array, outLen: number): Uint8Array {
  const prefixed = new Uint8Array(4 + input.length);
  writeLE32(prefixed, 0, outLen);
  prefixed.set(input, 4);

  if (outLen <= 64) {
    return blake2b(prefixed, outLen);
  }

  const out = new Uint8Array(outLen);
  let v = blake2b(prefixed, 64);
  out.set(v.subarray(0, 32), 0);
  let pos = 32;
  let remaining = outLen - 32;
  while (remaining > 64) {
    v = blake2b(v, 64);
    out.set(v.subarray(0, 32), pos);
    pos += 32;
    remaining -= 32;
  }
  const tail = blake2b(v, remaining);
  out.set(tail, pos);
  return out;
}

// --- Argon2id (RFC 9106) using flat Uint32Array memory ---

/** Exact unsigned 32x32 -> high 32 bits (used for RFC 9106 §3.4.2 index mapping without 2^53 float loss). */
function mul32Hi(a: number, b: number): number {
  const al = a & 0xffff;
  const ah = a >>> 16;
  const bl = b & 0xffff;
  const bh = b >>> 16;
  const ll = al * bl;
  const lh = al * bh;
  const hl = ah * bl;
  const hh = ah * bh;
  const mid = (ll >>> 16) + (lh & 0xffff) + (hl & 0xffff);
  return (hh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16)) >>> 0;
}

/** Argon2 fBlaMka GB mixing function operating on 64-bit word pairs inside `v` (256 uint32s = 128 uint64s). */
function argon2GB(v: Uint32Array, wa: number, wb: number, wc: number, wd: number): void {
  const a0 = wa << 1;
  const b0 = wb << 1;
  const c0 = wc << 1;
  const d0 = wd << 1;

  // Step 1: a = a + b + 2 * lo32(a) * lo32(b)
  let xLo = v[a0]!;
  let xHi = v[a0 + 1]!;
  let yLo = v[b0]!;
  let yHi = v[b0 + 1]!;
  let al = xLo & 0xffff;
  let ah = xLo >>> 16;
  let bl = yLo & 0xffff;
  let bh = yLo >>> 16;
  let ll = Math.imul(al, bl) >>> 0;
  let lh = Math.imul(al, bh) >>> 0;
  let hl = Math.imul(ah, bl) >>> 0;
  let hh = Math.imul(ah, bh) >>> 0;
  let mid = (ll >>> 16) + (lh & 0xffff) + (hl & 0xffff);
  let pLo = (((mid & 0xffff) << 16) | (ll & 0xffff)) >>> 0;
  let pHi = (hh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16)) >>> 0;
  let m2Lo = (pLo << 1) >>> 0;
  let m2Hi = ((pHi << 1) | (pLo >>> 31)) >>> 0;
  let s1 = (xLo + yLo) >>> 0;
  let c1 = s1 < xLo ? 1 : 0;
  let outLo = (s1 + m2Lo) >>> 0;
  let c2 = outLo < s1 ? 1 : 0;
  xLo = outLo;
  xHi = (xHi + yHi + m2Hi + c1 + c2) >>> 0;
  v[a0] = xLo;
  v[a0 + 1] = xHi;

  // d = ROR64(d ^ a, 32)
  let tLo = (v[d0]! ^ xLo) >>> 0;
  let tHi = (v[d0 + 1]! ^ xHi) >>> 0;
  v[d0] = tHi;
  v[d0 + 1] = tLo;

  // Step 2: c = c + d + 2 * lo32(c) * lo32(d)
  xLo = v[c0]!;
  xHi = v[c0 + 1]!;
  yLo = tHi;
  yHi = tLo;
  al = xLo & 0xffff;
  ah = xLo >>> 16;
  bl = yLo & 0xffff;
  bh = yLo >>> 16;
  ll = Math.imul(al, bl) >>> 0;
  lh = Math.imul(al, bh) >>> 0;
  hl = Math.imul(ah, bl) >>> 0;
  hh = Math.imul(ah, bh) >>> 0;
  mid = (ll >>> 16) + (lh & 0xffff) + (hl & 0xffff);
  pLo = (((mid & 0xffff) << 16) | (ll & 0xffff)) >>> 0;
  pHi = (hh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16)) >>> 0;
  m2Lo = (pLo << 1) >>> 0;
  m2Hi = ((pHi << 1) | (pLo >>> 31)) >>> 0;
  s1 = (xLo + yLo) >>> 0;
  c1 = s1 < xLo ? 1 : 0;
  outLo = (s1 + m2Lo) >>> 0;
  c2 = outLo < s1 ? 1 : 0;
  xLo = outLo;
  xHi = (xHi + yHi + m2Hi + c1 + c2) >>> 0;
  v[c0] = xLo;
  v[c0 + 1] = xHi;

  // b = ROR64(b ^ c, 24)
  tLo = (v[b0]! ^ xLo) >>> 0;
  tHi = (v[b0 + 1]! ^ xHi) >>> 0;
  const bLo = ((tLo >>> 24) | (tHi << 8)) >>> 0;
  const bHi = ((tHi >>> 24) | (tLo << 8)) >>> 0;
  v[b0] = bLo;
  v[b0 + 1] = bHi;

  // Step 3: a = a + b + 2 * lo32(a) * lo32(b)
  xLo = v[a0]!;
  xHi = v[a0 + 1]!;
  yLo = bLo;
  yHi = bHi;
  al = xLo & 0xffff;
  ah = xLo >>> 16;
  bl = yLo & 0xffff;
  bh = yLo >>> 16;
  ll = Math.imul(al, bl) >>> 0;
  lh = Math.imul(al, bh) >>> 0;
  hl = Math.imul(ah, bl) >>> 0;
  hh = Math.imul(ah, bh) >>> 0;
  mid = (ll >>> 16) + (lh & 0xffff) + (hl & 0xffff);
  pLo = (((mid & 0xffff) << 16) | (ll & 0xffff)) >>> 0;
  pHi = (hh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16)) >>> 0;
  m2Lo = (pLo << 1) >>> 0;
  m2Hi = ((pHi << 1) | (pLo >>> 31)) >>> 0;
  s1 = (xLo + yLo) >>> 0;
  c1 = s1 < xLo ? 1 : 0;
  outLo = (s1 + m2Lo) >>> 0;
  c2 = outLo < s1 ? 1 : 0;
  xLo = outLo;
  xHi = (xHi + yHi + m2Hi + c1 + c2) >>> 0;
  v[a0] = xLo;
  v[a0 + 1] = xHi;

  // d = ROR64(d ^ a, 16)
  tLo = (v[d0]! ^ xLo) >>> 0;
  tHi = (v[d0 + 1]! ^ xHi) >>> 0;
  const dLo = ((tLo >>> 16) | (tHi << 16)) >>> 0;
  const dHi = ((tHi >>> 16) | (tLo << 16)) >>> 0;
  v[d0] = dLo;
  v[d0 + 1] = dHi;

  // Step 4: c = c + d + 2 * lo32(c) * lo32(d)
  xLo = v[c0]!;
  xHi = v[c0 + 1]!;
  yLo = dLo;
  yHi = dHi;
  al = xLo & 0xffff;
  ah = xLo >>> 16;
  bl = yLo & 0xffff;
  bh = yLo >>> 16;
  ll = Math.imul(al, bl) >>> 0;
  lh = Math.imul(al, bh) >>> 0;
  hl = Math.imul(ah, bl) >>> 0;
  hh = Math.imul(ah, bh) >>> 0;
  mid = (ll >>> 16) + (lh & 0xffff) + (hl & 0xffff);
  pLo = (((mid & 0xffff) << 16) | (ll & 0xffff)) >>> 0;
  pHi = (hh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16)) >>> 0;
  m2Lo = (pLo << 1) >>> 0;
  m2Hi = ((pHi << 1) | (pLo >>> 31)) >>> 0;
  s1 = (xLo + yLo) >>> 0;
  c1 = s1 < xLo ? 1 : 0;
  outLo = (s1 + m2Lo) >>> 0;
  c2 = outLo < s1 ? 1 : 0;
  xLo = outLo;
  xHi = (xHi + yHi + m2Hi + c1 + c2) >>> 0;
  v[c0] = xLo;
  v[c0 + 1] = xHi;

  // b = ROR64(b ^ c, 63) == ROL64(..., 1)
  tLo = (v[b0]! ^ xLo) >>> 0;
  tHi = (v[b0 + 1]! ^ xHi) >>> 0;
  v[b0] = ((tLo << 1) | (tHi >>> 31)) >>> 0;
  v[b0 + 1] = ((tHi << 1) | (tLo >>> 31)) >>> 0;
}

function blamkaRound(
  v: Uint32Array,
  v0: number, v1: number, v2: number, v3: number,
  v4: number, v5: number, v6: number, v7: number,
  v8: number, v9: number, v10: number, v11: number,
  v12: number, v13: number, v14: number, v15: number,
): void {
  argon2GB(v, v0, v4, v8, v12);
  argon2GB(v, v1, v5, v9, v13);
  argon2GB(v, v2, v6, v10, v14);
  argon2GB(v, v3, v7, v11, v15);
  argon2GB(v, v0, v5, v10, v15);
  argon2GB(v, v1, v6, v11, v12);
  argon2GB(v, v2, v7, v8, v13);
  argon2GB(v, v3, v4, v9, v14);
}

function compressBlock(
  out: Uint32Array,
  outOff: number,
  x: Uint32Array,
  xOff: number,
  y: Uint32Array,
  yOff: number,
  xorIntoOut: boolean,
  tmpR: Uint32Array,
  tmpZ: Uint32Array,
): void {
  for (let i = 0; i < 256; i++) {
    const r = (x[xOff + i]! ^ y[yOff + i]!) >>> 0;
    tmpR[i] = r;
    tmpZ[i] = r;
  }

  // Apply P row-wise (8 rows of 16 uint64 words)
  for (let r = 0; r < 8; r++) {
    const b = r * 16;
    blamkaRound(
      tmpZ,
      b, b + 1, b + 2, b + 3,
      b + 4, b + 5, b + 6, b + 7,
      b + 8, b + 9, b + 10, b + 11,
      b + 12, b + 13, b + 14, b + 15,
    );
  }

  // Apply P column-wise (8 columns of 16 uint64 words)
  for (let c = 0; c < 8; c++) {
    const b = c * 2;
    blamkaRound(
      tmpZ,
      b, b + 1,
      16 + b, 16 + b + 1,
      32 + b, 32 + b + 1,
      48 + b, 48 + b + 1,
      64 + b, 64 + b + 1,
      80 + b, 80 + b + 1,
      96 + b, 96 + b + 1,
      112 + b, 112 + b + 1,
    );
  }

  if (xorIntoOut) {
    for (let i = 0; i < 256; i++) {
      out[outOff + i] = (out[outOff + i]! ^ tmpR[i]! ^ tmpZ[i]!) >>> 0;
    }
  } else {
    for (let i = 0; i < 256; i++) {
      out[outOff + i] = (tmpR[i]! ^ tmpZ[i]!) >>> 0;
    }
  }
}

function bytesToU32LE(src: Uint8Array, dst: Uint32Array, dstOff: number): void {
  for (let i = 0; i < 256; i++) {
    const p = i * 4;
    dst[dstOff + i] =
      (src[p]! |
        (src[p + 1]! << 8) |
        (src[p + 2]! << 16) |
        (src[p + 3]! << 24)) >>>
      0;
  }
}

function u32LEToBytes(src: Uint32Array, srcOff: number): Uint8Array {
  const out = new Uint8Array(1024);
  for (let i = 0; i < 256; i++) {
    writeLE32(out, i * 4, src[srcOff + i]!);
  }
  return out;
}

/**
 * Pure-TS RFC 9106 Argon2id KDF (version 0x13, type 2), bit-exact with golang.org/x/crypto/argon2.IDKey.
 */
export function argon2idKey(
  password: Uint8Array,
  salt: Uint8Array,
  timeCost: number,
  memoryKiB: number,
  threads: number,
  keyLen: number,
): Uint8Array {
  if (timeCost < 1 || threads < 1 || threads > 255 || keyLen < 4 || memoryKiB < 8 * threads || memoryKiB > MAX_ARGON2_MEMORY_KIB) {
    throw new Error('Invalid Argon2id parameters');
  }

  const lanes = threads;
  const segmentLength = Math.floor(memoryKiB / (4 * lanes));
  const laneLength = segmentLength * 4;
  const totalBlocks = laneLength * lanes;

  // Compute H0 (64 bytes)
  const h0Input = new Uint8Array(40 + password.length + salt.length);
  let pos = 0;
  writeLE32(h0Input, pos, lanes); pos += 4;
  writeLE32(h0Input, pos, keyLen); pos += 4;
  writeLE32(h0Input, pos, memoryKiB); pos += 4;
  writeLE32(h0Input, pos, timeCost); pos += 4;
  writeLE32(h0Input, pos, 0x13); pos += 4; // version 19
  writeLE32(h0Input, pos, 2); pos += 4;    // Argon2id
  writeLE32(h0Input, pos, password.length); pos += 4;
  h0Input.set(password, pos); pos += password.length;
  writeLE32(h0Input, pos, salt.length); pos += 4;
  h0Input.set(salt, pos); pos += salt.length;
  writeLE32(h0Input, pos, 0); pos += 4; // secret len = 0
  writeLE32(h0Input, pos, 0); pos += 4; // associated data len = 0

  const h0 = blake2b(h0Input, 64);

  // Allocate flat memory buffer (totalBlocks * 256 uint32s = totalBlocks KiB)
  const mem = new Uint32Array(totalBlocks * 256);
  const blockSeed = new Uint8Array(72);
  blockSeed.set(h0, 0);

  // Initialize B[lane][0] and B[lane][1]
  for (let lane = 0; lane < lanes; lane++) {
    writeLE32(blockSeed, 68, lane);

    writeLE32(blockSeed, 64, 0);
    bytesToU32LE(blake2bLong(blockSeed, 1024), mem, (lane * laneLength + 0) * 256);

    writeLE32(blockSeed, 64, 1);
    bytesToU32LE(blake2bLong(blockSeed, 1024), mem, (lane * laneLength + 1) * 256);
  }

  const tmpR = new Uint32Array(256);
  const tmpZ = new Uint32Array(256);
  const zeroBlock = new Uint32Array(256);
  const inputBlock = new Uint32Array(256);
  const addrMid = new Uint32Array(256);
  const addresses = new Uint32Array(256);

  const generateAddresses = (pass: number, lane: number, slice: number, counter: number) => {
    inputBlock.fill(0);
    inputBlock[0] = pass >>> 0;
    inputBlock[2] = lane >>> 0;
    inputBlock[4] = slice >>> 0;
    inputBlock[6] = totalBlocks >>> 0;
    inputBlock[8] = timeCost >>> 0;
    inputBlock[10] = 2; // Argon2id
    inputBlock[12] = counter >>> 0;
    compressBlock(addrMid, 0, zeroBlock, 0, inputBlock, 0, false, tmpR, tmpZ);
    compressBlock(addresses, 0, zeroBlock, 0, addrMid, 0, false, tmpR, tmpZ);
  };

  for (let pass = 0; pass < timeCost; pass++) {
    for (let slice = 0; slice < 4; slice++) {
      const dataIndependent = pass === 0 && slice < 2;
      for (let lane = 0; lane < lanes; lane++) {
        let addrCounter = 0;
        if (dataIndependent && pass === 0 && slice === 0) {
          addrCounter = 1;
          generateAddresses(pass, lane, slice, addrCounter);
        }

        const startIdx = pass === 0 && slice === 0 ? 2 : 0;
        const laneBase = lane * laneLength;

        for (let idx = startIdx; idx < segmentLength; idx++) {
          const curCol = slice * segmentLength + idx;
          const prevCol = curCol === 0 ? laneLength - 1 : curCol - 1;
          const prevOff = (laneBase + prevCol) * 256;

          let j1: number;
          let j2: number;
          if (dataIndependent) {
            const addrPos = idx & 127;
            if (addrPos === 0) {
              addrCounter += 1;
              generateAddresses(pass, lane, slice, addrCounter);
            }
            j1 = addresses[addrPos << 1]!;
            j2 = addresses[(addrPos << 1) + 1]!;
          } else {
            j1 = mem[prevOff]!;
            j2 = mem[prevOff + 1]!;
          }

          const refLane = pass === 0 && slice === 0 ? lane : j2 % lanes;
          let refAreaSize: number;
          if (pass === 0) {
            if (slice === 0) {
              refAreaSize = idx - 1;
            } else if (refLane === lane) {
              refAreaSize = slice * segmentLength + idx - 1;
            } else {
              refAreaSize = slice * segmentLength - (idx === 0 ? 1 : 0);
            }
          } else {
            if (refLane === lane) {
              refAreaSize = laneLength - segmentLength + idx - 1;
            } else {
              refAreaSize = laneLength - segmentLength - (idx === 0 ? 1 : 0);
            }
          }

          const x = mul32Hi(j1, j1);
          const y = mul32Hi(refAreaSize, x);
          const relPos = refAreaSize - 1 - y;
          const startPos = pass === 0 ? 0 : slice === 3 ? 0 : (slice + 1) * segmentLength;
          const refCol = (startPos + relPos) % laneLength;

          const curOff = (laneBase + curCol) * 256;
          const refOff = (refLane * laneLength + refCol) * 256;
          compressBlock(mem, curOff, mem, prevOff, mem, refOff, pass > 0, tmpR, tmpZ);
        }
      }
    }
  }

  // Finalize: XOR last column across all lanes, then H'(C, keyLen)
  const finalBlock = new Uint32Array(256);
  for (let lane = 0; lane < lanes; lane++) {
    const lastOff = (lane * laneLength + (laneLength - 1)) * 256;
    for (let i = 0; i < 256; i++) {
      finalBlock[i] = (finalBlock[i]! ^ mem[lastOff + i]!) >>> 0;
    }
  }
  return blake2bLong(u32LEToBytes(finalBlock, 0), keyLen);
}

// --- Strict Raw Standard Base64 Decoder (RFC 4648 without padding) ---

const B64_LOOKUP = new Int16Array(128).fill(-1);
{
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < alphabet.length; i++) {
    B64_LOOKUP[alphabet.charCodeAt(i)] = i;
  }
}

function decodeRawStdBase64(input: string): Uint8Array | null {
  const len = input.length;
  if (len === 0 || len % 4 === 1) return null;
  const fullGroups = Math.floor(len / 4);
  const rem = len % 4;
  const outLen = fullGroups * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
  const out = new Uint8Array(outLen);

  let outPos = 0;
  let inPos = 0;
  for (let g = 0; g < fullGroups; g++) {
    const c0 = input.charCodeAt(inPos++);
    const c1 = input.charCodeAt(inPos++);
    const c2 = input.charCodeAt(inPos++);
    const c3 = input.charCodeAt(inPos++);
    if (c0 > 127 || c1 > 127 || c2 > 127 || c3 > 127) return null;
    const v0 = B64_LOOKUP[c0]!;
    const v1 = B64_LOOKUP[c1]!;
    const v2 = B64_LOOKUP[c2]!;
    const v3 = B64_LOOKUP[c3]!;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null;
    out[outPos++] = (v0 << 2) | (v1 >>> 4);
    out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >>> 2);
    out[outPos++] = ((v2 & 0x03) << 6) | v3;
  }

  if (rem === 2) {
    const c0 = input.charCodeAt(inPos++);
    const c1 = input.charCodeAt(inPos++);
    if (c0 > 127 || c1 > 127) return null;
    const v0 = B64_LOOKUP[c0]!;
    const v1 = B64_LOOKUP[c1]!;
    if (v0 < 0 || v1 < 0 || (v1 & 0x0f) !== 0) return null;
    out[outPos++] = (v0 << 2) | (v1 >>> 4);
  } else if (rem === 3) {
    const c0 = input.charCodeAt(inPos++);
    const c1 = input.charCodeAt(inPos++);
    const c2 = input.charCodeAt(inPos++);
    if (c0 > 127 || c1 > 127 || c2 > 127) return null;
    const v0 = B64_LOOKUP[c0]!;
    const v1 = B64_LOOKUP[c1]!;
    const v2 = B64_LOOKUP[c2]!;
    if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) !== 0) return null;
    out[outPos++] = (v0 << 2) | (v1 >>> 4);
    out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >>> 2);
  }

  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export interface ParsedArgon2idPHC {
  memoryKiB: number;
  iterations: number;
  threads: number;
  salt: Uint8Array;
  expectedTag: Uint8Array;
}

export function parseArgon2idPHC(encoded: string): ParsedArgon2idPHC | null {
  const parts = encoded.split('$');
  if (parts.length !== 6 || parts[0] !== '' || parts[1] !== 'argon2id' || parts[2] !== 'v=19') {
    return null;
  }
  let memoryKiB = 0;
  let iterations = 0;
  let threads = 0;
  const seenKeys = new Set<string>();
  for (const kv of parts[3]!.split(',')) {
    const eqIdx = kv.indexOf('=');
    if (eqIdx <= 0) return null;
    const k = kv.slice(0, eqIdx);
    const valStr = kv.slice(eqIdx + 1);
    if (seenKeys.has(k) || !/^\d+$/.test(valStr)) return null;
    seenKeys.add(k);
    const n = Number(valStr);
    if (!Number.isSafeInteger(n) || n <= 0) return null;
    if (k === 'm') memoryKiB = n;
    else if (k === 't') iterations = n;
    else if (k === 'p') threads = n;
    else return null;
  }
  if (
    memoryKiB <= 0 ||
    iterations <= 0 ||
    iterations > 1000 ||
    threads <= 0 ||
    threads > 255 ||
    memoryKiB < 8 * threads ||
    memoryKiB > MAX_ARGON2_MEMORY_KIB
  ) {
    return null;
  }

  const salt = decodeRawStdBase64(parts[4]!);
  const expectedTag = decodeRawStdBase64(parts[5]!);
  if (!salt || salt.length === 0 || !expectedTag || expectedTag.length < 4) {
    return null;
  }
  return { memoryKiB, iterations, threads, salt, expectedTag };
}

/**
 * Verifies a plaintext PIN against an Argon2id PHC string ($argon2id$v=19$m=...,t=...,p=...$salt$hash)
 * in constant time with zero network calls and zero external dependencies.
 */
export function verifyArgon2idPHC(secret: string, encoded: string): boolean {
  const parsed = parseArgon2idPHC(encoded);
  if (!parsed) return false;
  const secretBytes = new TextEncoder().encode(secret);
  const derived = argon2idKey(
    secretBytes,
    parsed.salt,
    parsed.iterations,
    parsed.memoryKiB,
    parsed.threads,
    parsed.expectedTag.length,
  );
  return constantTimeEqual(derived, parsed.expectedTag);
}

// --- Persisted 3-Strike Exponential PIN Lockout (30s -> 120s -> 600s) ---

export interface PinLockoutState {
  pinFailedAttempts: number;
  pinLockoutLevel: number;
  pinLockedUntilMs: number | null;
}

export interface OfflinePinEvaluationResult {
  valid: boolean;
  locked: boolean;
  retryAfterSec: number;
  attemptsRemaining: number;
  lockoutLevel: number;
  triggeredTamper: boolean;
  nextState: PinLockoutState;
}

export function inferPinLockoutLevelFromRetrySec(retryAfterSec: number): number {
  if (retryAfterSec > PIN_LOCKOUT_DURATIONS_SEC[1]) return 3;
  if (retryAfterSec > PIN_LOCKOUT_DURATIONS_SEC[0]) return 2;
  return 1;
}

export function evaluateOfflinePinAttempt(
  state: PinLockoutState,
  pin: string,
  pinHash: string,
  nowMs: number,
): OfflinePinEvaluationResult {
  let failedAttempts = state.pinFailedAttempts;
  let lockoutLevel = state.pinLockoutLevel;
  let lockedUntilMs = state.pinLockedUntilMs;

  // Active lockout check first (do NOT consume another attempt or allow valid PIN while locked).
  if (lockedUntilMs !== null && nowMs < lockedUntilMs) {
    const retryAfterSec = Math.max(1, Math.ceil((lockedUntilMs - nowMs) / 1000));
    return {
      valid: false,
      locked: true,
      retryAfterSec,
      attemptsRemaining: 0,
      lockoutLevel,
      triggeredTamper: false,
      nextState: {
        pinFailedAttempts: failedAttempts,
        pinLockoutLevel: lockoutLevel,
        pinLockedUntilMs: lockedUntilMs,
      },
    };
  }

  // Expired lockout resets failedAttempts while RETAINING lockoutLevel for 30s -> 120s -> 600s escalation!
  if (lockedUntilMs !== null && nowMs >= lockedUntilMs) {
    lockedUntilMs = null;
    failedAttempts = 0;
  }

  if (verifyArgon2idPHC(pin, pinHash)) {
    return {
      valid: true,
      locked: false,
      retryAfterSec: 0,
      attemptsRemaining: MAX_PIN_FAILURES_BEFORE_LOCKOUT,
      lockoutLevel: 0,
      triggeredTamper: false,
      nextState: {
        pinFailedAttempts: 0,
        pinLockoutLevel: 0,
        pinLockedUntilMs: null,
      },
    };
  }

  failedAttempts += 1;
  if (failedAttempts >= MAX_PIN_FAILURES_BEFORE_LOCKOUT) {
    lockoutLevel += 1;
    const idx = Math.min(lockoutLevel - 1, PIN_LOCKOUT_DURATIONS_SEC.length - 1);
    const durSec = PIN_LOCKOUT_DURATIONS_SEC[idx]!;
    lockedUntilMs = nowMs + durSec * 1000;
    failedAttempts = 0;
    return {
      valid: false,
      locked: true,
      retryAfterSec: durSec,
      attemptsRemaining: 0,
      lockoutLevel,
      triggeredTamper: true,
      nextState: {
        pinFailedAttempts: 0,
        pinLockoutLevel: lockoutLevel,
        pinLockedUntilMs: lockedUntilMs,
      },
    };
  }

  return {
    valid: false,
    locked: false,
    retryAfterSec: 0,
    attemptsRemaining: MAX_PIN_FAILURES_BEFORE_LOCKOUT - failedAttempts,
    lockoutLevel,
    triggeredTamper: false,
    nextState: {
      pinFailedAttempts: failedAttempts,
      pinLockoutLevel: lockoutLevel,
      pinLockedUntilMs: null,
    },
  };
}
