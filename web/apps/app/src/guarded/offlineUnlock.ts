// Offline 8-Digit HMAC-SHA256 Unlock Code Verifier & Replay Store.
// Exact byte-for-byte parity with backend/internal/protocol/offline_unlock.go.

export const OFFLINE_UNLOCK_SLOT_SEC = 300;
export const SUPPORTED_OFFLINE_UNLOCK_BUCKETS = [15, 30, 60] as const;
export type OfflineBucketMin = (typeof SUPPORTED_OFFLINE_UNLOCK_BUCKETS)[number];

export const REDEEMED_CODES_STORAGE_KEY = 'yg_app_guarded_redeemed_codes';

// ---- Pure TypeScript SHA-256 + HMAC-SHA256 Fallback (works on plain HTTP LAN origins & jsdom) ----

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

export function pureTsSha256(input: Uint8Array): Uint8Array {
  const len = input.length;
  const bitLenHi = Math.floor(len / 0x20000000);
  const bitLenLo = (len << 3) >>> 0;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(input);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15] ?? 0;
      const w2 = w[i - 2] ?? 0;
      const s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
      const s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
      w[i] = ((w[i - 16] ?? 0) + s0 + (w[i - 7] ?? 0) + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + (SHA256_K[i] ?? 0) + (w[i] ?? 0)) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

export function pureTsHmacSha256(keyBytes: Uint8Array, msgBytes: Uint8Array): Uint8Array {
  const blockSize = 64;
  let k = keyBytes;
  if (k.length > blockSize) {
    k = pureTsSha256(k);
  }
  const keyBlock = new Uint8Array(blockSize);
  keyBlock.set(k);

  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    const kb = keyBlock[i] ?? 0;
    oKeyPad[i] = kb ^ 0x5c;
    iKeyPad[i] = kb ^ 0x36;
  }

  const innerInput = new Uint8Array(blockSize + msgBytes.length);
  innerInput.set(iKeyPad, 0);
  innerInput.set(msgBytes, blockSize);
  const innerHash = pureTsSha256(innerInput);

  const outerInput = new Uint8Array(blockSize + innerHash.length);
  outerInput.set(oKeyPad, 0);
  outerInput.set(innerHash, blockSize);
  return pureTsSha256(outerInput);
}

async function hmacSha256(
  keyBytes: Uint8Array,
  msgBytes: Uint8Array,
  forceFallback = false,
): Promise<Uint8Array> {
  if (!forceFallback && typeof globalThis.crypto?.subtle !== 'undefined') {
    try {
      const keyBuf = new Uint8Array(keyBytes);
      const msgBuf = new Uint8Array(msgBytes);
      const cryptoKey = await globalThis.crypto.subtle.importKey(
        'raw',
        keyBuf,
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign'],
      );
      const sig = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, msgBuf);
      return new Uint8Array(sig);
    } catch {
      // Fall back to pure-TS implementation if Web Crypto fails in restricted contexts.
    }
  }
  return pureTsHmacSha256(keyBytes, msgBytes);
}

export function offlineUnlockSlot(nowMs: number, serverSkewMs = 0): number {
  const adjustedSec = Math.floor((nowMs - serverSkewMs) / 1000);
  return Math.floor(adjustedSec / OFFLINE_UNLOCK_SLOT_SEC);
}

export async function computeOfflineUnlockCodeForSlot(
  secret: string,
  deviceId: string,
  bucketMin: OfflineBucketMin,
  slot: number,
  options?: { forcePureTs?: boolean },
): Promise<string> {
  const enc = new TextEncoder();
  // CRITICAL: raw UTF-8 bytes of secret string (matches Go hmac.New(sha256.New, []byte(secret))).
  const sum = await hmacSha256(
    enc.encode(secret),
    enc.encode(`${deviceId}|${bucketMin}|${slot}`),
    options?.forcePureTs ?? false,
  );
  const dv = new DataView(sum.buffer, sum.byteOffset, sum.byteLength);
  const val = dv.getUint32(0, false) % 100_000_000;
  return String(val).padStart(8, '0');
}

function constantTimeEqual8(a: string, b: string): boolean {
  if (a.length !== 8 || b.length !== 8) return false;
  let diff = 0;
  for (let i = 0; i < 8; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export type VerifyOfflineUnlockResult =
  | { ok: true; bucketMin: OfflineBucketMin; matchedSlot: number }
  | { ok: false; reason: 'invalid_format' | 'mismatch_or_expired' };

export async function verifyOfflineUnlockCode(
  secret: string,
  deviceId: string,
  code: string,
  nowMs = Date.now(),
  serverSkewMs = 0,
  options?: { forcePureTs?: boolean },
): Promise<VerifyOfflineUnlockResult> {
  const trimmed = code.trim();
  if (!secret || !deviceId || !/^\d{8}$/.test(trimmed)) {
    return { ok: false, reason: 'invalid_format' };
  }
  const curSlot = offlineUnlockSlot(nowMs, serverSkewMs);
  const slots = [curSlot, curSlot - 1] as const;

  let found = false;
  let foundBucket: OfflineBucketMin = 15;
  let foundSlot = curSlot;

  for (const s of slots) {
    for (const b of SUPPORTED_OFFLINE_UNLOCK_BUCKETS) {
      const expected = await computeOfflineUnlockCodeForSlot(secret, deviceId, b, s, options);
      if (constantTimeEqual8(trimmed, expected) && !found) {
        found = true;
        foundBucket = b;
        foundSlot = s;
      }
    }
  }

  return found
    ? { ok: true, bucketMin: foundBucket, matchedSlot: foundSlot }
    : { ok: false, reason: 'mismatch_or_expired' };
}

// ---- Single-Use Replay Protection Store ----

export interface RedeemedOfflineCodeRecord {
  slot: number;
  code: string;
  bucketMin: OfflineBucketMin;
  packageId: string;
  redeemedAt: string;
}

export function redeemedCodeKey(deviceId: string, slot: number, code: string): string {
  return `${deviceId}:${slot}:${code}`;
}

export function loadRedeemedCodes(storage: Storage | undefined = globalThis.localStorage): Record<string, RedeemedOfflineCodeRecord> {
  if (!storage) return {};
  try {
    const raw = storage.getItem(REDEEMED_CODES_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Record<string, RedeemedOfflineCodeRecord>;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

export function saveRedeemedCodes(
  records: Record<string, RedeemedOfflineCodeRecord>,
  curSlot: number,
  storage: Storage | undefined = globalThis.localStorage,
): void {
  if (!storage) return;
  const pruned: Record<string, RedeemedOfflineCodeRecord> = {};
  for (const [k, rec] of Object.entries(records)) {
    if (rec && rec.slot >= curSlot - 2) {
      pruned[k] = rec;
    }
  }
  try {
    storage.setItem(REDEEMED_CODES_STORAGE_KEY, JSON.stringify(pruned));
  } catch {
    // Ignore storage quota issues.
  }
}

export function isOfflineCodeRedeemed(
  deviceId: string,
  slot: number,
  code: string,
  storage: Storage | undefined = globalThis.localStorage,
): boolean {
  const all = loadRedeemedCodes(storage);
  return Boolean(all[redeemedCodeKey(deviceId, slot, code)]);
}

export function markOfflineCodeRedeemed(
  deviceId: string,
  slot: number,
  code: string,
  bucketMin: OfflineBucketMin,
  packageId: string,
  nowMs = Date.now(),
  serverSkewMs = 0,
  storage: Storage | undefined = globalThis.localStorage,
): void {
  const all = loadRedeemedCodes(storage);
  all[redeemedCodeKey(deviceId, slot, code)] = {
    slot,
    code,
    bucketMin,
    packageId,
    redeemedAt: new Date(nowMs).toISOString(),
  };
  saveRedeemedCodes(all, offlineUnlockSlot(nowMs, serverSkewMs), storage);
}
