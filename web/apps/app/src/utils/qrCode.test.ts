import { describe, expect, it } from 'vitest';
import {
  computeReedSolomonRemainder,
  encodeQrMatrix,
  parsePairingInput,
} from './qrCode.ts';

describe('Pure-TS ISO/IEC 18004 QR Code Encoder', () => {
  it('computes exact ISO/IEC 18004 Reed-Solomon error correction codewords for Version 1-M', () => {
    // ISO/IEC 18004 Annex I / standard V1-M 16-byte block test vector ("HELLO WORLD" byte-padded example)
    const data = new Uint8Array([
      0x20, 0x5b, 0x0b, 0x78, 0xd1, 0x72, 0xdc, 0x4d,
      0x43, 0x40, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11,
    ]);
    const ec = computeReedSolomonRemainder(data, 10);
    expect(Array.from(ec)).toEqual([
      0xc4, 0x23, 0x27, 0x77, 0xeb, 0xd7, 0xe7, 0xe2, 0x5d, 0x17,
    ]);
  });

  it('produces valid matrix geometry, 3 finder patterns, separators, timing lines, and dark module', () => {
    const uri = 'yueguard://pair?code=YUE-ABCD-EF&server=http%3A%2F%2F127.0.0.1%3A8080';
    const qr = encodeQrMatrix(uri);

    expect(qr.version).toBeGreaterThanOrEqual(4);
    expect(qr.size).toBe(21 + 4 * (qr.version - 1));
    expect(qr.quietZone).toBe(4);
    expect(qr.svgPath.length).toBeGreaterThan(100);

    // Deterministic output for identical input
    const qr2 = encodeQrMatrix(uri);
    expect(qr2.svgPath).toBe(qr.svgPath);
    expect(qr2.maskPattern).toBe(qr.maskPattern);

    // Check all three 7x7 finder patterns + 1-module white separators
    const checkFinder = (top: number, left: number) => {
      for (let dr = 0; dr < 7; dr++) {
        for (let dc = 0; dc < 7; dc++) {
          const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
          const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
          expect(qr.modules[top + dr]?.[left + dc]).toBe(onBorder || inCenter);
        }
      }
    };
    checkFinder(0, 0);
    checkFinder(0, qr.size - 7);
    checkFinder(qr.size - 7, 0);

    // White separator around top-left finder
    for (let i = 0; i <= 7; i++) {
      expect(qr.modules[7]?.[i]).toBe(false);
      expect(qr.modules[i]?.[7]).toBe(false);
    }

    // Alternating timing pattern on row 6 and column 6
    for (let i = 8; i < qr.size - 8; i++) {
      expect(qr.modules[6]?.[i]).toBe(i % 2 === 0);
      expect(qr.modules[i]?.[6]).toBe(i % 2 === 0);
    }

    // Fixed dark module at (4*version + 9, 8)
    expect(qr.modules[4 * qr.version + 9]?.[8]).toBe(true);
  });

  it('supports long URIs up to Version 10-M (multi-block interleaving + 16-bit byte length)', () => {
    const longUri = `yueguard://pair?code=YUE-9999-ZZ&server=https%3A%2F%2Fguardian.long-subdomain.example.org%3A8443%2Fpath%2F${'a'.repeat(100)}`;
    const qr = encodeQrMatrix(longUri);
    expect(qr.version).toBe(10);
    expect(qr.size).toBe(57);
    expect(qr.modules[4 * 10 + 9]?.[8]).toBe(true);
  });

  it('parses both raw pairing codes and yueguard://pair URIs', () => {
    expect(parsePairingInput('  yue-k4m9-pq  ')).toEqual({ code: 'YUE-K4M9-PQ' });
    expect(
      parsePairingInput('yueguard://pair?code=yue-ab12-cd&server=http%3A%2F%2F127.0.0.1%3A8080'),
    ).toEqual({
      code: 'YUE-AB12-CD',
      serverUrl: 'http://127.0.0.1:8080',
    });
  });
});
