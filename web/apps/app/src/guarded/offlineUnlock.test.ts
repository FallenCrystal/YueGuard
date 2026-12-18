import { beforeEach, describe, expect, it } from 'vitest';
import {
  REDEEMED_CODES_STORAGE_KEY,
  computeOfflineUnlockCodeForSlot,
  isOfflineCodeRedeemed,
  markOfflineCodeRedeemed,
  offlineUnlockSlot,
  verifyOfflineUnlockCode,
} from './offlineUnlock.ts';

// Exact Go parity vectors from backend/internal/protocol/protocol_test.go
const TEST_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const TEST_DEVICE_ID = 'dev_test_001';
const TEST_NOW_UNIX_SEC = 1734510123;
const TEST_NOW_MS = TEST_NOW_UNIX_SEC * 1000;
const TEST_SLOT = 5781700;

describe('Offline 8-Digit HMAC-SHA256 Unlock Verifier (Go Parity)', () => {
  beforeEach(() => {
    window.localStorage.removeItem(REDEEMED_CODES_STORAGE_KEY);
  });

  it('matches exact Go test vectors across 15m, 30m, 60m buckets with both Web Crypto and pure-TS fallback', async () => {
    expect(offlineUnlockSlot(TEST_NOW_MS)).toBe(TEST_SLOT);

    for (const forcePureTs of [false, true]) {
      const code15 = await computeOfflineUnlockCodeForSlot(
        TEST_SECRET,
        TEST_DEVICE_ID,
        15,
        TEST_SLOT,
        { forcePureTs },
      );
      const code30 = await computeOfflineUnlockCodeForSlot(
        TEST_SECRET,
        TEST_DEVICE_ID,
        30,
        TEST_SLOT,
        { forcePureTs },
      );
      const code60 = await computeOfflineUnlockCodeForSlot(
        TEST_SECRET,
        TEST_DEVICE_ID,
        60,
        TEST_SLOT,
        { forcePureTs },
      );

      expect(code15).toBe('34363653');
      expect(code30).toBe('30052065');
      expect(code60).toBe('35814435');
    }
  });

  it('verifies current slot and previous slot (slot - 1) and rejects expired/future/tampered codes', async () => {
    // Current slot succeeds
    const curRes = await verifyOfflineUnlockCode(TEST_SECRET, TEST_DEVICE_ID, '34363653', TEST_NOW_MS);
    expect(curRes).toEqual({ ok: true, bucketMin: 15, matchedSlot: TEST_SLOT });

    // Previous slot (5 min later -> TEST_SLOT is now curSlot - 1) succeeds
    const prevSlotRes = await verifyOfflineUnlockCode(
      TEST_SECRET,
      TEST_DEVICE_ID,
      '30052065',
      (TEST_SLOT + 1) * 300 * 1000 + 10_000,
    );
    expect(prevSlotRes).toEqual({ ok: true, bucketMin: 30, matchedSlot: TEST_SLOT });

    // Expired (slot - 2) rejected
    const expiredRes = await verifyOfflineUnlockCode(
      TEST_SECRET,
      TEST_DEVICE_ID,
      '34363653',
      (TEST_SLOT + 2) * 300 * 1000 + 5_000,
    );
    expect(expiredRes).toEqual({ ok: false, reason: 'mismatch_or_expired' });

    // Future slot (slot + 1) rejected
    const futureRes = await verifyOfflineUnlockCode(
      TEST_SECRET,
      TEST_DEVICE_ID,
      '34363653',
      (TEST_SLOT - 1) * 300 * 1000 + 5_000,
    );
    expect(futureRes).toEqual({ ok: false, reason: 'mismatch_or_expired' });

    // Tampered digit, wrong device ID, wrong secret, and invalid format rejected
    expect(await verifyOfflineUnlockCode(TEST_SECRET, TEST_DEVICE_ID, '34363654', TEST_NOW_MS)).toEqual({
      ok: false,
      reason: 'mismatch_or_expired',
    });
    expect(await verifyOfflineUnlockCode(TEST_SECRET, 'dev_other', '34363653', TEST_NOW_MS)).toEqual({
      ok: false,
      reason: 'mismatch_or_expired',
    });
    expect(await verifyOfflineUnlockCode('deadbeef', TEST_DEVICE_ID, '34363653', TEST_NOW_MS)).toEqual({
      ok: false,
      reason: 'mismatch_or_expired',
    });
    expect(await verifyOfflineUnlockCode(TEST_SECRET, TEST_DEVICE_ID, '1234', TEST_NOW_MS)).toEqual({
      ok: false,
      reason: 'invalid_format',
    });
  });

  it('enforces single-use replay protection in localStorage', () => {
    expect(isOfflineCodeRedeemed(TEST_DEVICE_ID, TEST_SLOT, '34363653')).toBe(false);
    markOfflineCodeRedeemed(
      TEST_DEVICE_ID,
      TEST_SLOT,
      '34363653',
      15,
      'com.demo.game',
      TEST_NOW_MS,
    );
    expect(isOfflineCodeRedeemed(TEST_DEVICE_ID, TEST_SLOT, '34363653')).toBe(true);
    expect(isOfflineCodeRedeemed(TEST_DEVICE_ID, TEST_SLOT, '30052065')).toBe(false);
  });
});
