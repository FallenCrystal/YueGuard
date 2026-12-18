import { describe, expect, it } from 'vitest';
import {
  evaluateOfflinePinAttempt,
  parseArgon2idPHC,
  verifyArgon2idPHC,
  type PinLockoutState,
} from './offlinePin.ts';

// Real PHC hashes generated directly by backend Go golang.org/x/crypto/argon2.IDKey.
const GO_PHC_M4096_P1 =
  '$argon2id$v=19$m=4096,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$KJyn227DD7k1vYsM6bJh8OtvzhBv9yIC/3zuTpOwxKc'; // pin: "654321"
const GO_PHC_M19456_P1 =
  '$argon2id$v=19$m=19456,t=2,p=1$eXVlZ3VhcmQtc2FsdC05OQ$GR+aBPy6AbIGoQsmnIGidgcl/nAUjxnHkTj0gQwXAOo'; // pin: "246810"
const GO_PHC_M65536_P1 =
  '$argon2id$v=19$m=65536,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$lcsmaloIcHvfeUaRJMWlead2oRrzVUUqJFnh6Nephsk'; // pin: "987654"
const GO_PHC_M4096_P2 =
  '$argon2id$v=19$m=4096,t=2,p=2$eXVlZ3VhcmQtc2FsdC05OQ$2XpVvA8nhcZOcnaPdQu+DQgpbH0WblHxRir6xRHVQTs'; // pin: "112233"

describe('Pure-TS RFC 9106 Argon2id PHC Verifier & 3-Strike Lockout (G2-4)', () => {
  it('verifies real Go golang.org/x/crypto/argon2 PHC vectors across m=4096, m=19456, and p=2', () => {
    expect(verifyArgon2idPHC('654321', GO_PHC_M4096_P1)).toBe(true);
    expect(verifyArgon2idPHC('654320', GO_PHC_M4096_P1)).toBe(false);
    expect(verifyArgon2idPHC('', GO_PHC_M4096_P1)).toBe(false);

    expect(verifyArgon2idPHC('246810', GO_PHC_M19456_P1)).toBe(true);
    expect(verifyArgon2idPHC('246811', GO_PHC_M19456_P1)).toBe(false);

    expect(verifyArgon2idPHC('112233', GO_PHC_M4096_P2)).toBe(true);
    expect(verifyArgon2idPHC('112234', GO_PHC_M4096_P2)).toBe(false);
  }, 15_000);

  it('verifies real Go production 64 MiB (m=65536, t=2, p=1) Argon2id PHC vector', () => {
    expect(verifyArgon2idPHC('987654', GO_PHC_M65536_P1)).toBe(true);
    expect(verifyArgon2idPHC('000000', GO_PHC_M65536_P1)).toBe(false);
  }, 20_000);

  it('rejects malformed PHC strings and enforces 256 MiB OOM memory cap cleanly', () => {
    expect(parseArgon2idPHC('')).toBeNull();
    expect(parseArgon2idPHC('$argon2i$v=19$m=4096,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$KJyn227DD7k1vYsM6bJh8OtvzhBv9yIC/3zuTpOwxKc')).toBeNull();
    expect(parseArgon2idPHC('$argon2id$v=18$m=4096,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$KJyn227DD7k1vYsM6bJh8OtvzhBv9yIC/3zuTpOwxKc')).toBeNull();
    // Exceeds MAX_ARGON2_MEMORY_KIB (262144 KiB = 256 MiB)
    expect(parseArgon2idPHC('$argon2id$v=19$m=524288,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$KJyn227DD7k1vYsM6bJh8OtvzhBv9yIC/3zuTpOwxKc')).toBeNull();
    // Explicit base64 '=' padding rejected
    expect(parseArgon2idPHC('$argon2id$v=19$m=4096,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg==$KJyn227DD7k1vYsM6bJh8OtvzhBv9yIC/3zuTpOwxKc=')).toBeNull();
    expect(verifyArgon2idPHC('654321', '$argon2id$v=19$m=524288,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$KJyn227DD7k1vYsM6bJh8OtvzhBv9yIC/3zuTpOwxKc')).toBe(false);
  });

  it('enforces exact 3-strike exponential lockout escalation (30s -> 120s -> 600s), blocks valid PIN while locked, and resets after valid PIN post-expiry', () => {
    let st: PinLockoutState = {
      pinFailedAttempts: 0,
      pinLockoutLevel: 0,
      pinLockedUntilMs: null,
    };
    let now = 1_700_000_000_000;

    // Strike 1 & 2 -> INVALID_PIN (2, 1 remaining), no tamper
    const r1 = evaluateOfflinePinAttempt(st, '000000', GO_PHC_M4096_P1, now);
    expect(r1.valid).toBe(false);
    expect(r1.locked).toBe(false);
    expect(r1.attemptsRemaining).toBe(2);
    expect(r1.triggeredTamper).toBe(false);
    st = r1.nextState;

    const r2 = evaluateOfflinePinAttempt(st, '000000', GO_PHC_M4096_P1, now);
    expect(r2.attemptsRemaining).toBe(1);
    expect(r2.triggeredTamper).toBe(false);
    st = r2.nextState;

    // Strike 3 -> 30s lockout + triggeredTamper = true!
    const r3 = evaluateOfflinePinAttempt(st, '000000', GO_PHC_M4096_P1, now);
    expect(r3.locked).toBe(true);
    expect(r3.retryAfterSec).toBe(30);
    expect(r3.lockoutLevel).toBe(1);
    expect(r3.triggeredTamper).toBe(true);
    st = r3.nextState;

    // Even the VALID PIN is rejected while locked (no extra tamper event)
    const duringLock = evaluateOfflinePinAttempt(st, '654321', GO_PHC_M4096_P1, now + 10_000);
    expect(duringLock.valid).toBe(false);
    expect(duringLock.locked).toBe(true);
    expect(duringLock.retryAfterSec).toBe(20);
    expect(duringLock.triggeredTamper).toBe(false);

    // After 30s expiry, 3 more failures escalate to 120s (level 2)!
    now += 31_000;
    for (let i = 0; i < 2; i++) {
      const f = evaluateOfflinePinAttempt(st, '111111', GO_PHC_M4096_P1, now);
      expect(f.locked).toBe(false);
      st = f.nextState;
    }
    const lock2 = evaluateOfflinePinAttempt(st, '111111', GO_PHC_M4096_P1, now);
    expect(lock2.locked).toBe(true);
    expect(lock2.retryAfterSec).toBe(120);
    expect(lock2.lockoutLevel).toBe(2);
    expect(lock2.triggeredTamper).toBe(true);
    st = lock2.nextState;

    // After 120s expiry, 3 more failures escalate to 600s (level 3)!
    now += 121_000;
    for (let i = 0; i < 2; i++) {
      st = evaluateOfflinePinAttempt(st, '222222', GO_PHC_M4096_P1, now).nextState;
    }
    const lock3 = evaluateOfflinePinAttempt(st, '222222', GO_PHC_M4096_P1, now);
    expect(lock3.locked).toBe(true);
    expect(lock3.retryAfterSec).toBe(600);
    expect(lock3.lockoutLevel).toBe(3);
    expect(lock3.triggeredTamper).toBe(true);
    st = lock3.nextState;

    // After 600s expiry, valid PIN succeeds and resets lockoutLevel back to 0!
    now += 601_000;
    const ok = evaluateOfflinePinAttempt(st, '654321', GO_PHC_M4096_P1, now);
    expect(ok.valid).toBe(true);
    expect(ok.locked).toBe(false);
    expect(ok.nextState).toEqual({
      pinFailedAttempts: 0,
      pinLockoutLevel: 0,
      pinLockedUntilMs: null,
    });
  });
});
