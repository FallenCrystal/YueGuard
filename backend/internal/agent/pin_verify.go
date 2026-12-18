package agent

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// Exact M1 3-strike exponential PIN lockout durations (30s -> 120s -> 600s).
var pinLockoutDurationsSec = [3]int{30, 120, 600}

const maxPINFailuresBeforeLockout = 3

// VerifyArgon2idPHC verifies a plaintext PIN against an M1-compatible Argon2id PHC string
// ($argon2id$v=19$m=<memKB>,t=2,p=1$<raw-std-b64-salt>$<raw-std-b64-hash>) in constant time.
func VerifyArgon2idPHC(secret, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, nil
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, nil
	}

	var (
		memory  uint32
		iters   uint32
		threads uint8
	)
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false, nil
		}
		v, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false, nil
		}
		switch pair[0] {
		case "m":
			memory = uint32(v)
		case "t":
			iters = uint32(v)
		case "p":
			if v == 0 || v > 255 {
				return false, nil
			}
			threads = uint8(v)
		default:
			return false, nil
		}
	}
	if memory == 0 || iters == 0 || threads == 0 {
		return false, nil
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, nil
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false, nil
	}

	derived := argon2.IDKey([]byte(secret), salt, iters, memory, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(derived, expected) == 1, nil
}

// OfflinePINOutcome summarizes an offline Guardian PIN verification attempt and lockout transition.
type OfflinePINOutcome struct {
	Valid             bool
	Locked            bool
	RetryAfterSec     int
	AttemptsRemaining int
	LockoutLevel      int
	TriggeredTamper   bool
}

// evaluateOfflinePINAttempt mutates the persisted PIN lockout fields in UsageState identically to M1 Core.
func evaluateOfflinePINAttempt(state *UsageState, pin, pinHash string, now time.Time) OfflinePINOutcome {
	nowUTC := now.UTC()

	// Check active lockout first (do not consume another attempt while locked).
	if state.PinLockedUntil != nil && nowUTC.Before(*state.PinLockedUntil) {
		retrySec := int(math.Ceil(state.PinLockedUntil.Sub(nowUTC).Seconds()))
		if retrySec < 1 {
			retrySec = 1
		}
		return OfflinePINOutcome{
			Valid:             false,
			Locked:            true,
			RetryAfterSec:     retrySec,
			AttemptsRemaining: 0,
			LockoutLevel:      state.PinLockoutLevel,
		}
	}

	// If previous lockout expired, reset failed_attempts while RETAINING lockout_level for escalation!
	if state.PinLockedUntil != nil && !nowUTC.Before(*state.PinLockedUntil) {
		state.PinLockedUntil = nil
		state.PinFailedAttempts = 0
	}

	ok, _ := VerifyArgon2idPHC(pin, pinHash)
	if ok {
		state.PinFailedAttempts = 0
		state.PinLockoutLevel = 0
		state.PinLockedUntil = nil
		return OfflinePINOutcome{
			Valid:             true,
			AttemptsRemaining: maxPINFailuresBeforeLockout,
		}
	}

	state.PinFailedAttempts++
	if state.PinFailedAttempts >= maxPINFailuresBeforeLockout {
		state.PinLockoutLevel++
		idx := state.PinLockoutLevel - 1
		if idx >= len(pinLockoutDurationsSec) {
			idx = len(pinLockoutDurationsSec) - 1
		}
		durSec := pinLockoutDurationsSec[idx]
		until := nowUTC.Add(time.Duration(durSec) * time.Second)
		state.PinLockedUntil = &until
		state.PinFailedAttempts = 0
		return OfflinePINOutcome{
			Valid:             false,
			Locked:            true,
			RetryAfterSec:     durSec,
			AttemptsRemaining: 0,
			LockoutLevel:      state.PinLockoutLevel,
			TriggeredTamper:   true,
		}
	}

	return OfflinePINOutcome{
		Valid:             false,
		Locked:            false,
		AttemptsRemaining: maxPINFailuresBeforeLockout - state.PinFailedAttempts,
		LockoutLevel:      state.PinLockoutLevel,
	}
}
