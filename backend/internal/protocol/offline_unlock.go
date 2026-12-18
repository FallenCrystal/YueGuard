package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Frozen offline unlock parameters from PROJECT.md §4.2.
const OfflineUnlockSlotSec int64 = 300

var SupportedOfflineUnlockBuckets = []int{15, 30, 60}

// IsSupportedOfflineUnlockBucket checks whether bucketMin is one of 15, 30, or 60.
func IsSupportedOfflineUnlockBucket(bucketMin int) bool {
	for _, b := range SupportedOfflineUnlockBuckets {
		if b == bucketMin {
			return true
		}
	}
	return false
}

// OfflineUnlockSlot computes floor(unix_now_sec / 300).
func OfflineUnlockSlot(now time.Time) int64 {
	unixSec := now.UTC().Unix()
	slot := unixSec / OfflineUnlockSlotSec
	if unixSec < 0 && unixSec%OfflineUnlockSlotSec != 0 {
		slot--
	}
	return slot
}

// ComputeOfflineUnlockCodeForSlot implements the exact PROJECT.md §4.2 formula:
//   mac  = HMAC-SHA256(key=[]byte(secret), msg=fmt("%s|%d|%d", device_id, duration_bucket_min, slot))
//   code = fmt("%08d", binary.BigEndian.Uint32(mac[0:4]) % 100000000)
func ComputeOfflineUnlockCodeForSlot(secret, deviceID string, bucketMin int, slot int64) (string, error) {
	if secret == "" {
		return "", errors.New("offline unlock secret must not be empty")
	}
	if deviceID == "" {
		return "", errors.New("device_id must not be empty")
	}
	if !IsSupportedOfflineUnlockBucket(bucketMin) {
		return "", fmt.Errorf("unsupported duration_bucket_min %d (supported: 15, 30, 60)", bucketMin)
	}
	msg := fmt.Sprintf("%s|%d|%d", deviceID, bucketMin, slot)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(msg))
	sum := mac.Sum(nil)
	val := binary.BigEndian.Uint32(sum[0:4]) % 100000000
	return fmt.Sprintf("%08d", val), nil
}

// GenerateOfflineUnlockCode generates an 8-digit decimal unlock code for the current 5-minute slot
// and returns validUntil = (slot + 2) * 300s UTC (matching verifier acceptance of slot and slot-1).
func GenerateOfflineUnlockCode(secret, deviceID string, bucketMin int, now time.Time) (code string, validUntil time.Time, err error) {
	slot := OfflineUnlockSlot(now)
	code, err = ComputeOfflineUnlockCodeForSlot(secret, deviceID, bucketMin, slot)
	if err != nil {
		return "", time.Time{}, err
	}
	validUntil = time.Unix((slot+2)*OfflineUnlockSlotSec, 0).UTC()
	return code, validUntil, nil
}

// VerifyOfflineUnlockCode checks an 8-digit code in constant time across currentSlot and currentSlot-1
// for all supported duration buckets (15, 30, 60). Returns the matched bucket and slot.
func VerifyOfflineUnlockCode(secret, deviceID, code string, now time.Time) (bucketMin int, matchedSlot int64, ok bool) {
	if secret == "" || deviceID == "" || !isEightDigits(code) {
		return 0, 0, false
	}
	curSlot := OfflineUnlockSlot(now)
	slots := [2]int64{curSlot, curSlot - 1}
	codeBytes := []byte(code)

	var found bool
	var foundBucket int
	var foundSlot int64

	// Evaluate all combinations to avoid timing leaks; prefer curSlot over curSlot-1 if both ever match.
	for _, s := range slots {
		for _, b := range SupportedOfflineUnlockBuckets {
			expected, err := ComputeOfflineUnlockCodeForSlot(secret, deviceID, b, s)
			if err != nil {
				continue
			}
			if subtle.ConstantTimeCompare(codeBytes, []byte(expected)) == 1 && !found {
				found = true
				foundBucket = b
				foundSlot = s
			}
		}
	}
	if !found {
		return 0, 0, false
	}
	return foundBucket, foundSlot, true
}

// VerifyOfflineUnlockCodeForBucket verifies an 8-digit code for a specific duration bucket across slot and slot-1.
func VerifyOfflineUnlockCodeForBucket(secret, deviceID, code string, bucketMin int, now time.Time) (matchedSlot int64, ok bool) {
	if secret == "" || deviceID == "" || !isEightDigits(code) || !IsSupportedOfflineUnlockBucket(bucketMin) {
		return 0, false
	}
	curSlot := OfflineUnlockSlot(now)
	slots := [2]int64{curSlot, curSlot - 1}
	codeBytes := []byte(code)

	var found bool
	var foundSlot int64
	for _, s := range slots {
		expected, err := ComputeOfflineUnlockCodeForSlot(secret, deviceID, bucketMin, s)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare(codeBytes, []byte(expected)) == 1 && !found {
			found = true
			foundSlot = s
		}
	}
	if !found {
		return 0, false
	}
	return foundSlot, true
}

func isEightDigits(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < 8; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
