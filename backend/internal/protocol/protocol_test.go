package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestOfflineUnlockCodeMatchesFrozenFormulaAndWindow(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	deviceID := "dev_test_001"
	now := time.Unix(1734510123, 0).UTC() // slot = 5781700
	expectedSlot := int64(1734510123 / 300)

	if OfflineUnlockSlot(now) != expectedSlot {
		t.Fatalf("slot = %d, want %d", OfflineUnlockSlot(now), expectedSlot)
	}

	for _, bucket := range []int{15, 30, 60} {
		code, validUntil, err := GenerateOfflineUnlockCode(secret, deviceID, bucket, now)
		if err != nil {
			t.Fatalf("GenerateOfflineUnlockCode(%d) failed: %v", bucket, err)
		}
		if len(code) != 8 {
			t.Fatalf("code %q must be 8 digits", code)
		}

		// Independent reference calculation matching PROJECT.md §4.2 verbatim.
		msg := fmt.Sprintf("%s|%d|%d", deviceID, bucket, expectedSlot)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(msg))
		sum := mac.Sum(nil)
		want := fmt.Sprintf("%08d", binary.BigEndian.Uint32(sum[0:4])%100000000)
		if code != want {
			t.Fatalf("bucket %d: code=%s, want %s", bucket, code, want)
		}

		wantValidUntil := time.Unix((expectedSlot+2)*300, 0).UTC()
		if !validUntil.Equal(wantValidUntil) {
			t.Fatalf("validUntil=%v, want %v", validUntil, wantValidUntil)
		}

		// Current slot verification succeeds.
		gotBucket, gotSlot, ok := VerifyOfflineUnlockCode(secret, deviceID, code, now)
		if !ok || gotBucket != bucket || gotSlot != expectedSlot {
			t.Fatalf("current slot verify failed: ok=%v bucket=%d slot=%d", ok, gotBucket, gotSlot)
		}

		// Next slot (slot+1 viewing code from slot = currentSlot-1) succeeds.
		nextSlotTime := time.Unix((expectedSlot+1)*300+10, 0).UTC()
		gotBucket, gotSlot, ok = VerifyOfflineUnlockCode(secret, deviceID, code, nextSlotTime)
		if !ok || gotBucket != bucket || gotSlot != expectedSlot {
			t.Fatalf("previous-slot grace verify failed: ok=%v bucket=%d slot=%d", ok, gotBucket, gotSlot)
		}

		// Two slots later (expired: slot-2) MUST fail.
		expiredTime := time.Unix((expectedSlot+2)*300+1, 0).UTC()
		if _, _, ok := VerifyOfflineUnlockCode(secret, deviceID, code, expiredTime); ok {
			t.Fatalf("expected expired code (slot-2) to be rejected")
		}

		// Future slot (slot+1 from verifier POV) MUST fail.
		pastTime := time.Unix((expectedSlot-1)*300+10, 0).UTC()
		if _, _, ok := VerifyOfflineUnlockCode(secret, deviceID, code, pastTime); ok {
			t.Fatalf("expected future-slot code to be rejected")
		}

		// Tampered digit, wrong secret, wrong device MUST fail.
		tampered := code[:7] + string('0'+(code[7]-'0'+1)%10)
		if _, _, ok := VerifyOfflineUnlockCode(secret, deviceID, tampered, now); ok {
			t.Fatalf("expected tampered code to be rejected")
		}
		if _, _, ok := VerifyOfflineUnlockCode("wrong-secret", deviceID, code, now); ok {
			t.Fatalf("expected wrong secret to be rejected")
		}
		if _, _, ok := VerifyOfflineUnlockCode(secret, "dev_other", code, now); ok {
			t.Fatalf("expected wrong deviceID to be rejected")
		}
	}

	// Unsupported buckets MUST fail.
	for _, badBucket := range []int{0, 10, 45, 120, -15} {
		if _, _, err := GenerateOfflineUnlockCode(secret, deviceID, badBucket, now); err == nil {
			t.Fatalf("expected error for unsupported bucket %d", badBucket)
		}
	}
	// Non-8-digit / non-numeric codes MUST fail.
	for _, badCode := range []string{"", "1234567", "123456789", "1234abcd", "1234567 "} {
		if _, _, ok := VerifyOfflineUnlockCode(secret, deviceID, badCode, now); ok {
			t.Fatalf("expected invalid code %q to be rejected", badCode)
		}
	}
}

func TestComputePolicyHashDeterministicAcrossOrdering(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	exp := now.Add(15 * time.Minute)

	b1 := PolicyBundle{
		DeviceID:        "dev_1",
		PolicyVersion:   3,
		UpdatedAt:       now,
		GuardianPinHash: "$argon2id$v=19$m=19456,t=2,p=1$abc$def",
		Rules: []PolicyRule{
			{ID: "r2", RuleID: "r2", ModuleID: "app_usage", RuleType: "daily_quota", SchemaVersion: 1, Enabled: true, Priority: 100, Payload: json.RawMessage(`{"b":2,"a":{"y":true,"x":10}}`)},
			{ID: "r1", RuleID: "r1", ModuleID: "app_usage", RuleType: "app_block", SchemaVersion: 1, Enabled: true, Priority: 50, Payload: json.RawMessage(`{"package_id":"com.game","action":"HARD_BLOCK"}`)},
		},
		ActiveGrants: []TemporaryGrant{
			{ID: "g1", GrantID: "g1", ModuleID: "app_usage", GrantType: "extra_time", DurationSec: 600, ExpiresAt: exp, Payload: json.RawMessage(`{"package_id":"com.game"}`)},
		},
		ExtensionConfigs: map[string]json.RawMessage{
			"focus_break": json.RawMessage(`{"interval":30,"enabled":true}`),
			"study_mode":  json.RawMessage(`{"strict":false}`),
		},
	}

	b2 := PolicyBundle{
		DeviceID:        "dev_1",
		PolicyVersion:   3,
		UpdatedAt:       now.Add(5 * time.Second), // UpdatedAt does not alter canonical content hash
		GuardianPinHash: "$argon2id$v=19$m=19456,t=2,p=1$abc$def",
		Rules: []PolicyRule{
			{ID: "r1", RuleID: "r1", ModuleID: "app_usage", RuleType: "app_block", SchemaVersion: 1, Enabled: true, Priority: 50, Payload: json.RawMessage(`{ "action" : "HARD_BLOCK" , "package_id" : "com.game" }`)},
			{ID: "r2", RuleID: "r2", ModuleID: "app_usage", RuleType: "daily_quota", SchemaVersion: 1, Enabled: true, Priority: 100, Payload: json.RawMessage(`{"a":{"x":10,"y":true},"b":2}`)},
		},
		ActiveGrants: []TemporaryGrant{
			{ID: "g1", GrantID: "g1", ModuleID: "app_usage", GrantType: "extra_time", DurationSec: 600, ExpiresAt: exp, Payload: json.RawMessage(`{ "package_id": "com.game" }`)},
		},
		ExtensionConfigs: map[string]json.RawMessage{
			"study_mode":  json.RawMessage(`{ "strict": false }`),
			"focus_break": json.RawMessage(`{ "enabled": true, "interval": 30 }`),
		},
	}

	h1, err := ComputePolicyHash(b1)
	if err != nil {
		t.Fatalf("ComputePolicyHash b1: %v", err)
	}
	h2, err := ComputePolicyHash(b2)
	if err != nil {
		t.Fatalf("ComputePolicyHash b2: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("expected identical canonical hashes, got %s vs %s", h1, h2)
	}

	// Changing GuardianPinHash MUST change PolicyHash!
	b2.GuardianPinHash = "$argon2id$v=19$m=19456,t=2,p=1$xyz$999"
	h3, err := ComputePolicyHash(b2)
	if err != nil {
		t.Fatalf("ComputePolicyHash b2 mutated pin: %v", err)
	}
	if h3 == h1 {
		t.Fatalf("expected GuardianPinHash mutation to change policy_hash")
	}
}

func TestProtocolWireRoundTripsAndPermissions(t *testing.T) {
	// Minimal hello without permissions MUST deserialize with Permissions == nil (not missing perms!).
	var minimal HelloMessage
	if err := json.Unmarshal([]byte(`{"type":"hello","connection_id":"c1","policy_version":1}`), &minimal); err != nil {
		t.Fatalf("unmarshal minimal hello: %v", err)
	}
	if minimal.Permissions != nil {
		t.Fatalf("expected Permissions == nil when omitted")
	}

	// Explicit false permissions reports deterministic Missing() list.
	perms := DevicePermissions{UsageStats: true, Overlay: false, Accessibility: false}
	missing := perms.Missing()
	if len(missing) != 2 || missing[0] != "overlay" || missing[1] != "accessibility" {
		t.Fatalf("unexpected missing permissions: %v", missing)
	}

	// PolicyBundle JSON field guardian_pin_hash matches frozen contract.
	raw, err := json.Marshal(PolicyBundle{
		DeviceID:         "d1",
		PolicyVersion:    1,
		PolicyHash:       "sha256:abc",
		Rules:            []PolicyRule{},
		ActiveGrants:     []TemporaryGrant{},
		ExtensionConfigs: map[string]json.RawMessage{},
		GuardianPinHash:  "pinhash",
	})
	if err != nil {
		t.Fatalf("marshal policy bundle: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal policy bundle map: %v", err)
	}
	if m["guardian_pin_hash"] != "pinhash" {
		t.Fatalf("expected guardian_pin_hash in JSON, got %v", m["guardian_pin_hash"])
	}
	if m["rules"] == nil || m["active_grants"] == nil || m["extension_configs"] == nil {
		t.Fatalf("expected non-null empty collections in PolicyBundle JSON")
	}
}
