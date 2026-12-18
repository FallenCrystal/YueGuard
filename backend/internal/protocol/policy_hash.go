package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// CanonicalizeJSON parses raw JSON preserving exact numeric literals (json.Number)
// and emits compact UTF-8 JSON with all object keys sorted lexicographically.
func CanonicalizeJSON(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage("{}"), nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("invalid json: %w", err)
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, v); err != nil {
		return nil, err
	}
	return json.RawMessage(buf.Bytes()), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(val.String())
	case string:
		enc, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(enc)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encKey, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(encKey)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		enc, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(enc)
	}
	return nil
}

type canonicalRule struct {
	ID            string          `json:"id"`
	ModuleID      string          `json:"module_id"`
	RuleType      string          `json:"rule_type"`
	SchemaVersion int             `json:"schema_version"`
	Enabled       bool            `json:"enabled"`
	Priority      int             `json:"priority"`
	Payload       json.RawMessage `json:"payload"`
}

type canonicalGrant struct {
	ID                string          `json:"id"`
	ModuleID          string          `json:"module_id"`
	GrantType         string          `json:"grant_type"`
	DurationSec       int             `json:"duration_sec"`
	OverrideHardBlock bool            `json:"override_hard_block"`
	ExpiresAt         string          `json:"expires_at"`
	Payload           json.RawMessage `json:"payload"`
}

type canonicalExtConfig struct {
	ModuleID string          `json:"module_id"`
	Config   json.RawMessage `json:"config"`
}

type canonicalBundleInput struct {
	DeviceID         string               `json:"device_id"`
	PolicyVersion    int64                `json:"policy_version"`
	Rules            []canonicalRule      `json:"rules"`
	ActiveGrants     []canonicalGrant     `json:"active_grants"`
	ExtensionConfigs []canonicalExtConfig `json:"extension_configs"`
	GuardianPinHash  string               `json:"guardian_pin_hash"`
}

// ComputePolicyHash computes a deterministic canonical SHA-256 hash ("sha256:<hex>")
// for PolicyBundle, invariant to rule order, grant order, map order, and JSON payload key order.
func ComputePolicyHash(b PolicyBundle) (string, error) {
	rules := make([]canonicalRule, 0, len(b.Rules))
	for _, r := range b.Rules {
		canonPayload, err := CanonicalizeJSON(r.Payload)
		if err != nil {
			return "", fmt.Errorf("canonicalize rule %s payload: %w", r.CanonicalID(), err)
		}
		rules = append(rules, canonicalRule{
			ID:            r.CanonicalID(),
			ModuleID:      r.ModuleID,
			RuleType:      r.RuleType,
			SchemaVersion: r.SchemaVersion,
			Enabled:       r.Enabled,
			Priority:      r.Priority,
			Payload:       canonPayload,
		})
	}
	sort.Slice(rules, func(i, j int) bool {
		return rules[i].ID < rules[j].ID
	})

	grants := make([]canonicalGrant, 0, len(b.ActiveGrants))
	for _, g := range b.ActiveGrants {
		canonPayload, err := CanonicalizeJSON(g.Payload)
		if err != nil {
			return "", fmt.Errorf("canonicalize grant %s payload: %w", g.CanonicalID(), err)
		}
		grants = append(grants, canonicalGrant{
			ID:                g.CanonicalID(),
			ModuleID:          g.ModuleID,
			GrantType:         g.GrantType,
			DurationSec:       g.DurationSec,
			OverrideHardBlock: g.OverrideHardBlock,
			ExpiresAt:         g.ExpiresAt.UTC().Format(time.RFC3339Nano),
			Payload:           canonPayload,
		})
	}
	sort.Slice(grants, func(i, j int) bool {
		return grants[i].ID < grants[j].ID
	})

	extKeys := make([]string, 0, len(b.ExtensionConfigs))
	for k := range b.ExtensionConfigs {
		extKeys = append(extKeys, k)
	}
	sort.Strings(extKeys)
	extConfigs := make([]canonicalExtConfig, 0, len(extKeys))
	for _, k := range extKeys {
		canonCfg, err := CanonicalizeJSON(b.ExtensionConfigs[k])
		if err != nil {
			return "", fmt.Errorf("canonicalize extension config %s: %w", k, err)
		}
		extConfigs = append(extConfigs, canonicalExtConfig{
			ModuleID: k,
			Config:   canonCfg,
		})
	}

	input := canonicalBundleInput{
		DeviceID:         b.DeviceID,
		PolicyVersion:    b.PolicyVersion,
		Rules:            rules,
		ActiveGrants:     grants,
		ExtensionConfigs: extConfigs,
		GuardianPinHash:  b.GuardianPinHash,
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
