package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

var errInvalidConcurrencyHeader = errors.New("invalid expected_policy_version")

// DevicePolicyPusher sends live policy_update frames ONLY to ACTIVE devices (0 bytes to STANDBY devices).
type DevicePolicyPusher interface {
	PushPolicyIfActive(deviceID string, bundle protocol.PolicyBundle) bool
}

// Metrics tracks policy 304 conditional sync hits.
type Metrics interface {
	IncPolicy304Hits()
}

// Service manages versioned PolicyBundles, rule CRUD, extension configs, temporary grants,
// offline 8-digit HMAC unlock codes, and group-wide PIN policy bumps.
type Service struct {
	store    store.Store
	registry *modules.Registry
	pusher   DevicePolicyPusher
	metrics  Metrics
	clock    func() time.Time
}

// NewService creates a policy.Service.
func NewService(st store.Store, reg *modules.Registry, pusher DevicePolicyPusher, metrics Metrics, clock func() time.Time) *Service {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		store:    st,
		registry: reg,
		pusher:   pusher,
		metrics:  metrics,
		clock:    clock,
	}
}

// SetPusher wires the presence.Manager pusher post-construction in server composition root.
func (s *Service) SetPusher(p DevicePolicyPusher) {
	s.pusher = p
}

func (s *Service) pushIfActive(deviceID string, bundle protocol.PolicyBundle) {
	if s.pusher != nil {
		s.pusher.PushPolicyIfActive(deviceID, bundle)
	}
}

// GetPolicyBundle loads the canonical versioned PolicyBundle for deviceID.
// Implements modules.PolicyMutator and presence.PolicyProvider.
func (s *Service) GetPolicyBundle(ctx context.Context, deviceID string) (protocol.PolicyBundle, error) {
	bundle, err := s.store.GetPolicyBundle(ctx, deviceID, s.clock().UTC())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return protocol.PolicyBundle{}, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device policy not found")
		}
		return protocol.PolicyBundle{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load policy bundle")
	}
	return bundle, nil
}

// MarkPolicySynced updates last_synced_version when a device sends policy_ack or up-to-date hello.
func (s *Service) MarkPolicySynced(ctx context.Context, deviceID string, version int64) error {
	return s.store.MarkPolicySynced(ctx, deviceID, version, s.clock().UTC())
}

// CreateRuleInput carries validated parameters for POST /api/v1/devices/{id}/policy/rules.
type CreateRuleInput struct {
	ModuleID      string          `json:"module_id"`
	RuleType      string          `json:"rule_type"`
	SchemaVersion int             `json:"schema_version"`
	Enabled       *bool           `json:"enabled"`
	Priority      *int            `json:"priority"`
	Payload       json.RawMessage `json:"payload"`
}

func validateRulePayloadObject(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "rule payload is required")
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "rule payload must be a valid JSON object")
	}
	canon, err := protocol.CanonicalizeJSON(trimmed)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "rule payload must be valid JSON")
	}
	return canon, nil
}

func (s *Service) validateModuleRule(ctx context.Context, moduleID, ruleType string, schemaVersion int, payload json.RawMessage) (modules.GuardModule, error) {
	if !modules.IsValidModuleID(moduleID) {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid module_id")
	}
	if strings.TrimSpace(ruleType) == "" || len(ruleType) > 64 {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "rule_type is required (1..64 chars)")
	}
	if schemaVersion < 1 {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "schema_version must be >= 1")
	}

	if s.registry != nil {
		desc, exists, err := s.registry.GetDescriptor(ctx, moduleID)
		if err != nil {
			return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load module")
		}
		if !exists {
			return nil, protocol.NewAPIError(http.StatusNotFound, "MODULE_NOT_FOUND", "module not found")
		}
		if !desc.Enabled {
			return nil, protocol.NewAPIError(http.StatusConflict, "MODULE_DISABLED", "module is currently disabled")
		}
		if mod, ok := s.registry.Get(moduleID); ok {
			if err := mod.ValidatePolicy(ruleType, schemaVersion, payload); err != nil {
				var apiErr *protocol.APIError
				if errors.As(err, &apiErr) {
					return nil, apiErr
				}
				return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", err.Error())
			}
			return mod, nil
		}
	}
	return nil, nil
}

// CreateRule validates, persists atomically (with optimistic concurrency and optional PolicyConflictValidator),
// bumps policy_version, and pushes policy_update only if the device is ACTIVE.
func (s *Service) CreateRule(ctx context.Context, deviceID string, in CreateRuleInput, check store.ConcurrencyCheck) (protocol.PolicyRule, protocol.PolicyBundle, error) {
	moduleID := strings.TrimSpace(in.ModuleID)
	ruleType := strings.TrimSpace(in.RuleType)
	schemaVer := in.SchemaVersion
	if schemaVer == 0 {
		schemaVer = 1
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	priority := 100
	if in.Priority != nil {
		priority = *in.Priority
	}
	payload, err := validateRulePayloadObject(in.Payload)
	if err != nil {
		return protocol.PolicyRule{}, protocol.PolicyBundle{}, err
	}
	mod, err := s.validateModuleRule(ctx, moduleID, ruleType, schemaVer, payload)
	if err != nil {
		return protocol.PolicyRule{}, protocol.PolicyBundle{}, err
	}

	rec := store.PolicyRuleRecord{
		ID:            "rul_" + uuid.NewString(),
		DeviceID:      deviceID,
		ModuleID:      moduleID,
		RuleType:      ruleType,
		SchemaVersion: schemaVer,
		Enabled:       enabled,
		Priority:      priority,
		Payload:       payload,
	}

	var conflictFn store.RuleConflictCheckFunc
	if mod != nil {
		if cv, ok := mod.(modules.PolicyConflictValidator); ok {
			candidate := rec.ToProtocol()
			conflictFn = func(existing []protocol.PolicyRule) error {
				if err := cv.ValidatePolicyWithExisting(ctx, deviceID, candidate, existing); err != nil {
					var apiErr *protocol.APIError
					if errors.As(err, &apiErr) {
						return apiErr
					}
					return protocol.NewAPIError(http.StatusConflict, "CONFLICT", err.Error())
				}
				return nil
			}
		}
	}

	saved, bundle, err := s.store.CreatePolicyRule(ctx, rec, check, conflictFn, s.clock().UTC())
	if err != nil {
		return protocol.PolicyRule{}, protocol.PolicyBundle{}, mapPolicyStoreErr(err)
	}
	s.pushIfActive(deviceID, bundle)
	return saved.ToProtocol(), bundle, nil
}

// UpdateRuleInput carries updates for PUT /api/v1/devices/{id}/policy/rules/{rule_id}.
type UpdateRuleInput struct {
	ModuleID      *string         `json:"module_id"`
	RuleType      *string         `json:"rule_type"`
	SchemaVersion *int            `json:"schema_version"`
	Enabled       *bool           `json:"enabled"`
	Priority      *int            `json:"priority"`
	Payload       json.RawMessage `json:"payload"`
}

// UpdateRule validates, updates atomically with optimistic concurrency + conflict checks, and pushes if ACTIVE.
func (s *Service) UpdateRule(ctx context.Context, deviceID, ruleID string, in UpdateRuleInput, check store.ConcurrencyCheck) (protocol.PolicyRule, protocol.PolicyBundle, error) {
	existing, err := s.store.GetPolicyRule(ctx, deviceID, ruleID)
	if err != nil {
		return protocol.PolicyRule{}, protocol.PolicyBundle{}, mapPolicyStoreErr(err)
	}

	updated := *existing
	if in.ModuleID != nil {
		updated.ModuleID = strings.TrimSpace(*in.ModuleID)
	}
	if in.RuleType != nil {
		updated.RuleType = strings.TrimSpace(*in.RuleType)
	}
	if in.SchemaVersion != nil {
		updated.SchemaVersion = *in.SchemaVersion
	}
	if in.Enabled != nil {
		updated.Enabled = *in.Enabled
	}
	if in.Priority != nil {
		updated.Priority = *in.Priority
	}
	if len(bytes.TrimSpace(in.Payload)) > 0 {
		p, err := validateRulePayloadObject(in.Payload)
		if err != nil {
			return protocol.PolicyRule{}, protocol.PolicyBundle{}, err
		}
		updated.Payload = p
	}

	mod, err := s.validateModuleRule(ctx, updated.ModuleID, updated.RuleType, updated.SchemaVersion, updated.Payload)
	if err != nil {
		return protocol.PolicyRule{}, protocol.PolicyBundle{}, err
	}

	var conflictFn store.RuleConflictCheckFunc
	if mod != nil {
		if cv, ok := mod.(modules.PolicyConflictValidator); ok {
			candidate := updated.ToProtocol()
			conflictFn = func(otherRules []protocol.PolicyRule) error {
				if err := cv.ValidatePolicyWithExisting(ctx, deviceID, candidate, otherRules); err != nil {
					var apiErr *protocol.APIError
					if errors.As(err, &apiErr) {
						return apiErr
					}
					return protocol.NewAPIError(http.StatusConflict, "CONFLICT", err.Error())
				}
				return nil
			}
		}
	}

	saved, bundle, err := s.store.UpdatePolicyRule(ctx, updated, check, conflictFn, s.clock().UTC())
	if err != nil {
		return protocol.PolicyRule{}, protocol.PolicyBundle{}, mapPolicyStoreErr(err)
	}
	s.pushIfActive(deviceID, bundle)
	return saved.ToProtocol(), bundle, nil
}

// DeleteRule removes a rule atomically with optimistic concurrency and pushes if ACTIVE.
func (s *Service) DeleteRule(ctx context.Context, deviceID, ruleID string, check store.ConcurrencyCheck) (protocol.PolicyBundle, error) {
	bundle, err := s.store.DeletePolicyRule(ctx, deviceID, ruleID, check, s.clock().UTC())
	if err != nil {
		return protocol.PolicyBundle{}, mapPolicyStoreErr(err)
	}
	s.pushIfActive(deviceID, bundle)
	return bundle, nil
}

// SetExtensionConfig validates config against the registered module's JSON Schema,
// persists into PolicyBundle.extension_configs, increments policy_version, and pushes if ACTIVE.
func (s *Service) SetExtensionConfig(ctx context.Context, deviceID, moduleID string, cfg json.RawMessage, check store.ConcurrencyCheck) (protocol.PolicyBundle, json.RawMessage, error) {
	if s.registry == nil {
		return protocol.PolicyBundle{}, nil, protocol.NewAPIError(http.StatusNotFound, "MODULE_NOT_FOUND", "module registry unavailable")
	}
	desc, exists, err := s.registry.GetDescriptor(ctx, moduleID)
	if err != nil {
		return protocol.PolicyBundle{}, nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load module")
	}
	if !exists {
		return protocol.PolicyBundle{}, nil, protocol.NewAPIError(http.StatusNotFound, "MODULE_NOT_FOUND", "module not found")
	}
	if !desc.Enabled {
		return protocol.PolicyBundle{}, nil, protocol.NewAPIError(http.StatusConflict, "MODULE_DISABLED", "module is currently disabled")
	}

	trimmed := bytes.TrimSpace(cfg)
	if len(trimmed) == 0 {
		return protocol.PolicyBundle{}, nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "config is required")
	}
	if err := modules.ValidateAgainstSchema(desc.ConfigSchema, trimmed); err != nil {
		return protocol.PolicyBundle{}, nil, protocol.NewAPIError(http.StatusBadRequest, "SCHEMA_VALIDATION_FAILED", err.Error())
	}
	canon, err := protocol.CanonicalizeJSON(trimmed)
	if err != nil {
		return protocol.PolicyBundle{}, nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "config must be valid JSON")
	}

	bundle, err := s.store.UpsertDeviceExtensionConfig(ctx, deviceID, moduleID, canon, check, s.clock().UTC())
	if err != nil {
		return protocol.PolicyBundle{}, nil, mapPolicyStoreErr(err)
	}
	s.pushIfActive(deviceID, bundle)
	return bundle, canon, nil
}

// CreateGrantForDevice creates a TemporaryGrant, bumps policy_version, and pushes if ACTIVE.
// Satisfies modules.PolicyMutator directly for M2 app_usage unlock request approvals!
func (s *Service) CreateGrantForDevice(ctx context.Context, in modules.CreateGrantInput) (protocol.TemporaryGrant, int64, string, error) {
	modID := strings.TrimSpace(in.ModuleID)
	if modID == "" {
		return protocol.TemporaryGrant{}, 0, "", protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "module_id is required")
	}
	grantType := strings.TrimSpace(in.GrantType)
	if grantType == "" {
		return protocol.TemporaryGrant{}, 0, "", protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "grant_type is required")
	}
	if in.DurationSec <= 0 || in.DurationSec > 604800 {
		return protocol.TemporaryGrant{}, 0, "", protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "duration_sec must be between 1 and 604800")
	}
	payload := bytes.TrimSpace(in.Payload)
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	} else {
		var obj map[string]any
		if err := json.Unmarshal(payload, &obj); err != nil || obj == nil {
			return protocol.TemporaryGrant{}, 0, "", protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "grant payload must be a JSON object")
		}
		var err error
		payload, err = protocol.CanonicalizeJSON(payload)
		if err != nil {
			return protocol.TemporaryGrant{}, 0, "", protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid grant payload JSON")
		}
	}

	now := s.clock().UTC()
	rec := store.TemporaryGrantRecord{
		ID:                "grt_" + uuid.NewString(),
		DeviceID:          in.DeviceID,
		ModuleID:          modID,
		GrantType:         grantType,
		DurationSec:       in.DurationSec,
		OverrideHardBlock: in.OverrideHardBlock,
		Payload:           payload,
		CreatedBy:         in.CreatedBy,
		CreatedAt:         now,
		ExpiresAt:         now.Add(time.Duration(in.DurationSec) * time.Second),
	}
	saved, bundle, err := s.store.CreateTemporaryGrant(ctx, rec, now)
	if err != nil {
		return protocol.TemporaryGrant{}, 0, "", mapPolicyStoreErr(err)
	}
	s.pushIfActive(in.DeviceID, bundle)
	return saved.ToProtocol(), bundle.PolicyVersion, bundle.PolicyHash, nil
}

// RevokeGrantForDevice revokes an active grant, bumps policy_version, and pushes if ACTIVE.
// Satisfies modules.PolicyMutator.
func (s *Service) RevokeGrantForDevice(ctx context.Context, deviceID, grantID string) (int64, string, error) {
	bundle, err := s.store.DeleteTemporaryGrant(ctx, deviceID, grantID, s.clock().UTC())
	if err != nil {
		return 0, "", mapPolicyStoreErr(err)
	}
	s.pushIfActive(deviceID, bundle)
	return bundle.PolicyVersion, bundle.PolicyHash, nil
}

// GenerateOfflineUnlockCode generates a time-windowed 8-digit HMAC-SHA256 offline unlock code
// for supported buckets (15, 30, 60 min) matching PROJECT.md §4.2.
func (s *Service) GenerateOfflineUnlockCode(ctx context.Context, device *store.Device, durationBucketMin int) (string, time.Time, error) {
	if !protocol.IsSupportedOfflineUnlockBucket(durationBucketMin) {
		return "", time.Time{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "duration_bucket_min must be one of 15, 30, or 60")
	}
	if device.RevokedAt != nil || device.OfflineUnlockSecret == "" {
		return "", time.Time{}, protocol.NewAPIError(http.StatusConflict, "CONFLICT", "device is unpaired or lacks an offline unlock secret")
	}
	code, validUntil, err := protocol.GenerateOfflineUnlockCode(device.OfflineUnlockSecret, device.ID, durationBucketMin, s.clock().UTC())
	if err != nil {
		return "", time.Time{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", err.Error())
	}
	return code, validUntil, nil
}

// BumpPolicyForGroup refreshes PolicyVersion and canonical PolicyHash (including new guardian_pin_hash)
// on all paired devices in groupID, pushing policy_update ONLY to ACTIVE devices (0 bytes to STANDBY).
// Satisfies auth.GroupPolicyBumper.
func (s *Service) BumpPolicyForGroup(ctx context.Context, groupID string) error {
	bundles, err := s.store.BumpGroupDevicePolicies(ctx, groupID, s.clock().UTC())
	if err != nil {
		return err
	}
	for _, b := range bundles {
		s.pushIfActive(b.DeviceID, b)
	}
	return nil
}

func mapPolicyStoreErr(err error) error {
	var apiErr *protocol.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		return protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "resource not found")
	case errors.Is(err, store.ErrPolicyVersionConflict):
		return protocol.NewAPIError(http.StatusConflict, "CONFLICT", "policy version or ETag conflict")
	case errors.Is(err, store.ErrConflict):
		return protocol.NewAPIError(http.StatusConflict, "CONFLICT", "conflict")
	default:
		return protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "policy storage error")
	}
}
