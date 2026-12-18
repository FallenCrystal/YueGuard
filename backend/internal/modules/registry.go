package modules

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

// CoreCapabilities are always advertised and enabled by the YueGuard platform kernel.
var CoreCapabilities = []string{
	"core.presence.v1",
	"core.standby_zero_net.v1",
	"core.policy.v1",
	"core.telemetry.v1",
}

var moduleIDRegexp = regexp.MustCompile(`^[a-z][a-z0-9_]{1,47}$`)

// IsValidModuleID validates a module identifier (rejects reserved "core").
func IsValidModuleID(id string) bool {
	if id == "core" {
		return false
	}
	return moduleIDRegexp.MatchString(id)
}

// Actor identifies the authenticated caller executing a module command.
type Actor struct {
	Kind     string // "guardian" | "admin" | "device" | "system"
	UserID   string
	GroupID  string
	DeviceID string
	Role     string // "OWNER" | "GUARDIAN" | ""
	IsAdmin  bool
}

// CommandResult is returned by GuardModule.HandleCommand.
type CommandResult struct {
	CommandID string          `json:"command_id"`
	Status    string          `json:"status"` // "accepted" | "executed" | "queued" | "rejected"
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// GuardModule is the compile-time plugin contract implemented by built-in modules
// (such as M2's app_usage and extproof) with zero edits to Core packages.
type GuardModule interface {
	Descriptor() protocol.ModuleDescriptor
	Migrate(ctx context.Context, db *sql.DB) error
	ValidatePolicy(ruleType string, schemaVersion int, payload json.RawMessage) error
	HandleTelemetry(ctx context.Context, deviceID string, env protocol.TelemetryEnvelope) ([]protocol.AlertEnvelope, error)
	HandleCommand(ctx context.Context, actor Actor, deviceID string, cmd protocol.CommandEnvelope) (CommandResult, error)
	RegisterRoutes(mux *http.ServeMux, deps ModuleDeps)
}

// PolicyConflictValidator is an OPTIONAL interface that a GuardModule may implement
// to enforce cross-rule invariants within a device's policy transaction
// (e.g., M2 app_usage rejecting conflicting same-package app_block + whitelist with 409 CONFLICT).
//
// IMPORTANT: ValidatePolicyWithExisting runs inside an open SQLite write transaction on
// YueGuard's single-connection pool (MaxOpenConns(1)). Implementations MUST validate purely
// in memory against candidate and the provided existing []protocol.PolicyRule slice, and MUST
// NEVER query ModuleDeps.DB or ModuleDeps.Store (which would deadlock the connection pool).
type PolicyConflictValidator interface {
	ValidatePolicyWithExisting(
		ctx context.Context,
		deviceID string,
		candidate protocol.PolicyRule,
		existing []protocol.PolicyRule,
	) error
}

// TelemetryValidator is an OPTIONAL interface that a GuardModule may implement to
// pre-validate telemetry payloads before atomic deduplication writes to telemetry_dedup_log.
type TelemetryValidator interface {
	ValidateTelemetry(env protocol.TelemetryEnvelope) error
}

// RealtimeBroadcaster is the narrow real-time hub seam injected into modules.
type RealtimeBroadcaster interface {
	BroadcastGroup(groupID string, eventType string, payload any)
	BroadcastAdmin(eventType string, payload any)
	BroadcastGroupAndAdmin(groupID string, eventType string, payload any)
}

// CreateGrantInput carries parameters for M2 modules (e.g., app_usage unlock approvals) to create grants.
type CreateGrantInput struct {
	DeviceID          string
	ModuleID          string
	GrantType         string
	DurationSec       int
	OverrideHardBlock bool
	Payload           json.RawMessage
	CreatedBy         string
}

// PolicyMutator is the narrow policy seam injected into GuardModule.RegisterRoutes.
type PolicyMutator interface {
	GetPolicyBundle(ctx context.Context, deviceID string) (protocol.PolicyBundle, error)
	CreateGrantForDevice(ctx context.Context, in CreateGrantInput) (protocol.TemporaryGrant, int64, string, error)
	RevokeGrantForDevice(ctx context.Context, deviceID, grantID string) (int64, string, error)
}

// ModuleMetrics records module-ingested/deduplicated events without importing internal/admin.
type ModuleMetrics interface {
	AddEventsIngested(n int64)
	AddEventsDeduplicated(n int64)
}

// OverviewCountFunc supplies an optional global admin overview KPI count (e.g., "pending_unlock_requests").
type OverviewCountFunc func(ctx context.Context) (int, error)

// GroupOverviewCountFunc supplies an optional tenant-scoped Guardian snapshot KPI count
// strictly filtered to groupID (e.g., "pending_unlock_requests").
type GroupOverviewCountFunc func(ctx context.Context, groupID string) (int, error)

// ModuleDeps bundles all narrow Core kernel seams provided to GuardModule.RegisterRoutes.
type ModuleDeps struct {
	DB                        *sql.DB
	Store                     store.Store
	Auth                      *auth.Middleware
	Alerts                    AlertDispatcher
	Realtime                  RealtimeBroadcaster
	Policy                    PolicyMutator
	Metrics                   ModuleMetrics
	Clock                     func() time.Time
	Logger                    *slog.Logger
	RegisterOverviewHook      func(metricKey string, fn OverviewCountFunc)
	RegisterGroupOverviewHook func(metricKey string, fn GroupOverviewCountFunc)
}

// Registry manages compile-time GuardModules, persistent dynamic runtime extensions,
// capability negotiation, and global/group-scoped overview hooks.
type Registry struct {
	mu                 sync.RWMutex
	builtins           map[string]GuardModule
	overviewHooks      map[string]OverviewCountFunc
	groupOverviewHooks map[string]GroupOverviewCountFunc
	store              store.Store
	clock              func() time.Time
}

// NewRegistry creates a new ModuleRegistry.
func NewRegistry(st store.Store, clock func() time.Time) *Registry {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Registry{
		builtins:           make(map[string]GuardModule),
		overviewHooks:      make(map[string]OverviewCountFunc),
		groupOverviewHooks: make(map[string]GroupOverviewCountFunc),
		store:              st,
		clock:              clock,
	}
}

// Register adds a compile-time GuardModule to the registry.
func (r *Registry) Register(m GuardModule) error {
	if m == nil {
		return errors.New("module must not be nil")
	}
	desc := m.Descriptor()
	if !IsValidModuleID(desc.ID) {
		return fmt.Errorf("invalid module id %q", desc.ID)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.builtins[desc.ID]; exists {
		return fmt.Errorf("module %q is already registered", desc.ID)
	}
	r.builtins[desc.ID] = m
	return nil
}

// Get retrieves a compile-time GuardModule by ID.
func (r *Registry) Get(moduleID string) (GuardModule, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.builtins[moduleID]
	return m, ok
}

// RegisterOverviewHook registers a global KPI provider queried by GET /api/v1/admin/overview
// and Admin WS snapshots.
func (r *Registry) RegisterOverviewHook(key string, fn OverviewCountFunc) {
	if strings.TrimSpace(key) == "" || fn == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.overviewHooks[key] = fn
}

// QueryOverviewHook invokes a registered global overview KPI hook, returning (0, nil) if unregistered.
func (r *Registry) QueryOverviewHook(ctx context.Context, key string) (int, error) {
	r.mu.RLock()
	fn, ok := r.overviewHooks[key]
	r.mu.RUnlock()
	if !ok || fn == nil {
		return 0, nil
	}
	return fn(ctx)
}

// RegisterGroupOverviewHook registers a tenant-scoped KPI provider queried by Guardian WS/SSE snapshots.
func (r *Registry) RegisterGroupOverviewHook(key string, fn GroupOverviewCountFunc) {
	if strings.TrimSpace(key) == "" || fn == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.groupOverviewHooks[key] = fn
}

// QueryGroupOverviewHook invokes a registered tenant-scoped KPI hook for groupID, returning (0, nil) if unregistered.
func (r *Registry) QueryGroupOverviewHook(ctx context.Context, key, groupID string) (int, error) {
	if strings.TrimSpace(groupID) == "" {
		return 0, nil
	}
	r.mu.RLock()
	fn, ok := r.groupOverviewHooks[key]
	r.mu.RUnlock()
	if !ok || fn == nil {
		return 0, nil
	}
	return fn(ctx, groupID)
}

func normalizeDescriptor(desc protocol.ModuleDescriptor, builtin bool) protocol.ModuleDescriptor {
	desc.Builtin = builtin
	if desc.Capabilities == nil {
		desc.Capabilities = []string{}
	}
	if desc.EventTypes == nil {
		desc.EventTypes = []string{}
	}
	if len(desc.ConfigSchema) == 0 {
		desc.ConfigSchema = json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return desc
}

func mergeBuiltinWithOverride(base protocol.ModuleDescriptor, ov *store.DynamicModuleRecord) protocol.ModuleDescriptor {
	d := normalizeDescriptor(base, true)
	if ov == nil {
		return d
	}
	d.Enabled = ov.Enabled
	if ov.Name != "" {
		d.Name = ov.Name
	}
	if ov.Version != "" {
		d.Version = ov.Version
	}
	if ov.Description != "" {
		d.Description = ov.Description
	}
	if len(ov.ConfigSchema) > 0 {
		d.ConfigSchema = ov.ConfigSchema
	}
	if ov.Capabilities != nil {
		d.Capabilities = ov.Capabilities
	}
	if ov.EventTypes != nil {
		d.EventTypes = ov.EventTypes
	}
	d.UpdatedAt = ov.UpdatedAt
	return normalizeDescriptor(d, true)
}

func dynamicRecordToDescriptor(rec store.DynamicModuleRecord) protocol.ModuleDescriptor {
	return normalizeDescriptor(protocol.ModuleDescriptor{
		ID:           rec.ID,
		Name:         rec.Name,
		Version:      rec.Version,
		Description:  rec.Description,
		Enabled:      rec.Enabled,
		Builtin:      false,
		Capabilities: rec.Capabilities,
		ConfigSchema: rec.ConfigSchema,
		EventTypes:   rec.EventTypes,
		CreatedAt:    rec.CreatedAt,
		UpdatedAt:    rec.UpdatedAt,
	}, false)
}

// GetDescriptor looks up either a built-in GuardModule (overlaying any persisted override)
// or a dynamic runtime extension module.
func (r *Registry) GetDescriptor(ctx context.Context, moduleID string) (protocol.ModuleDescriptor, bool, error) {
	r.mu.RLock()
	builtinMod, isBuiltin := r.builtins[moduleID]
	r.mu.RUnlock()

	if isBuiltin {
		base := builtinMod.Descriptor()
		if r.store != nil {
			ov, err := r.store.GetDynamicModule(ctx, moduleID)
			if err == nil && ov != nil {
				return mergeBuiltinWithOverride(base, ov), true, nil
			}
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return protocol.ModuleDescriptor{}, false, err
			}
		}
		return normalizeDescriptor(base, true), true, nil
	}

	if r.store == nil {
		return protocol.ModuleDescriptor{}, false, nil
	}
	rec, err := r.store.GetDynamicModule(ctx, moduleID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return protocol.ModuleDescriptor{}, false, nil
		}
		return protocol.ModuleDescriptor{}, false, err
	}
	if rec.BuiltInOverride {
		// Orphan override row for a built-in module not currently registered
		return protocol.ModuleDescriptor{}, false, nil
	}
	return dynamicRecordToDescriptor(*rec), true, nil
}

// ListDescriptors returns all built-in and dynamic modules sorted deterministically by ID.
func (r *Registry) ListDescriptors(ctx context.Context) ([]protocol.ModuleDescriptor, error) {
	r.mu.RLock()
	builtinsCopy := make(map[string]GuardModule, len(r.builtins))
	for k, v := range r.builtins {
		builtinsCopy[k] = v
	}
	r.mu.RUnlock()

	overrides := make(map[string]store.DynamicModuleRecord)
	dynamics := make([]store.DynamicModuleRecord, 0)
	if r.store != nil {
		recs, err := r.store.ListDynamicModules(ctx)
		if err != nil {
			return nil, err
		}
		for _, rec := range recs {
			if _, isBuiltin := builtinsCopy[rec.ID]; isBuiltin {
				overrides[rec.ID] = rec
			} else if !rec.BuiltInOverride {
				dynamics = append(dynamics, rec)
			}
		}
	}

	out := make([]protocol.ModuleDescriptor, 0, len(builtinsCopy)+len(dynamics))
	for id, m := range builtinsCopy {
		var ovPtr *store.DynamicModuleRecord
		if ov, ok := overrides[id]; ok {
			ovCopy := ov
			ovPtr = &ovCopy
		}
		out = append(out, mergeBuiltinWithOverride(m.Descriptor(), ovPtr))
	}
	for _, rec := range dynamics {
		out = append(out, dynamicRecordToDescriptor(rec))
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// ListModuleIDs returns sorted IDs of all registered modules (built-in + dynamic).
func (r *Registry) ListModuleIDs(ctx context.Context) ([]string, error) {
	descs, err := r.ListDescriptors(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(descs))
	for _, d := range descs {
		ids = append(ids, d.ID)
	}
	return ids, nil
}

// NegotiateCapabilities computes the deduplicated intersection of clientCaps against
// Core capabilities plus capabilities of all currently enabled built-in and dynamic modules.
func (r *Registry) NegotiateCapabilities(ctx context.Context, clientCaps []string) ([]string, error) {
	enabledSet := make(map[string]struct{}, len(CoreCapabilities)+8)
	for _, c := range CoreCapabilities {
		enabledSet[c] = struct{}{}
	}
	descs, err := r.ListDescriptors(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range descs {
		if !d.Enabled {
			continue
		}
		for _, c := range d.Capabilities {
			if strings.TrimSpace(c) != "" {
				enabledSet[c] = struct{}{}
			}
		}
	}

	result := make([]string, 0, len(clientCaps))
	seen := make(map[string]struct{}, len(clientCaps))
	for _, capName := range clientCaps {
		c := strings.TrimSpace(capName)
		if c == "" {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		if _, allowed := enabledSet[c]; allowed {
			seen[c] = struct{}{}
			result = append(result, c)
		}
	}
	return result, nil
}

// CreateDynamicModuleInput holds validated inputs for POST /api/v1/modules.
type CreateDynamicModuleInput struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Version      string          `json:"version"`
	Description  string          `json:"description"`
	Enabled      *bool           `json:"enabled"`
	Capabilities []string        `json:"capabilities"`
	ConfigSchema json.RawMessage `json:"config_schema"`
	EventTypes   []string        `json:"event_types"`
}

// CreateDynamicModule validates and persists a new dynamic runtime extension module.
func (r *Registry) CreateDynamicModule(ctx context.Context, createdBy string, in CreateDynamicModuleInput) (protocol.ModuleDescriptor, error) {
	id := strings.TrimSpace(in.ID)
	if !IsValidModuleID(id) {
		return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "module id must match ^[a-z][a-z0-9_]{1,47}$ and cannot be 'core'")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 120 {
		return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "module name must be 1..120 characters")
	}
	version := strings.TrimSpace(in.Version)
	if version == "" {
		version = "1.0.0"
	}
	if len(version) > 32 {
		return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "module version exceeds 32 characters")
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	schema := in.ConfigSchema
	if len(strings.TrimSpace(string(schema))) == 0 {
		schema = json.RawMessage(`{"type":"object","properties":{}}`)
	}
	if err := ValidateSchemaDefinition(schema); err != nil {
		return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_SCHEMA", err.Error())
	}

	r.mu.RLock()
	_, isBuiltin := r.builtins[id]
	r.mu.RUnlock()
	if isBuiltin {
		return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusConflict, "MODULE_ALREADY_EXISTS", "a built-in module with this id already exists")
	}

	caps := in.Capabilities
	if caps == nil {
		caps = []string{}
	}
	evTypes := in.EventTypes
	if evTypes == nil {
		evTypes = []string{}
	}

	now := r.clock().UTC()
	rec := store.DynamicModuleRecord{
		ID:              id,
		Name:            name,
		Version:         version,
		Description:     strings.TrimSpace(in.Description),
		BuiltInOverride: false,
		Enabled:         enabled,
		Capabilities:    caps,
		ConfigSchema:    schema,
		EventTypes:      evTypes,
		CreatedBy:       createdBy,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := r.store.CreateDynamicModule(ctx, rec); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusConflict, "MODULE_ALREADY_EXISTS", "module with this id already exists")
		}
		return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to register module")
	}
	return dynamicRecordToDescriptor(rec), nil
}

// PatchModuleInput holds optional updates for PATCH /api/v1/modules/{module_id}.
type PatchModuleInput struct {
	Enabled      *bool           `json:"enabled"`
	Name         *string         `json:"name"`
	Version      *string         `json:"version"`
	Description  *string         `json:"description"`
	ConfigSchema json.RawMessage `json:"config_schema"`
	Capabilities []string        `json:"capabilities"`
	EventTypes   []string        `json:"event_types"`
}

// PatchModule updates an existing dynamic or built-in module descriptor (persisting overrides).
func (r *Registry) PatchModule(ctx context.Context, moduleID string, in PatchModuleInput) (protocol.ModuleDescriptor, error) {
	desc, exists, err := r.GetDescriptor(ctx, moduleID)
	if err != nil {
		return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load module")
	}
	if !exists {
		return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusNotFound, "MODULE_NOT_FOUND", "module not found")
	}

	if in.Enabled != nil {
		desc.Enabled = *in.Enabled
	}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || utf8.RuneCountInString(name) > 120 {
			return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "module name must be 1..120 characters")
		}
		desc.Name = name
	}
	if in.Version != nil {
		ver := strings.TrimSpace(*in.Version)
		if ver == "" || len(ver) > 32 {
			return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid module version")
		}
		desc.Version = ver
	}
	if in.Description != nil {
		desc.Description = strings.TrimSpace(*in.Description)
	}
	if len(strings.TrimSpace(string(in.ConfigSchema))) > 0 {
		if err := ValidateSchemaDefinition(in.ConfigSchema); err != nil {
			return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_SCHEMA", err.Error())
		}
		desc.ConfigSchema = in.ConfigSchema
	}
	if in.Capabilities != nil {
		desc.Capabilities = in.Capabilities
	}
	if in.EventTypes != nil {
		desc.EventTypes = in.EventTypes
	}

	now := r.clock().UTC()
	createdAt := desc.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	rec := store.DynamicModuleRecord{
		ID:              desc.ID,
		Name:            desc.Name,
		Version:         desc.Version,
		Description:     desc.Description,
		BuiltInOverride: desc.Builtin,
		Enabled:         desc.Enabled,
		Capabilities:    desc.Capabilities,
		ConfigSchema:    desc.ConfigSchema,
		EventTypes:      desc.EventTypes,
		CreatedAt:       createdAt,
		UpdatedAt:       now,
	}
	if err := r.store.UpsertDynamicModule(ctx, rec); err != nil {
		return protocol.ModuleDescriptor{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to update module")
	}
	desc.UpdatedAt = now
	return normalizeDescriptor(desc, desc.Builtin), nil
}
