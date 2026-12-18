package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

const (
	fileCredentials   = "credentials.json"
	filePolicyBundle  = "policy_bundle.json"
	fileOutbox        = "outbox.json"
	fileRedeemedCodes = "redeemed_offline_codes.json"
	fileUsageState    = "usage_state.json"
	fileRuntimeMarker = "runtime_marker.json"
)

// Credentials holds paired device identity and secrets persisted at mode 0600.
type Credentials struct {
	Paired              bool   `json:"paired"`
	DeviceID            string `json:"device_id"`
	GroupID             string `json:"group_id"`
	DeviceName          string `json:"device_name"`
	Platform            string `json:"platform"`
	DeviceToken         string `json:"device_token"`
	OfflineUnlockSecret string `json:"offline_unlock_secret"`
}

// OutboxFile holds buffered telemetry events persisted durably across restarts and SIGKILL.
type OutboxFile struct {
	Events []protocol.TelemetryEnvelope `json:"events"`
}

// RedeemedCodeRecord tracks one single-use offline 8-digit HMAC unlock redemption.
type RedeemedCodeRecord struct {
	Slot       int64     `json:"slot"`
	Code       string    `json:"code"`
	BucketMin  int       `json:"bucket_min"`
	PackageID  string    `json:"package_id"`
	RedeemedAt time.Time `json:"redeemed_at"`
}

// RedeemedCodesFile persists all locally redeemed offline unlock codes.
type RedeemedCodesFile struct {
	Codes map[string]RedeemedCodeRecord `json:"codes"`
}

// ActiveSessionState tracks the current foreground app session, separating continuous session
// duration (for session_limit) from un-flushed segment duration (for checkpoint flushes).
type ActiveSessionState struct {
	SessionID               string    `json:"session_id"`
	PackageID               string    `json:"package_id"`
	DisplayName             string    `json:"display_name"`
	Category                string    `json:"category"`
	StartedAt               time.Time `json:"started_at"`
	ContinuousStartedMonoMs int64     `json:"continuous_started_mono_ms"`
	SegmentStartedMonoMs    int64     `json:"segment_started_mono_ms"`
	SegmentStartedAt        time.Time `json:"segment_started_at"`
	SegmentAccumulatedMs    int64     `json:"segment_accumulated_ms"`
}

// InstalledAppMeta caches locally discovered installed app metadata.
type InstalledAppMeta struct {
	PackageID   string `json:"package_id"`
	DisplayName string `json:"display_name"`
	Category    string `json:"category"`
	IsSystemApp bool   `json:"is_system_app"`
	VersionName string `json:"version_name"`
}

// UsageState persists daily quota accumulators, active session checkpoint, local offline grants,
// PIN lockout state, permissions, monotonic state_seq, and crash recovery metadata.
type UsageState struct {
	LocalDate           string                      `json:"local_date"`
	TimezoneOffsetMin   int                         `json:"timezone_offset_min"`
	StateSeq            int64                       `json:"state_seq"`
	DailyAppUsedMs      map[string]int64            `json:"daily_app_used_ms"`
	DailyCategoryUsedMs map[string]int64            `json:"daily_category_used_ms"`
	DailyGlobalUsedMs   int64                       `json:"daily_global_used_ms"`
	FiredWarnThresholds map[string]bool             `json:"fired_warn_thresholds"`
	CooldownUntilByRule map[string]time.Time        `json:"cooldown_until_by_rule"`
	LocalGrants         []protocol.TemporaryGrant   `json:"local_grants"`
	ActiveSession       *ActiveSessionState         `json:"active_session"`
	PinFailedAttempts   int                         `json:"pin_failed_attempts"`
	PinLockoutLevel     int                         `json:"pin_lockout_level"`
	PinLockedUntil      *time.Time                  `json:"pin_locked_until"`
	PendingLastExitInfo *protocol.LastExitInfo      `json:"pending_last_exit_info"`
	Permissions         protocol.DevicePermissions  `json:"permissions"`
	InstalledApps       map[string]InstalledAppMeta `json:"installed_apps"`
	AppGroups           map[string][]string         `json:"app_groups"`
}

// RuntimeMarker detects ungraceful process termination (e.g. SIGKILL) across restarts.
type RuntimeMarker struct {
	CleanExit  bool      `json:"clean_exit"`
	PID        int       `json:"pid"`
	StartedAt  time.Time `json:"started_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	WasStandby bool      `json:"was_standby"`
	ExitReason string    `json:"exit_reason,omitempty"`
}

// LocalStore provides atomic JSON file persistence in --data-dir (temp + fsync + os.Rename, 0600).
type LocalStore struct {
	dir string
}

// OpenLocalStore creates dataDir if needed (0700) and returns a LocalStore.
func OpenLocalStore(dataDir string) (*LocalStore, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create agent data-dir: %w", err)
	}
	return &LocalStore{dir: dataDir}, nil
}

func (s *LocalStore) path(name string) string {
	return filepath.Join(s.dir, name)
}

// WriteFileAtomic atomically writes raw bytes to targetPath using sibling temp file + fsync + os.Rename.
func WriteFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	success = true
	return nil
}

func (s *LocalStore) writeJSON(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return WriteFileAtomic(s.path(name), b, 0o600)
}

func (s *LocalStore) readJSON(name string, dst any) (bool, error) {
	b, err := os.ReadFile(s.path(name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if len(b) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return false, err
	}
	return true, nil
}

func (s *LocalStore) LoadCredentials() (Credentials, error) {
	var c Credentials
	_, err := s.readJSON(fileCredentials, &c)
	return c, err
}

func (s *LocalStore) SaveCredentials(c Credentials) error {
	return s.writeJSON(fileCredentials, c)
}

func (s *LocalStore) LoadPolicyBundle() (protocol.PolicyBundle, error) {
	b := protocol.PolicyBundle{
		Rules:            make([]protocol.PolicyRule, 0),
		ActiveGrants:     make([]protocol.TemporaryGrant, 0),
		ExtensionConfigs: make(map[string]json.RawMessage),
	}
	_, err := s.readJSON(filePolicyBundle, &b)
	if b.Rules == nil {
		b.Rules = make([]protocol.PolicyRule, 0)
	}
	if b.ActiveGrants == nil {
		b.ActiveGrants = make([]protocol.TemporaryGrant, 0)
	}
	if b.ExtensionConfigs == nil {
		b.ExtensionConfigs = make(map[string]json.RawMessage)
	}
	return b, err
}

func (s *LocalStore) SavePolicyBundle(b protocol.PolicyBundle) error {
	if b.Rules == nil {
		b.Rules = make([]protocol.PolicyRule, 0)
	}
	if b.ActiveGrants == nil {
		b.ActiveGrants = make([]protocol.TemporaryGrant, 0)
	}
	if b.ExtensionConfigs == nil {
		b.ExtensionConfigs = make(map[string]json.RawMessage)
	}
	return s.writeJSON(filePolicyBundle, b)
}

func (s *LocalStore) LoadOutbox() (OutboxFile, error) {
	o := OutboxFile{Events: make([]protocol.TelemetryEnvelope, 0)}
	_, err := s.readJSON(fileOutbox, &o)
	if o.Events == nil {
		o.Events = make([]protocol.TelemetryEnvelope, 0)
	}
	return o, err
}

func (s *LocalStore) SaveOutbox(o OutboxFile) error {
	if o.Events == nil {
		o.Events = make([]protocol.TelemetryEnvelope, 0)
	}
	return s.writeJSON(fileOutbox, o)
}

func (s *LocalStore) LoadRedeemedCodes() (RedeemedCodesFile, error) {
	r := RedeemedCodesFile{Codes: make(map[string]RedeemedCodeRecord)}
	_, err := s.readJSON(fileRedeemedCodes, &r)
	if r.Codes == nil {
		r.Codes = make(map[string]RedeemedCodeRecord)
	}
	return r, err
}

func (s *LocalStore) SaveRedeemedCodes(r RedeemedCodesFile) error {
	if r.Codes == nil {
		r.Codes = make(map[string]RedeemedCodeRecord)
	}
	return s.writeJSON(fileRedeemedCodes, r)
}

func newDefaultUsageState(now time.Time) UsageState {
	_, offsetSec := now.Local().Zone()
	tzMin := offsetSec / 60
	loc := time.FixedZone("device", tzMin*60)
	return UsageState{
		LocalDate:           now.UTC().In(loc).Format("2006-01-02"),
		TimezoneOffsetMin:   tzMin,
		StateSeq:            0,
		DailyAppUsedMs:      make(map[string]int64),
		DailyCategoryUsedMs: make(map[string]int64),
		FiredWarnThresholds: make(map[string]bool),
		CooldownUntilByRule: make(map[string]time.Time),
		LocalGrants:         make([]protocol.TemporaryGrant, 0),
		Permissions:         protocol.DefaultDevicePermissions(),
		InstalledApps:       make(map[string]InstalledAppMeta),
		AppGroups:           make(map[string][]string),
	}
}

func (s *LocalStore) LoadUsageState(now time.Time) (UsageState, error) {
	u := newDefaultUsageState(now)
	exists, err := s.readJSON(fileUsageState, &u)
	if err != nil {
		return u, err
	}
	if !exists {
		return u, nil
	}
	if u.DailyAppUsedMs == nil {
		u.DailyAppUsedMs = make(map[string]int64)
	}
	if u.DailyCategoryUsedMs == nil {
		u.DailyCategoryUsedMs = make(map[string]int64)
	}
	if u.FiredWarnThresholds == nil {
		u.FiredWarnThresholds = make(map[string]bool)
	}
	if u.CooldownUntilByRule == nil {
		u.CooldownUntilByRule = make(map[string]time.Time)
	}
	if u.LocalGrants == nil {
		u.LocalGrants = make([]protocol.TemporaryGrant, 0)
	}
	if u.InstalledApps == nil {
		u.InstalledApps = make(map[string]InstalledAppMeta)
	}
	if u.AppGroups == nil {
		u.AppGroups = make(map[string][]string)
	}
	return u, nil
}

func (s *LocalStore) SaveUsageState(u UsageState) error {
	return s.writeJSON(fileUsageState, u)
}

func (s *LocalStore) LoadRuntimeMarker() (RuntimeMarker, bool, error) {
	var m RuntimeMarker
	exists, err := s.readJSON(fileRuntimeMarker, &m)
	return m, exists, err
}

func (s *LocalStore) SaveRuntimeMarker(m RuntimeMarker) error {
	return s.writeJSON(fileRuntimeMarker, m)
}
