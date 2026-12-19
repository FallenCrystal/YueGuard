package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const DefaultJWTSecret = "yueguard-dev-secret-change-me"

// Config holds all runtime server settings and protocol timers.
type Config struct {
	Addr                  string // YUEGUARD_ADDR, default ":8080"
	DBPath                string // YUEGUARD_DB_PATH, default "./yueguard.db"
	JWTSecret             string // YUEGUARD_JWT_SECRET, default "yueguard-dev-secret-change-me"
	HeartbeatIntervalSec  int    // YUEGUARD_HEARTBEAT_INTERVAL_SEC, default 60
	HeartbeatTimeoutSec   int    // YUEGUARD_HEARTBEAT_TIMEOUT_SEC, default 135
	GraceWindowSec        int    // YUEGUARD_GRACE_WINDOW_SEC, default 10
	BatchFlushIntervalSec int    // YUEGUARD_BATCH_FLUSH_INTERVAL_SEC, default 300
	BatchMaxEvents        int    // YUEGUARD_BATCH_MAX_EVENTS, default 20
	StandbyDebounceMs     int    // YUEGUARD_STANDBY_DEBOUNCE_MS, default 2000
	StandbyFlushTimeoutMs int    // YUEGUARD_STANDBY_FLUSH_TIMEOUT_MS, default 2000
	PairingTTLSec         int    // YUEGUARD_PAIRING_TTL_SEC, default 600
	ClockSkewThresholdSec int    // YUEGUARD_CLOCK_SKEW_THRESHOLD_SEC, default 60
	WebhookURL              string // YUEGUARD_WEBHOOK_URL, default ""
	AllowPublicRegistration bool   // YUEGUARD_ALLOW_PUBLIC_REGISTRATION, default false

	// Optional operational tuning
	AccessTokenTTLSec      int    // YUEGUARD_ACCESS_TOKEN_TTL_SEC, default 3600
	RefreshTokenTTLSec     int    // YUEGUARD_REFRESH_TOKEN_TTL_SEC, default 2592000 (30d)
	Argon2MemoryKB         uint32 // YUEGUARD_ARGON2_MEMORY_KB, default 19456
	LogLevel               string // YUEGUARD_LOG_LEVEL, default "info"
	BootstrapAdminEmail    string // YUEGUARD_BOOTSTRAP_ADMIN_EMAIL, default ""
	BootstrapAdminPassword string // YUEGUARD_BOOTSTRAP_ADMIN_PASSWORD, default ""
	BootstrapAdminName     string // YUEGUARD_BOOTSTRAP_ADMIN_NAME, default "Admin"
}

// Default returns a Config populated with documented defaults from PROJECT.md §1.
func Default() Config {
	return Config{
		Addr:                  ":8080",
		DBPath:                "./yueguard.db",
		JWTSecret:             DefaultJWTSecret,
		HeartbeatIntervalSec:  60,
		HeartbeatTimeoutSec:   135,
		GraceWindowSec:        10,
		BatchFlushIntervalSec: 300,
		BatchMaxEvents:        20,
		StandbyDebounceMs:     2000,
		StandbyFlushTimeoutMs: 2000,
		PairingTTLSec:         600,
		ClockSkewThresholdSec: 60,
		WebhookURL:              "",
		AllowPublicRegistration: false,
		AccessTokenTTLSec:       3600,
		RefreshTokenTTLSec:    2592000,
		Argon2MemoryKB:        19456,
		LogLevel:              "info",
		BootstrapAdminName:    "Admin",
	}
}

// LoadFromEnv loads configuration from process environment variables and validates it.
func LoadFromEnv() (Config, error) {
	return LoadFromLookup(os.LookupEnv)
}

// LoadFromLookup loads configuration using a custom env lookup function (testable without mutating process env).
func LoadFromLookup(lookup func(string) (string, bool)) (Config, error) {
	cfg := Default()

	getString := func(key string, dst *string) {
		if v, ok := lookup(key); ok {
			trimmed := strings.TrimSpace(v)
			if trimmed != "" || key == "YUEGUARD_WEBHOOK_URL" {
				*dst = trimmed
			}
		}
	}
	getInt := func(key string, dst *int) error {
		v, ok := lookup(key)
		if !ok || strings.TrimSpace(v) == "" {
			return nil
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid integer for %s: %w", key, err)
		}
		*dst = n
		return nil
	}
	getUint32 := func(key string, dst *uint32) error {
		v, ok := lookup(key)
		if !ok || strings.TrimSpace(v) == "" {
			return nil
		}
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
		if err != nil {
			return fmt.Errorf("invalid uint32 for %s: %w", key, err)
		}
		*dst = uint32(n)
		return nil
	}
	getBool := func(key string, dst *bool) error {
		v, ok := lookup(key)
		if !ok || strings.TrimSpace(v) == "" {
			return nil
		}
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %w", key, err)
		}
		*dst = b
		return nil
	}

	getString("YUEGUARD_ADDR", &cfg.Addr)
	getString("YUEGUARD_DB_PATH", &cfg.DBPath)
	getString("YUEGUARD_JWT_SECRET", &cfg.JWTSecret)
	getString("YUEGUARD_WEBHOOK_URL", &cfg.WebhookURL)
	getString("YUEGUARD_LOG_LEVEL", &cfg.LogLevel)
	getString("YUEGUARD_BOOTSTRAP_ADMIN_EMAIL", &cfg.BootstrapAdminEmail)
	getString("YUEGUARD_BOOTSTRAP_ADMIN_PASSWORD", &cfg.BootstrapAdminPassword)
	getString("YUEGUARD_BOOTSTRAP_ADMIN_NAME", &cfg.BootstrapAdminName)

	intVars := []struct {
		key string
		dst *int
	}{
		{"YUEGUARD_HEARTBEAT_INTERVAL_SEC", &cfg.HeartbeatIntervalSec},
		{"YUEGUARD_HEARTBEAT_TIMEOUT_SEC", &cfg.HeartbeatTimeoutSec},
		{"YUEGUARD_GRACE_WINDOW_SEC", &cfg.GraceWindowSec},
		{"YUEGUARD_BATCH_FLUSH_INTERVAL_SEC", &cfg.BatchFlushIntervalSec},
		{"YUEGUARD_BATCH_MAX_EVENTS", &cfg.BatchMaxEvents},
		{"YUEGUARD_STANDBY_DEBOUNCE_MS", &cfg.StandbyDebounceMs},
		{"YUEGUARD_STANDBY_FLUSH_TIMEOUT_MS", &cfg.StandbyFlushTimeoutMs},
		{"YUEGUARD_PAIRING_TTL_SEC", &cfg.PairingTTLSec},
		{"YUEGUARD_CLOCK_SKEW_THRESHOLD_SEC", &cfg.ClockSkewThresholdSec},
		{"YUEGUARD_ACCESS_TOKEN_TTL_SEC", &cfg.AccessTokenTTLSec},
		{"YUEGUARD_REFRESH_TOKEN_TTL_SEC", &cfg.RefreshTokenTTLSec},
	}
	for _, iv := range intVars {
		if err := getInt(iv.key, iv.dst); err != nil {
			return Config{}, err
		}
	}
	if err := getUint32("YUEGUARD_ARGON2_MEMORY_KB", &cfg.Argon2MemoryKB); err != nil {
		return Config{}, err
	}
	if err := getBool("YUEGUARD_ALLOW_PUBLIC_REGISTRATION", &cfg.AllowPublicRegistration); err != nil {
		return Config{}, err
	}

	cfg.LogLevel = strings.ToLower(strings.TrimSpace(cfg.LogLevel))

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate verifies all invariants on Config.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Addr) == "" {
		return fmt.Errorf("YUEGUARD_ADDR must be non-empty")
	}
	if strings.TrimSpace(c.DBPath) == "" {
		return fmt.Errorf("YUEGUARD_DB_PATH must be non-empty")
	}
	if strings.TrimSpace(c.JWTSecret) == "" {
		return fmt.Errorf("YUEGUARD_JWT_SECRET must be non-empty")
	}
	if c.HeartbeatIntervalSec < 1 {
		return fmt.Errorf("YUEGUARD_HEARTBEAT_INTERVAL_SEC must be >= 1, got %d", c.HeartbeatIntervalSec)
	}
	if c.HeartbeatTimeoutSec <= c.HeartbeatIntervalSec {
		return fmt.Errorf("YUEGUARD_HEARTBEAT_TIMEOUT_SEC (%d) must be > YUEGUARD_HEARTBEAT_INTERVAL_SEC (%d)", c.HeartbeatTimeoutSec, c.HeartbeatIntervalSec)
	}
	if c.GraceWindowSec < 1 {
		return fmt.Errorf("YUEGUARD_GRACE_WINDOW_SEC must be >= 1, got %d", c.GraceWindowSec)
	}
	if c.BatchFlushIntervalSec < 1 {
		return fmt.Errorf("YUEGUARD_BATCH_FLUSH_INTERVAL_SEC must be >= 1, got %d", c.BatchFlushIntervalSec)
	}
	if c.BatchMaxEvents < 1 {
		return fmt.Errorf("YUEGUARD_BATCH_MAX_EVENTS must be >= 1, got %d", c.BatchMaxEvents)
	}
	if c.StandbyDebounceMs < 0 {
		return fmt.Errorf("YUEGUARD_STANDBY_DEBOUNCE_MS must be >= 0, got %d", c.StandbyDebounceMs)
	}
	if c.StandbyFlushTimeoutMs < 0 {
		return fmt.Errorf("YUEGUARD_STANDBY_FLUSH_TIMEOUT_MS must be >= 0, got %d", c.StandbyFlushTimeoutMs)
	}
	if c.PairingTTLSec < 1 || c.PairingTTLSec > 86400 {
		return fmt.Errorf("YUEGUARD_PAIRING_TTL_SEC must be in [1, 86400], got %d", c.PairingTTLSec)
	}
	if c.ClockSkewThresholdSec < 1 {
		return fmt.Errorf("YUEGUARD_CLOCK_SKEW_THRESHOLD_SEC must be >= 1, got %d", c.ClockSkewThresholdSec)
	}
	if c.AccessTokenTTLSec < 10 {
		return fmt.Errorf("YUEGUARD_ACCESS_TOKEN_TTL_SEC must be >= 10, got %d", c.AccessTokenTTLSec)
	}
	if c.RefreshTokenTTLSec < 60 {
		return fmt.Errorf("YUEGUARD_REFRESH_TOKEN_TTL_SEC must be >= 60, got %d", c.RefreshTokenTTLSec)
	}
	if c.Argon2MemoryKB < 4096 {
		return fmt.Errorf("YUEGUARD_ARGON2_MEMORY_KB must be >= 4096, got %d", c.Argon2MemoryKB)
	}
	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("YUEGUARD_LOG_LEVEL must be one of debug|info|warn|error, got %q", c.LogLevel)
	}
	if (c.BootstrapAdminEmail != "") != (c.BootstrapAdminPassword != "") {
		return fmt.Errorf("YUEGUARD_BOOTSTRAP_ADMIN_EMAIL and YUEGUARD_BOOTSTRAP_ADMIN_PASSWORD must both be set together")
	}
	if c.BootstrapAdminPassword != "" && len(c.BootstrapAdminPassword) < 6 {
		return fmt.Errorf("YUEGUARD_BOOTSTRAP_ADMIN_PASSWORD must be at least 6 characters")
	}
	return nil
}

// AccessTokenTTL returns the configured access token lifetime.
func (c Config) AccessTokenTTL() time.Duration {
	return time.Duration(c.AccessTokenTTLSec) * time.Second
}

// RefreshTokenTTL returns the configured refresh token lifetime.
func (c Config) RefreshTokenTTL() time.Duration {
	return time.Duration(c.RefreshTokenTTLSec) * time.Second
}

// UsingDefaultJWTSecret reports whether the default development JWT secret is still in use.
func (c Config) UsingDefaultJWTSecret() bool {
	return c.JWTSecret == DefaultJWTSecret
}
