package config

import (
	"testing"
	"time"
)

func TestDefaultConfigMatchesFrozenContract(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() unexpected error: %v", err)
	}
	if cfg.Addr != ":8080" || cfg.DBPath != "./yueguard.db" || cfg.JWTSecret != DefaultJWTSecret {
		t.Fatalf("unexpected core defaults: %+v", cfg)
	}
	if cfg.HeartbeatIntervalSec != 60 || cfg.HeartbeatTimeoutSec != 135 || cfg.GraceWindowSec != 10 {
		t.Fatalf("unexpected liveness timer defaults: %+v", cfg)
	}
	if cfg.BatchFlushIntervalSec != 300 || cfg.BatchMaxEvents != 20 {
		t.Fatalf("unexpected batch defaults: %+v", cfg)
	}
	if cfg.StandbyDebounceMs != 2000 || cfg.StandbyFlushTimeoutMs != 2000 {
		t.Fatalf("unexpected standby defaults: %+v", cfg)
	}
	if cfg.PairingTTLSec != 600 || cfg.ClockSkewThresholdSec != 60 || cfg.WebhookURL != "" {
		t.Fatalf("unexpected pairing/skew/webhook defaults: %+v", cfg)
	}
	if cfg.AllowPublicRegistration {
		t.Fatalf("expected AllowPublicRegistration default to be false")
	}
	if !cfg.UsingDefaultJWTSecret() {
		t.Fatalf("expected UsingDefaultJWTSecret() == true")
	}
	if cfg.AccessTokenTTL() != 3600*time.Second || cfg.RefreshTokenTTL() != 2592000*time.Second {
		t.Fatalf("unexpected token TTLs")
	}
}

func TestLoadFromLookupAcceleratedE2EEnv(t *testing.T) {
	env := map[string]string{
		"YUEGUARD_ADDR":                    "127.0.0.1:0",
		"YUEGUARD_DB_PATH":                 "/tmp/test.db",
		"YUEGUARD_JWT_SECRET":              "custom-strong-secret",
		"YUEGUARD_HEARTBEAT_INTERVAL_SEC":  "1",
		"YUEGUARD_HEARTBEAT_TIMEOUT_SEC":   "3",
		"YUEGUARD_GRACE_WINDOW_SEC":        "1",
		"YUEGUARD_BATCH_FLUSH_INTERVAL_SEC": "2",
		"YUEGUARD_BATCH_MAX_EVENTS":        "5",
		"YUEGUARD_STANDBY_DEBOUNCE_MS":     "0",
		"YUEGUARD_STANDBY_FLUSH_TIMEOUT_MS": "500",
		"YUEGUARD_PAIRING_TTL_SEC":         "1",
		"YUEGUARD_CLOCK_SKEW_THRESHOLD_SEC": "60",
		"YUEGUARD_WEBHOOK_URL":               "http://127.0.0.1:19999/dead-webhook",
		"YUEGUARD_ALLOW_PUBLIC_REGISTRATION": "true",
		"YUEGUARD_LOG_LEVEL":                 "DEBUG",
	}
	cfg, err := LoadFromLookup(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("LoadFromLookup failed: %v", err)
	}
	if cfg.UsingDefaultJWTSecret() {
		t.Fatalf("expected UsingDefaultJWTSecret() == false")
	}
	if cfg.HeartbeatIntervalSec != 1 || cfg.HeartbeatTimeoutSec != 3 || cfg.GraceWindowSec != 1 {
		t.Fatalf("accelerated timers not parsed: %+v", cfg)
	}
	if cfg.StandbyDebounceMs != 0 || cfg.PairingTTLSec != 1 || cfg.LogLevel != "debug" || !cfg.AllowPublicRegistration {
		t.Fatalf("unexpected parsed values: %+v", cfg)
	}
}

func TestValidateRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"timeout <= interval", func(c *Config) { c.HeartbeatTimeoutSec = c.HeartbeatIntervalSec }},
		{"grace == 0", func(c *Config) { c.GraceWindowSec = 0 }},
		{"pairing ttl == 0", func(c *Config) { c.PairingTTLSec = 0 }},
		{"pairing ttl > 86400", func(c *Config) { c.PairingTTLSec = 86401 }},
		{"negative standby debounce", func(c *Config) { c.StandbyDebounceMs = -1 }},
		{"invalid log level", func(c *Config) { c.LogLevel = "trace" }},
		{"half bootstrap admin", func(c *Config) { c.BootstrapAdminEmail = "a@b.com" }},
		{"short bootstrap password", func(c *Config) { c.BootstrapAdminEmail = "a@b.com"; c.BootstrapAdminPassword = "123" }},
		{"empty jwt secret", func(c *Config) { c.JWTSecret = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	// Non-integer env value returns parse error.
	_, err := LoadFromLookup(func(k string) (string, bool) {
		if k == "YUEGUARD_GRACE_WINDOW_SEC" {
			return "abc", true
		}
		return "", false
	})
	if err == nil {
		t.Fatalf("expected error for non-integer env var")
	}

	// Non-boolean env value returns parse error.
	_, err = LoadFromLookup(func(k string) (string, bool) {
		if k == "YUEGUARD_ALLOW_PUBLIC_REGISTRATION" {
			return "not-a-bool", true
		}
		return "", false
	})
	if err == nil {
		t.Fatalf("expected error for non-boolean env var")
	}
}
