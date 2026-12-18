package agent

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"unicode/utf8"
)

const (
	AgentVersion = "1.0.0"
)

// DefaultCapabilities lists the capabilities advertised by yueguard-agent during pair and HELLO.
var DefaultCapabilities = []string{
	"core.presence.v1",
	"core.standby_zero_net.v1",
	"core.policy.v1",
	"core.telemetry.v1",
	"app_usage.recording.v1",
	"app_usage.quota.v1",
	"app_usage.schedule.v1",
	"app_usage.unlock_request.v1",
}

var allowedPlatforms = map[string]struct{}{
	"android": {},
	"linux":   {},
	"web":     {},
	"ios":     {},
	"sim":     {},
}

// Config holds runtime configuration for yueguard-agent (CLI Flag > Env Var > Default).
type Config struct {
	ServerURL       string
	DataDir         string
	ControlAddr     string
	ControlAddrFile string
	PairCode        string
	DeviceName      string
	Platform        string
	LogLevel        string
}

func envOrDefault(keys []string, fallback string) string {
	for _, k := range keys {
		if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return fallback
}

// ParseConfig parses CLI flags with environment variable fallbacks and validates all required fields.
func ParseConfig(args []string) (Config, error) {
	cfg := Config{
		ServerURL:       envOrDefault([]string{"YUEGUARD_AGENT_SERVER_URL", "YUEGUARD_SERVER_URL"}, ""),
		DataDir:         envOrDefault([]string{"YUEGUARD_AGENT_DATA_DIR"}, ""),
		ControlAddr:     envOrDefault([]string{"YUEGUARD_AGENT_CONTROL_ADDR"}, "127.0.0.1:0"),
		ControlAddrFile: envOrDefault([]string{"YUEGUARD_AGENT_CONTROL_ADDR_FILE"}, ""),
		PairCode:        envOrDefault([]string{"YUEGUARD_AGENT_PAIR_CODE"}, ""),
		DeviceName:      envOrDefault([]string{"YUEGUARD_AGENT_DEVICE_NAME"}, "yueguard-agent"),
		Platform:        envOrDefault([]string{"YUEGUARD_AGENT_PLATFORM"}, "linux"),
		LogLevel:        envOrDefault([]string{"YUEGUARD_AGENT_LOG_LEVEL"}, "info"),
	}

	fs := flag.NewFlagSet("yueguard-agent", flag.ContinueOnError)
	fs.StringVar(&cfg.ServerURL, "server-url", cfg.ServerURL, "YueGuard server base URL (http:// or https://)")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "Directory for durable agent state")
	fs.StringVar(&cfg.ControlAddr, "control-addr", cfg.ControlAddr, "Local HTTP control listen address")
	fs.StringVar(&cfg.ControlAddrFile, "control-addr-file", cfg.ControlAddrFile, "Optional file to write bound control host:port atomically")
	fs.StringVar(&cfg.PairCode, "pair-code", cfg.PairCode, "Optional pairing code to auto-pair on boot if unpaired")
	fs.StringVar(&cfg.DeviceName, "device-name", cfg.DeviceName, "Guarded device display name")
	fs.StringVar(&cfg.Platform, "platform", cfg.Platform, "Device platform (android|linux|web|ios|sim)")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Log level (debug|info|warn|error)")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate normalizes and validates Config.
func (c *Config) Validate() error {
	c.ServerURL = strings.TrimRight(strings.TrimSpace(c.ServerURL), "/")
	if c.ServerURL == "" {
		return errors.New("--server-url (or YUEGUARD_AGENT_SERVER_URL) is required")
	}
	u, err := url.Parse(c.ServerURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid --server-url %q: must be http:// or https:// with non-empty host", c.ServerURL)
	}

	c.DataDir = strings.TrimSpace(c.DataDir)
	if c.DataDir == "" {
		return errors.New("--data-dir (or YUEGUARD_AGENT_DATA_DIR) is required")
	}

	c.ControlAddr = strings.TrimSpace(c.ControlAddr)
	if c.ControlAddr == "" {
		c.ControlAddr = "127.0.0.1:0"
	}
	c.ControlAddrFile = strings.TrimSpace(c.ControlAddrFile)
	c.PairCode = strings.TrimSpace(c.PairCode)

	c.DeviceName = strings.TrimSpace(c.DeviceName)
	if c.DeviceName == "" {
		c.DeviceName = "yueguard-agent"
	}
	if utf8.RuneCountInString(c.DeviceName) > 120 {
		return errors.New("--device-name must not exceed 120 characters")
	}

	c.Platform = strings.ToLower(strings.TrimSpace(c.Platform))
	if c.Platform == "" {
		c.Platform = "linux"
	}
	if _, ok := allowedPlatforms[c.Platform]; !ok {
		return fmt.Errorf("invalid --platform %q (allowed: android, linux, web, ios, sim)", c.Platform)
	}

	c.LogLevel = strings.ToLower(strings.TrimSpace(c.LogLevel))
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	return nil
}

// DeriveWSURL converts an HTTP/HTTPS server base URL into the Device WebSocket endpoint URL.
func DeriveWSURL(serverURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	default:
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("server URL host is empty")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v1/ws/device"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}
