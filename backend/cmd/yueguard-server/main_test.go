package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestParseSlogLevel(t *testing.T) {
	if parseSlogLevel("DEBUG") != slog.LevelDebug {
		t.Fatalf("expected Debug")
	}
	if parseSlogLevel("warn") != slog.LevelWarn {
		t.Fatalf("expected Warn")
	}
	if parseSlogLevel("error") != slog.LevelError {
		t.Fatalf("expected Error")
	}
	if parseSlogLevel("info") != slog.LevelInfo || parseSlogLevel("") != slog.LevelInfo {
		t.Fatalf("expected Info default")
	}
}

func TestBinaryBootHealthzAndGracefulSIGTERM(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "yueguard-server-test")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build yueguard-server failed: %v\n%s", err, string(out))
	}

	// Reserve a free loopback port, then close listener immediately before launching binary.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dbPath := filepath.Join(tmpDir, "boot.db")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath)
	cmd.Env = append(os.Environ(),
		"YUEGUARD_ADDR="+addr,
		"YUEGUARD_DB_PATH="+dbPath,
		"YUEGUARD_JWT_SECRET=test-boot-secret",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start binary: %v", err)
	}

	healthURL := fmt.Sprintf("http://%s/healthz", addr)
	var healthy bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(healthURL)
		if err == nil {
			var body map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && body["status"] == "ok" && body["db"] == "ok" {
				healthy = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !healthy {
		_ = cmd.Process.Kill()
		t.Fatalf("server binary did not become healthy at %s", healthURL)
	}

	// Send SIGTERM and verify clean exit code 0!
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("expected clean exit 0 on SIGTERM, got: %v", err)
	}
}
