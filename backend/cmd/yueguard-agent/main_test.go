package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fallencrystal/yueguard/internal/agent"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

func TestParseConfigAndDeriveWSURL(t *testing.T) {
	ws1, err := agent.DeriveWSURL("http://127.0.0.1:18080")
	if err != nil || ws1 != "ws://127.0.0.1:18080/api/v1/ws/device" {
		t.Fatalf("unexpected ws1: %q err=%v", ws1, err)
	}
	ws2, err := agent.DeriveWSURL("https://guard.example.com/sub/")
	if err != nil || ws2 != "wss://guard.example.com/sub/api/v1/ws/device" {
		t.Fatalf("unexpected ws2: %q err=%v", ws2, err)
	}

	t.Setenv("YUEGUARD_AGENT_SERVER_URL", "http://127.0.0.1:9999")
	t.Setenv("YUEGUARD_AGENT_DATA_DIR", "/tmp/yg-test-env")
	cfg, err := agent.ParseConfig([]string{"--device-name", "CLI Override"})
	if err != nil {
		t.Fatalf("ParseConfig with env fallback failed: %v", err)
	}
	if cfg.ServerURL != "http://127.0.0.1:9999" || cfg.DataDir != "/tmp/yg-test-env" || cfg.DeviceName != "CLI Override" {
		t.Fatalf("unexpected parsed cfg: %+v", cfg)
	}
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func httpJSON(t *testing.T, client *http.Client, method, url, token string, body any, dst any) int {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if dst != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("unmarshal %s %s (%d) %q: %v", method, url, resp.StatusCode, string(raw), err)
		}
	}
	return resp.StatusCode
}

func waitForControlAddrFile(t *testing.T, path string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(path)
		if err == nil && strings.TrimSpace(string(b)) != "" {
			return strings.TrimSpace(string(b))
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for control-addr-file %s", path)
	return ""
}

func TestRealStaticBinariesSIGKILLRecoveryAndTerminate(t *testing.T) {
	tmpDir := t.TempDir()
	srvBin := filepath.Join(tmpDir, "yueguard-server")
	agentBin := filepath.Join(tmpDir, "yueguard-agent")

	// Build BOTH static binaries (CGO_ENABLED=0, GOTOOLCHAIN=local)
	backendDir, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("abs backend dir: %v", err)
	}
	buildCmd := func(outPath, pkg string) {
		cmd := exec.Command("go", "build", "-trimpath", "-o", outPath, pkg)
		cmd.Dir = backendDir
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s failed: %v\n%s", pkg, err, string(out))
		}
	}
	buildCmd(srvBin, "./cmd/yueguard-server")
	buildCmd(agentBin, "./cmd/yueguard-agent")

	// Start real yueguard-server subprocess
	srvAddr := freeTCPAddr(t)
	srvURL := "http://" + srvAddr
	srvWS := "ws://" + srvAddr
	srvCmd := exec.Command(srvBin)
	srvCmd.Env = append(os.Environ(),
		"YUEGUARD_ADDR="+srvAddr,
		"YUEGUARD_DB_PATH="+filepath.Join(tmpDir, "real_e2e.db"),
		"YUEGUARD_JWT_SECRET=real-binary-test-secret",
		"YUEGUARD_HEARTBEAT_INTERVAL_SEC=5",
		"YUEGUARD_HEARTBEAT_TIMEOUT_SEC=15",
		"YUEGUARD_GRACE_WINDOW_SEC=2",
		"YUEGUARD_STANDBY_DEBOUNCE_MS=20",
		"YUEGUARD_STANDBY_FLUSH_TIMEOUT_MS=1000",
		"YUEGUARD_ALLOW_PUBLIC_REGISTRATION=true",
	)
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() {
		_ = srvCmd.Process.Signal(syscall.SIGTERM)
		_, _ = srvCmd.Process.Wait()
	})

	client := &http.Client{Timeout: 5 * time.Second}
	// Wait for /healthz
	ready := false
	for i := 0; i < 60; i++ {
		if resp, err := client.Get(srvURL + "/healthz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("server failed to become ready on %s", srvURL)
	}

	// Register Guardian & create pairing code
	var reg struct {
		AccessToken string `json:"access_token"`
		Group       struct {
			ID string `json:"id"`
		} `json:"group"`
	}
	if code := httpJSON(t, client, "POST", srvURL+"/api/v1/auth/register", "", map[string]any{
		"email": "realguard@example.com", "password": "Password123!", "display_name": "Real Guard", "group_name": "Real Family",
	}, &reg); code != http.StatusCreated {
		t.Fatalf("register failed: %d", code)
	}
	var tok struct {
		Code string `json:"code"`
	}
	if code := httpJSON(t, client, "POST", srvURL+"/api/v1/groups/"+reg.Group.ID+"/pairing-tokens", reg.AccessToken, map[string]any{"ttl_sec": 600}, &tok); code != http.StatusCreated {
		t.Fatalf("pairing token failed: %d", code)
	}

	// Connect Guardian WS to observe live device.interrupted_killed on REAL SIGKILL!
	gWS, _, err := websocket.DefaultDialer.Dial(srvWS+"/api/v1/ws/guardian?token="+reg.AccessToken, nil)
	if err != nil {
		t.Fatalf("dial guardian ws: %v", err)
	}
	defer func() { _ = gWS.Close() }()
	var snap protocol.RealtimeEvent
	_ = gWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	_ = gWS.ReadJSON(&snap)

	// Start REAL yueguard-agent #1 with --pair-code and --control-addr-file
	agentDataDir := filepath.Join(tmpDir, "agent-data")
	ctrlFile1 := filepath.Join(tmpDir, "ctrl1.addr")
	agent1 := exec.Command(agentBin,
		"--server-url", srvURL,
		"--data-dir", agentDataDir,
		"--control-addr", "127.0.0.1:0",
		"--control-addr-file", ctrlFile1,
		"--pair-code", tok.Code,
		"--device-name", "Real Linux Agent",
		"--platform", "linux",
	)
	if err := agent1.Start(); err != nil {
		t.Fatalf("start agent1: %v", err)
	}
	ctrlAddr1 := waitForControlAddrFile(t, ctrlFile1, 5*time.Second)
	ctrlURL1 := "http://" + ctrlAddr1

	// Drive app switch + standby + wake on live binary
	var st1 agent.StatusSnapshot
	if code := httpJSON(t, client, "GET", ctrlURL1+"/control/status", "", nil, &st1); code != http.StatusOK || !st1.Paired || !st1.WSConnected {
		t.Fatalf("agent1 not paired/connected: %d %+v", code, st1)
	}
	httpJSON(t, client, "POST", ctrlURL1+"/control/app-switch", "", map[string]any{"package_id": "com.game.real", "category": "games"}, nil)
	httpJSON(t, client, "POST", ctrlURL1+"/control/standby/enter", "", map[string]any{"skip_debounce": true}, nil)
	httpJSON(t, client, "POST", ctrlURL1+"/control/standby/wake", "", nil, nil)
	httpJSON(t, client, "POST", ctrlURL1+"/control/app-switch", "", map[string]any{"package_id": "com.game.killed", "category": "games"}, nil)

	// Send REAL OS SIGKILL (kill -9) to yueguard-agent!
	if err := agent1.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL agent1: %v", err)
	}
	_ = agent1.Wait()

	// Assert Guardian WS receives device.interrupted_killed alert within grace_window_sec(2s) + 3s!
	sawKillAlert := false
	killDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(killDeadline) && !sawKillAlert {
		_ = gWS.SetReadDeadline(killDeadline)
		var ev struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		if err := gWS.ReadJSON(&ev); err != nil {
			break
		}
		if ev.Type == protocol.EventAlertCreated && strings.Contains(string(ev.Payload), "device.interrupted_killed") {
			sawKillAlert = true
		}
	}
	if !sawKillAlert {
		t.Fatalf("did not receive device.interrupted_killed alert on Guardian WS after SIGKILL")
	}

	var devDetail protocol.DeviceDetail
	httpJSON(t, client, "GET", srvURL+"/api/v1/devices/"+st1.DeviceID, reg.AccessToken, nil, &devDetail)
	if devDetail.PresenceState != protocol.StateInterruptedKilled {
		t.Fatalf("expected server state INTERRUPTED_KILLED after SIGKILL, got %s", devDetail.PresenceState)
	}

	// Restart REAL yueguard-agent #2 on SAME --data-dir -> recovers from SIGKILL with last_exit_info!
	ctrlFile2 := filepath.Join(tmpDir, "ctrl2.addr")
	agent2 := exec.Command(agentBin,
		"--server-url", srvURL,
		"--data-dir", agentDataDir,
		"--control-addr", "127.0.0.1:0",
		"--control-addr-file", ctrlFile2,
	)
	if err := agent2.Start(); err != nil {
		t.Fatalf("start agent2: %v", err)
	}
	ctrlAddr2 := waitForControlAddrFile(t, ctrlFile2, 5*time.Second)
	ctrlURL2 := "http://" + ctrlAddr2

	// Wait briefly for hello_ack recovery on server
	time.Sleep(300 * time.Millisecond)
	var ints struct {
		Interruptions []protocol.InterruptionLog `json:"interruptions"`
	}
	httpJSON(t, client, "GET", srvURL+"/api/v1/devices/"+st1.DeviceID+"/interruptions", reg.AccessToken, nil, &ints)
	if len(ints.Interruptions) == 0 || ints.Interruptions[0].LastExitInfo == nil || ints.Interruptions[0].LastExitInfo.Reason != "sigkill" {
		t.Fatalf("expected recovered SIGKILL interruption log with last_exit_info.reason=sigkill, got %+v", ints.Interruptions)
	}
	if ints.Interruptions[0].DowntimeMs == nil || *ints.Interruptions[0].DowntimeMs <= 0 {
		t.Fatalf("expected positive downtime_ms on recovered interruption, got %+v", ints.Interruptions[0])
	}

	// Call POST /control/terminate -> agent2 MUST exit cleanly with exit code 0!
	if code := httpJSON(t, client, "POST", ctrlURL2+"/control/terminate", "", map[string]any{"reason": "task_removed"}, nil); code != http.StatusOK {
		t.Fatalf("control/terminate failed: %d", code)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- agent2.Wait() }()
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("expected clean exit code 0 after /control/terminate, got err=%v", err)
		}
	case <-time.After(4 * time.Second):
		_ = agent2.Process.Kill()
		t.Fatalf("timed out waiting for agent2 clean exit after /control/terminate")
	}
}
