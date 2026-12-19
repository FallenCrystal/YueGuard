package server_test

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/presence"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/server"
	"github.com/fallencrystal/yueguard/internal/store"
)

// sampleExtMod proves that M2 modules plug into server.RegisterModule with ZERO Core edits:
// custom migration table, custom HTTP route under /api/v1/modules/sample_ext/..., PolicyConflictValidator,
// overview hook, and telemetry routing!
type sampleExtMod struct{}

func (m *sampleExtMod) Descriptor() protocol.ModuleDescriptor {
	return protocol.ModuleDescriptor{
		ID:           "sample_ext",
		Name:         "Sample Proof Module",
		Version:      "1.0.0",
		Enabled:      true,
		Builtin:      true,
		Capabilities: []string{"sample_ext.v1"},
		ConfigSchema: json.RawMessage(`{"type":"object","properties":{"limit":{"type":"integer","minimum":1}}}`),
		EventTypes:   []string{"sample_ping"},
	}
}

func (m *sampleExtMod) Migrate(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS mod_sample_ext_logs (id TEXT PRIMARY KEY)`)
	return err
}

func (m *sampleExtMod) ValidatePolicy(ruleType string, _ int, _ json.RawMessage) error {
	if ruleType != "sample_rule" {
		return protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", "unsupported rule_type")
	}
	return nil
}

func (m *sampleExtMod) HandleTelemetry(_ context.Context, _ string, _ protocol.TelemetryEnvelope) ([]protocol.AlertEnvelope, error) {
	return nil, nil
}

func (m *sampleExtMod) HandleCommand(_ context.Context, _ modules.Actor, _ string, _ protocol.CommandEnvelope) (modules.CommandResult, error) {
	return modules.CommandResult{Status: "executed"}, nil
}

func (m *sampleExtMod) RegisterRoutes(mux *http.ServeMux, deps modules.ModuleDeps) {
	deps.RegisterOverviewHook("pending_unlock_requests", func(context.Context) (int, error) { return 3, nil })
	mux.HandleFunc("GET /api/v1/modules/sample_ext/ping", func(w http.ResponseWriter, r *http.Request) {
		protocol.WriteJSON(w, http.StatusOK, map[string]string{"module": "sample_ext", "status": "ok"})
	})
	mux.HandleFunc("GET /api/v1/modules/sample_ext/panic", func(w http.ResponseWriter, r *http.Request) {
		panic("simulated handler panic")
	})
}

func TestFullServerEndToEndWiringAndSeams(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "server_e2e.db")
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.DBPath = dbPath
	cfg.Argon2MemoryKB = 4096
	cfg.HeartbeatIntervalSec = 1
	cfg.HeartbeatTimeoutSec = 3
	cfg.GraceWindowSec = 1

	srv, err := server.New(ctx, cfg, st, server.WithPresenceOptions(
		presence.WithGraceDuration(120*time.Millisecond),
		presence.WithHeartbeatTimeout(2*time.Second),
	))
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	// Plug in a compile-time GuardModule cleanly with zero Core edits!
	if err := srv.RegisterModule(ctx, &sampleExtMod{}); err != nil {
		t.Fatalf("RegisterModule: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, path, token string, body any) (*http.Response, []byte) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, &buf)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out bytes.Buffer
		_, _ = out.ReadFrom(resp.Body)
		return resp, out.Bytes()
	}

	// 1. /healthz and /api/v1/health list sample_ext.
	for _, hp := range []string{"/healthz", "/api/v1/health"} {
		resp, body := doReq("GET", hp, "", nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"sample_ext"`) {
			t.Fatalf("GET %s status=%d body=%s", hp, resp.StatusCode, string(body))
		}
	}

	// 2. Unknown /api/v1/* -> JSON 404; wrong method -> JSON 405 + Allow; panic -> JSON 500 without crashing server!
	resp404, body404 := doReq("GET", "/api/v1/does-not-exist", "", nil)
	if resp404.StatusCode != http.StatusNotFound || !strings.Contains(resp404.Header.Get("Content-Type"), "application/json") || !strings.Contains(string(body404), `"NOT_FOUND"`) {
		t.Fatalf("expected JSON 404, got %d %q %s", resp404.StatusCode, resp404.Header.Get("Content-Type"), string(body404))
	}
	resp405, body405 := doReq("DELETE", "/api/v1/modules", "", nil)
	if resp405.StatusCode != http.StatusMethodNotAllowed || resp405.Header.Get("Allow") == "" || !strings.Contains(string(body405), `"METHOD_NOT_ALLOWED"`) {
		t.Fatalf("expected JSON 405 + Allow, got %d allow=%q body=%s", resp405.StatusCode, resp405.Header.Get("Allow"), string(body405))
	}
	resp500, body500 := doReq("GET", "/api/v1/modules/sample_ext/panic", "", nil)
	if resp500.StatusCode != http.StatusInternalServerError || !strings.Contains(string(body500), `"INTERNAL_ERROR"`) {
		t.Fatalf("expected JSON 500 panic recovery, got %d body=%s", resp500.StatusCode, string(body500))
	}

	// 3. Web UI stubs at /, /app, /admin serve HTML without shadowing /api/*.
	for _, uiPath := range []string{"/", "/app/devices", "/admin", "/admin/fleet"} {
		resp, _ := doReq("GET", uiPath, "", nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("UI path %s expected 200 HTML, got %d %q", uiPath, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
	}
	// Module route mounted cleanly!
	respMod, _ := doReq("GET", "/api/v1/modules/sample_ext/ping", "", nil)
	if respMod.StatusCode != http.StatusOK {
		t.Fatalf("custom module route status=%d, want 200", respMod.StatusCode)
	}

	// 4. End-to-end Guardian + Device WS + Kill detection + Admin Overview + Admin Revoke!
	regResp, regBody := doReq("POST", "/api/v1/auth/register", "", map[string]any{
		"email": "e2e@example.com", "password": "password123", "display_name": "E2E",
	})
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", regResp.StatusCode, string(regBody))
	}
	var reg struct {
		Group       struct{ ID string `json:"id"` } `json:"group"`
		AccessToken string                         `json:"access_token"`
	}
	_ = json.Unmarshal(regBody, &reg)

	tokResp, tokBody := doReq("POST", "/api/v1/groups/"+reg.Group.ID+"/pairing-tokens", reg.AccessToken, map[string]any{})
	if tokResp.StatusCode != http.StatusCreated {
		t.Fatalf("pairing-tokens status=%d body=%s", tokResp.StatusCode, string(tokBody))
	}
	var ptok struct{ Code string `json:"code"` }
	_ = json.Unmarshal(tokBody, &ptok)

	pairResp, pairBody := doReq("POST", "/api/v1/devices/pair", "", map[string]any{
		"code": ptok.Code, "device_name": "E2EPhone", "platform": "android", "capabilities": []string{"core.presence.v1", "sample_ext.v1"},
	})
	if pairResp.StatusCode != http.StatusCreated {
		t.Fatalf("devices/pair status=%d body=%s", pairResp.StatusCode, string(pairBody))
	}
	var paired struct {
		Device      struct{ ID string `json:"id"` } `json:"device"`
		DeviceToken string                         `json:"device_token"`
	}
	_ = json.Unmarshal(pairBody, &paired)

	// Verify wildcard path params work for PIN update & policy rule creation through full server!
	pinResp, pinBody := doReq("PUT", "/api/v1/groups/"+reg.Group.ID+"/protection-pin", reg.AccessToken, map[string]any{"pin": "135790"})
	if pinResp.StatusCode != http.StatusOK {
		t.Fatalf("protection-pin status=%d body=%s", pinResp.StatusCode, string(pinBody))
	}
	ruleResp, ruleBody := doReq("POST", "/api/v1/devices/"+paired.Device.ID+"/policy/rules", reg.AccessToken, map[string]any{
		"module_id": "sample_ext", "rule_type": "sample_rule", "payload": map[string]any{"limit": 10},
	})
	if ruleResp.StatusCode != http.StatusCreated {
		t.Fatalf("policy rule status=%d body=%s", ruleResp.StatusCode, string(ruleBody))
	}

	// Connect Guardian WS + Device WS through full middleware chain (proving Hijacker/Unwrap intact!).
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")
	gWS, _, err := websocket.DefaultDialer.Dial(wsBase+"/api/v1/ws/guardian?token="+reg.AccessToken, nil)
	if err != nil {
		t.Fatalf("dial guardian ws: %v", err)
	}
	defer gWS.Close()
	// Drain snapshot
	_ = gWS.SetReadDeadline(time.Now().Add(time.Second))
	_, _, _ = gWS.ReadMessage()

	dWS, _, err := websocket.DefaultDialer.Dial(wsBase+"/api/v1/ws/device?token="+paired.DeviceToken, nil)
	if err != nil {
		t.Fatalf("dial device ws: %v", err)
	}
	_ = dWS.WriteJSON(protocol.HelloMessage{
		Type: protocol.MsgTypeHello, ConnectionID: "e2e_c1", PolicyVersion: 1,
		Capabilities: []string{"core.presence.v1", "sample_ext.v1", "unknown.cap"},
	})
	_ = dWS.SetReadDeadline(time.Now().Add(time.Second))
	var hAck protocol.HelloAckMessage
	if err := dWS.ReadJSON(&hAck); err != nil || len(hAck.EnabledCapabilities) != 2 {
		t.Fatalf("unexpected hello_ack: %+v err=%v", hAck, err)
	}

	// Abruptly close device WS -> Guardian WS must receive INTERRUPTED_KILLED alert!
	_ = dWS.Close()
	gotKillAlert := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !gotKillAlert {
		_ = gWS.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, raw, err := gWS.ReadMessage()
		if err != nil {
			continue
		}
		if strings.Contains(string(raw), `"device.interrupted_killed"`) {
			gotKillAlert = true
		}
	}
	if !gotKillAlert {
		t.Fatalf("Guardian WS did not receive device.interrupted_killed alert")
	}

	// Admin Overview sees pending_unlock_requests=3 (from sample_ext hook) and INTERRUPTED_KILLED=1!
	respOv, bodyOv := doReq("GET", "/api/v1/admin/overview", reg.AccessToken, nil)
	if respOv.StatusCode != http.StatusOK || !strings.Contains(string(bodyOv), `"pending_unlock_requests":3`) || !strings.Contains(string(bodyOv), `"INTERRUPTED_KILLED":1`) {
		t.Fatalf("unexpected admin overview: %d %s", respOv.StatusCode, string(bodyOv))
	}
}

type tenantUnlockHookMod struct {
	perGroup map[string]int
}

func (m *tenantUnlockHookMod) Descriptor() protocol.ModuleDescriptor {
	return protocol.ModuleDescriptor{
		ID:      "tenant_unlock_mod",
		Name:    "Tenant Unlock Hook Proof",
		Version: "1.0.0",
		Enabled: true,
		Builtin: true,
	}
}
func (m *tenantUnlockHookMod) Migrate(context.Context, *sql.DB) error        { return nil }
func (m *tenantUnlockHookMod) ValidatePolicy(string, int, json.RawMessage) error { return nil }
func (m *tenantUnlockHookMod) HandleTelemetry(context.Context, string, protocol.TelemetryEnvelope) ([]protocol.AlertEnvelope, error) {
	return nil, nil
}
func (m *tenantUnlockHookMod) HandleCommand(context.Context, modules.Actor, string, protocol.CommandEnvelope) (modules.CommandResult, error) {
	return modules.CommandResult{Status: "executed"}, nil
}
func (m *tenantUnlockHookMod) RegisterRoutes(_ *http.ServeMux, deps modules.ModuleDeps) {
	deps.RegisterOverviewHook("pending_unlock_requests", func(context.Context) (int, error) {
		total := 0
		for _, n := range m.perGroup {
			total += n
		}
		return total, nil
	})
	deps.RegisterGroupOverviewHook("pending_unlock_requests", func(_ context.Context, groupID string) (int, error) {
		return m.perGroup[groupID], nil
	})
}

func TestMultiTenantGroupOverviewHookSnapshotIsolation(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "tenant_hooks.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.Argon2MemoryKB = 4096
	srv, err := server.New(ctx, cfg, st)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, path, token string, body any) (*http.Response, []byte) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, &buf)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out bytes.Buffer
		_, _ = out.ReadFrom(resp.Body)
		return resp, out.Bytes()
	}

	register := func(email, groupName string) (groupID, accessToken string) {
		resp, body := doReq("POST", "/api/v1/auth/register", "", map[string]any{
			"email": email, "password": "password123", "display_name": groupName, "group_name": groupName,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s=%d body=%s", email, resp.StatusCode, string(body))
		}
		var out struct {
			Group       struct{ ID string `json:"id"` } `json:"group"`
			AccessToken string                         `json:"access_token"`
		}
		_ = json.Unmarshal(body, &out)
		return out.Group.ID, out.AccessToken
	}

	famAGroupID, famAToken := register("famA@example.com", "FamilyA")
	famBGroupID, famBToken := register("famB@example.com", "FamilyB")

	readWSSnapshotPending := func(path, token string) int {
		t.Helper()
		wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + path + "?token=" + token
		c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial %s: %v", path, err)
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, raw, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("read ws snapshot %s: %v", path, err)
		}
		var ev struct {
			Type    string                  `json:"type"`
			Payload protocol.SnapshotPayload `json:"payload"`
		}
		if err := json.Unmarshal(raw, &ev); err != nil || ev.Type != protocol.EventSnapshot {
			t.Fatalf("unexpected ws snapshot %s: %s err=%v", path, string(raw), err)
		}
		return ev.Payload.PendingUnlockRequests
	}

	readSSESnapshotPending := func(token string) int {
		t.Helper()
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(reqCtx, "GET", ts.URL+"/api/v1/stream/guardian?token="+token, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("SSE connect: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("SSE status=%d", resp.StatusCode)
		}
		scanner := bufio.NewScanner(resp.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data: ") {
				raw := strings.TrimPrefix(line, "data: ")
				var ev struct {
					Type    string                  `json:"type"`
					Payload protocol.SnapshotPayload `json:"payload"`
				}
				if err := json.Unmarshal([]byte(raw), &ev); err == nil && ev.Type == protocol.EventSnapshot {
					return ev.Payload.PendingUnlockRequests
				}
			}
		}
		t.Fatalf("SSE stream ended without snapshot event")
		return -1
	}

	// First verify: if ONLY global overview hook is registered (no group hook), Guardian snapshots get 0 (never leak global)!
	srv.Registry().RegisterOverviewHook("pending_unlock_requests", func(context.Context) (int, error) { return 99, nil })
	if got := readWSSnapshotPending("/api/v1/ws/guardian", famBToken); got != 0 {
		t.Fatalf("unregistered group hook leaked global overview count=%d into Family B WS snapshot", got)
	}
	if got := readSSESnapshotPending(famBToken); got != 0 {
		t.Fatalf("unregistered group hook leaked global overview count=%d into Family B SSE snapshot", got)
	}

	// Now register module wiring BOTH global (4) and group-scoped (Family A=3, Family B=1) hooks via ModuleDeps!
	mod := &tenantUnlockHookMod{
		perGroup: map[string]int{
			famAGroupID: 3,
			famBGroupID: 1,
		},
	}
	if err := srv.RegisterModule(ctx, mod); err != nil {
		t.Fatalf("RegisterModule: %v", err)
	}

	// Family A WS & SSE snapshots MUST see 3; Family B WS & SSE snapshots MUST see 1!
	if got := readWSSnapshotPending("/api/v1/ws/guardian", famAToken); got != 3 {
		t.Fatalf("Family A WS snapshot pending_unlock_requests=%d, want 3", got)
	}
	if got := readSSESnapshotPending(famAToken); got != 3 {
		t.Fatalf("Family A SSE snapshot pending_unlock_requests=%d, want 3", got)
	}
	if got := readWSSnapshotPending("/api/v1/ws/guardian", famBToken); got != 1 {
		t.Fatalf("Family B WS snapshot pending_unlock_requests=%d, want 1", got)
	}
	if got := readSSESnapshotPending(famBToken); got != 1 {
		t.Fatalf("Family B SSE snapshot pending_unlock_requests=%d, want 1", got)
	}

	// Admin overview & Admin WS snapshot MUST see global total 4!
	respOv, bodyOv := doReq("GET", "/api/v1/admin/overview", famAToken, nil)
	if respOv.StatusCode != http.StatusOK || !strings.Contains(string(bodyOv), `"pending_unlock_requests":4`) {
		t.Fatalf("admin overview expected pending_unlock_requests=4, got %d %s", respOv.StatusCode, string(bodyOv))
	}
	if got := readWSSnapshotPending("/api/v1/ws/admin", famAToken); got != 4 {
		t.Fatalf("Admin WS snapshot pending_unlock_requests=%d, want 4", got)
	}
}

func TestPreMuxRawPathTraversalGuard(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "traversal_guard.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.Argon2MemoryKB = 4096
	srv, err := server.New(ctx, cfg, st)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	sendRawHTTP := func(method, rawTarget string) (*http.Response, []byte) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("net.Dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		rawReq := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", method, rawTarget, ts.Listener.Addr().String())
		if _, err := io.WriteString(conn, rawReq); err != nil {
			t.Fatalf("write raw request %s %s: %v", method, rawTarget, err)
		}

		reqForRead := &http.Request{Method: method}
		resp, err := http.ReadResponse(bufio.NewReader(conn), reqForRead)
		if err != nil {
			t.Fatalf("ReadResponse %s %s: %v", method, rawTarget, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read body %s %s: %v", method, rawTarget, err)
		}
		return resp, body
	}

	traversalCases := []struct {
		method string
		target string
	}{
		{"GET", "/../../etc/passwd"},
		{"GET", "/admin/../app/index.html"},
		{"GET", "/app/../admin/index.html"},
		{"GET", "/admin/.."},
		{"GET", "/api/../admin"},
		{"GET", "/app/%2e%2e/secret"},
		{"GET", "/app/..%2fadmin/index.html"},
		{"GET", "/app/%2e./secret"},
		{"GET", "/app/.%2e/secret"},
		{"GET", "/app/%5csecret"},
		{"GET", "/app/foo%00bar"},
		{"HEAD", "/../../etc/passwd"},
		{"HEAD", "/admin/../app/index.html"},
	}

	for _, tc := range traversalCases {
		resp, body := sendRawHTTP(tc.method, tc.target)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s %s: got status %d (Location=%q), want 404 Not Found", tc.method, tc.target, resp.StatusCode, resp.Header.Get("Location"))
		}
		if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
			t.Fatalf("%s %s: Content-Type=%q, want text/plain; charset=utf-8", tc.method, tc.target, ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
			t.Fatalf("%s %s: Cache-Control=%q, want no-cache", tc.method, tc.target, cc)
		}
		if xcto := resp.Header.Get("X-Content-Type-Options"); xcto != "nosniff" {
			t.Fatalf("%s %s: X-Content-Type-Options=%q, want nosniff", tc.method, tc.target, xcto)
		}
		if tc.method == http.MethodHead && len(body) != 0 {
			t.Fatalf("HEAD %s: expected 0 body bytes, got %d (%q)", tc.target, len(body), string(body))
		}
		if tc.method == http.MethodGet && string(body) != "404 page not found\n" {
			t.Fatalf("GET %s: unexpected body %q", tc.target, string(body))
		}
	}

	// Legitimate routes must remain 100% unaffected.
	legitimatePaths := []string{
		"/",
		"/app",
		"/app/",
		"/app/devices",
		"/app/apps/com.example.game",
		"/admin",
		"/admin/",
		"/admin/fleet",
		"/healthz",
		"/healthz?note=wait..ok",
	}
	for _, p := range legitimatePaths {
		resp, _ := sendRawHTTP("GET", p)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("legitimate GET %s: got status %d, want 200 OK", p, resp.StatusCode)
		}
	}
}
