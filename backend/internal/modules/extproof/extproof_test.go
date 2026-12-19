package extproof_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/modules/extproof"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/server"
	"github.com/fallencrystal/yueguard/internal/store"
)

func doJSON(t *testing.T, client *http.Client, baseURL, method, path, token string, body any, dst any) (int, http.Header) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, baseURL+path, rdr)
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
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if dst != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("unmarshal %s %s (%d) %q: %v", method, path, resp.StatusCode, string(raw), err)
		}
	}
	return resp.StatusCode, resp.Header
}

func TestExtProofZeroCoreChange8LayerContract(t *testing.T) {
	ctx := context.Background()
	client := &http.Client{Timeout: 5 * time.Second}

	// Production isolation check: default server.New() MUST NOT register extproof!
	t.Run("default_production_server_excludes_extproof", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "prod_clean.db")
		st, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatalf("open sqlite: %v", err)
		}
		defer func() { _ = st.Close() }()
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		cfg := config.Default()
	cfg.AllowPublicRegistration = true
		cfg.DBPath = dbPath
		srv, err := server.New(ctx, cfg, st)
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		defer srv.Close()
		hs := httptest.NewServer(srv.Handler())
		defer hs.Close()

		var health struct {
			RegisteredModules []string `json:"registered_modules"`
		}
		code, _ := doJSON(t, client, hs.URL, "GET", "/healthz", "", nil, &health)
		if code != http.StatusOK {
			t.Fatalf("healthz status %d", code)
		}
		hasAppUsage := false
		for _, m := range health.RegisteredModules {
			if m == extproof.ModuleID {
				t.Fatalf("extproof MUST NOT be registered in production builtinModules(), got %v", health.RegisteredModules)
			}
			if m == "app_usage" {
				hasAppUsage = true
			}
		}
		if !hasAppUsage {
			t.Fatalf("expected app_usage in default server, got %v", health.RegisteredModules)
		}
	})

	// Boot real server (which already registers app_usage) and plug extproof via RegisterModule!
	dbPath := filepath.Join(t.TempDir(), "extproof_contract.db")
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.DBPath = dbPath
	cfg.JWTSecret = "test-extproof-secret"
	cfg.HeartbeatIntervalSec = 5
	cfg.HeartbeatTimeoutSec = 15
	cfg.GraceWindowSec = 3

	srv, err := server.New(ctx, cfg, st)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	mod := extproof.New()
	if err := srv.RegisterModule(ctx, mod); err != nil {
		t.Fatalf("srv.RegisterModule(extproof): %v", err)
	}

	// (a) Migration verification + idempotency
	for _, tbl := range []string{"mod_extproof_events", "mod_extproof_notes"} {
		var name string
		if err := st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name); err != nil || name != tbl {
			t.Fatalf("expected table %s to exist, err=%v", tbl, err)
		}
	}
	if err := mod.Migrate(ctx, st.DB()); err != nil {
		t.Fatalf("idempotent second Migrate failed: %v", err)
	}

	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()
	wsURL := "ws" + strings.TrimPrefix(hs.URL, "http")

	// Register Group A (Admin + OWNER) & Group B (OWNER)
	var regA, regB struct {
		AccessToken string `json:"access_token"`
		Group       struct {
			ID string `json:"id"`
		} `json:"group"`
	}
	if code, _ := doJSON(t, client, hs.URL, "POST", "/api/v1/auth/register", "", map[string]any{
		"email": "exta@example.com", "password": "Password123!", "display_name": "Ext A", "group_name": "Group A",
	}, &regA); code != http.StatusCreated {
		t.Fatalf("register A failed: %d", code)
	}
	if code, _ := doJSON(t, client, hs.URL, "POST", "/api/v1/auth/register", "", map[string]any{
		"email": "extb@example.com", "password": "Password123!", "display_name": "Ext B", "group_name": "Group B",
	}, &regB); code != http.StatusCreated {
		t.Fatalf("register B failed: %d", code)
	}

	// Pair Device 1 & Device 2 under Group A
	pairDev := func(name string) (string, string) {
		var tok struct {
			Code string `json:"code"`
		}
		if code, _ := doJSON(t, client, hs.URL, "POST", "/api/v1/groups/"+regA.Group.ID+"/pairing-tokens", regA.AccessToken, map[string]any{"ttl_sec": 600}, &tok); code != http.StatusCreated {
			t.Fatalf("pairing token failed: %d", code)
		}
		var pr struct {
			Device struct {
				ID string `json:"id"`
			} `json:"device"`
			DeviceToken string `json:"device_token"`
		}
		if code, _ := doJSON(t, client, hs.URL, "POST", "/api/v1/devices/pair", "", map[string]any{
			"code": tok.Code, "device_name": name, "platform": "linux", "app_version": "1.0.0",
			"capabilities": []string{"core.presence.v1", extproof.CapCheckinV1, extproof.CapRuleV1},
		}, &pr); code != http.StatusCreated {
			t.Fatalf("pair %s failed: %d", name, code)
		}
		return pr.Device.ID, pr.DeviceToken
	}
	dev1ID, dev1Tok := pairDev("Device 1")
	_, dev2Tok := pairDev("Device 2")

	// (b) Discovery: GET /api/v1/modules & /healthz advertise extproof alongside app_usage
	var modsResp struct {
		Modules []protocol.ModuleDescriptor `json:"modules"`
	}
	if code, _ := doJSON(t, client, hs.URL, "GET", "/api/v1/modules", regA.AccessToken, nil, &modsResp); code != http.StatusOK {
		t.Fatalf("GET /api/v1/modules failed: %d", code)
	}
	var foundExt, foundAppUsage bool
	for _, d := range modsResp.Modules {
		if d.ID == "app_usage" {
			foundAppUsage = true
		}
		if d.ID == extproof.ModuleID {
			foundExt = true
			if !d.Builtin || !d.Enabled || d.Version != "1.0.0" || len(d.Capabilities) != 2 || len(d.RuleTypes) != 2 {
				t.Fatalf("unexpected extproof descriptor: %+v", d)
			}
		}
	}
	if !foundExt || !foundAppUsage {
		t.Fatalf("expected both extproof and app_usage in /api/v1/modules, got %+v", modsResp.Modules)
	}

	// Connect Device 1 WS for (c), (d), (e), (f)
	dialDeviceWS := func(caps []string) (*websocket.Conn, protocol.HelloAckMessage) {
		conn, _, err := websocket.DefaultDialer.Dial(wsURL+"/api/v1/ws/device", http.Header{"Authorization": {"Bearer " + dev1Tok}})
		if err != nil {
			t.Fatalf("dial device ws: %v", err)
		}
		now := time.Now().UTC()
		perms := protocol.DefaultDevicePermissions()
		if err := conn.WriteJSON(protocol.HelloMessage{
			Type:           protocol.MsgTypeHello,
			ConnectionID:   "conn_ext_" + time.Now().Format("150405.000000"),
			Capabilities:   caps,
			PolicyVersion:  0,
			DeviceWallTime: &now,
			Permissions:    &perms,
		}); err != nil {
			t.Fatalf("write hello: %v", err)
		}
		var ack protocol.HelloAckMessage
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if err := conn.ReadJSON(&ack); err != nil || ack.Type != protocol.MsgTypeHelloAck {
			t.Fatalf("expected hello_ack, got %+v err=%v", ack, err)
		}
		return conn, ack
	}

	// (f) Capability Negotiation: intersection with unknown future cap omitted
	dWS, hAck := dialDeviceWS([]string{"core.presence.v1", extproof.CapCheckinV1, extproof.CapRuleV1, "future.unknown.v99"})
	defer func() { _ = dWS.Close() }()
	capSet := map[string]bool{}
	for _, c := range hAck.EnabledCapabilities {
		capSet[c] = true
	}
	if !capSet["core.presence.v1"] || !capSet[extproof.CapCheckinV1] || !capSet[extproof.CapRuleV1] || capSet["future.unknown.v99"] {
		t.Fatalf("unexpected enabled_capabilities: %v", hAck.EnabledCapabilities)
	}

	// (c) Policy Rules & Active WS Push + PolicyConflictValidator
	rulesPath := "/api/v1/devices/" + dev1ID + "/policy/rules"
	// Malformed rule -> 400
	if code, _ := doJSON(t, client, hs.URL, "POST", rulesPath, regA.AccessToken, map[string]any{
		"module_id": extproof.ModuleID, "rule_type": extproof.RuleTypeFocusCheckin, "schema_version": 1, "enabled": true,
		"payload": map[string]any{"tag": "math", "max_interval_min": 0},
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid extproof rule, got %d", code)
	}
	// device_token -> 403
	if code, _ := doJSON(t, client, hs.URL, "POST", rulesPath, dev1Tok, map[string]any{
		"module_id": extproof.ModuleID, "rule_type": extproof.RuleTypeFocusCheckin, "schema_version": 1, "enabled": true,
		"payload": map[string]any{"tag": "math", "max_interval_min": 25},
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for device_token rule creation, got %d", code)
	}
	// Valid focus_checkin -> 201 + live WS policy_update!
	var ruleRes struct {
		Rule          protocol.PolicyRule `json:"rule"`
		PolicyVersion int64               `json:"policy_version"`
	}
	if code, _ := doJSON(t, client, hs.URL, "POST", rulesPath, regA.AccessToken, map[string]any{
		"module_id": extproof.ModuleID, "rule_type": extproof.RuleTypeFocusCheckin, "schema_version": 1, "enabled": true, "priority": 10,
		"payload": map[string]any{"tag": "math", "max_interval_min": 25, "action": "warn"},
	}, &ruleRes); code != http.StatusCreated {
		t.Fatalf("create focus_checkin failed: %d", code)
	}
	var push protocol.PolicyUpdateMessage
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := dWS.ReadJSON(&push); err != nil || push.Type != protocol.MsgTypePolicyUpdate || push.PolicyBundle.PolicyVersion != ruleRes.PolicyVersion {
		t.Fatalf("expected WS policy_update after rule create, got %+v err=%v", push, err)
	}
	// Conflicting focus_tag_deny on same tag "math" -> 409 CONFLICT!
	if code, _ := doJSON(t, client, hs.URL, "POST", rulesPath, regA.AccessToken, map[string]any{
		"module_id": extproof.ModuleID, "rule_type": extproof.RuleTypeFocusTagDeny, "schema_version": 1, "enabled": true,
		"payload": map[string]any{"tag": "math", "reason": "conflict test"},
	}, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 conflict for opposite extproof rule on same tag, got %d", code)
	}
	// PUT self-update -> 200 (no self-conflict!) + WS push
	if code, _ := doJSON(t, client, hs.URL, "PUT", rulesPath+"/"+ruleRes.Rule.ID, regA.AccessToken, map[string]any{
		"module_id": extproof.ModuleID, "rule_type": extproof.RuleTypeFocusCheckin, "schema_version": 1, "enabled": true, "priority": 5,
		"payload": map[string]any{"tag": "math", "max_interval_min": 45, "action": "notify"},
	}, nil); code != http.StatusOK {
		t.Fatalf("PUT update focus_checkin failed: %d", code)
	}
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := dWS.ReadJSON(&push); err != nil || push.Type != protocol.MsgTypePolicyUpdate {
		t.Fatalf("expected WS policy_update after PUT, err=%v", err)
	}
	// DELETE rule -> 200 + WS push
	if code, _ := doJSON(t, client, hs.URL, "DELETE", rulesPath+"/"+ruleRes.Rule.ID, regA.AccessToken, nil, nil); code != http.StatusOK {
		t.Fatalf("DELETE rule failed: %d", code)
	}
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := dWS.ReadJSON(&push); err != nil || push.Type != protocol.MsgTypePolicyUpdate {
		t.Fatalf("expected WS policy_update after DELETE, err=%v", err)
	}

	// (d) Extension Config JSON Schema validation + persistence + WS push
	extCfgPath := "/api/v1/devices/" + dev1ID + "/extensions/" + extproof.ModuleID + "/config"
	if code, _ := doJSON(t, client, hs.URL, "PUT", extCfgPath, regA.AccessToken, map[string]any{
		"config": map[string]any{"interval_min": 0, "strict_mode": "yes", "unknown_extra": 1},
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 SCHEMA_VALIDATION_FAILED for invalid config, got %d", code)
	}
	if code, _ := doJSON(t, client, hs.URL, "PUT", extCfgPath, regA.AccessToken, map[string]any{
		"config": map[string]any{"interval_min": 25, "strict_mode": true, "prompt_label": "Focus", "severity": "warning"},
	}, nil); code != http.StatusOK {
		t.Fatalf("PUT valid extension config failed: %d", code)
	}
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := dWS.ReadJSON(&push); err != nil || push.Type != protocol.MsgTypePolicyUpdate || len(push.PolicyBundle.ExtensionConfigs[extproof.ModuleID]) == 0 {
		t.Fatalf("expected WS policy_update with extproof config, got %+v err=%v", push, err)
	}

	// (e) Telemetry (HTTP + WS), Pre-Dedup TelemetryValidator, Idempotent Replay, Alerts on Guardian WS AND SSE!
	gWS, _, err := websocket.DefaultDialer.Dial(wsURL+"/api/v1/ws/guardian?token="+regA.AccessToken, nil)
	if err != nil {
		t.Fatalf("dial guardian ws: %v", err)
	}
	defer func() { _ = gWS.Close() }()
	var snap protocol.RealtimeEvent
	_ = gWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	_ = gWS.ReadJSON(&snap)

	// Open Guardian SSE stream in parallel
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, "GET", hs.URL+"/api/v1/stream/guardian?token="+regA.AccessToken, nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("connect guardian SSE failed: err=%v resp=%v", err, sseResp)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sseAlertCh := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "event: ") {
				sseAlertCh <- strings.TrimPrefix(line, "event: ")
			}
		}
	}()

	now := time.Now().UTC()
	telPath := "/api/v1/devices/" + dev1ID + "/telemetry"
	// Invalid payload rejected BEFORE dedup so retrying same event_id with valid payload succeeds!
	if code, _ := doJSON(t, client, hs.URL, "POST", telPath, dev1Tok, map[string]any{
		"batch_id": "b_bad", "device_wall_time": now,
		"events": []map[string]any{
			{"event_id": "ep_ev_1", "module_id": extproof.ModuleID, "event_type": extproof.EventTypeCheckinLogged, "schema_version": 1, "occurred_at": now, "payload": map[string]any{"tag": "", "score": -5}},
		},
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 from TelemetryValidator before dedup, got %d", code)
	}
	// Valid HTTP telemetry batch (reusing ep_ev_1 + ep_ev_2 threshold breach)
	var bRes struct {
		Accepted     int `json:"accepted"`
		Deduplicated int `json:"deduplicated"`
	}
	httpBatch := map[string]any{
		"batch_id": "b_ep_http", "device_wall_time": now,
		"events": []map[string]any{
			{"event_id": "ep_ev_1", "module_id": extproof.ModuleID, "event_type": extproof.EventTypeCheckinLogged, "schema_version": 1, "occurred_at": now, "payload": map[string]any{"tag": "reading", "score": 30}},
			{"event_id": "ep_ev_2", "module_id": extproof.ModuleID, "event_type": extproof.EventTypeThresholdBreach, "schema_version": 1, "occurred_at": now, "payload": map[string]any{"tag": "math", "score": 92}},
		},
	}
	if code, _ := doJSON(t, client, hs.URL, "POST", telPath, dev1Tok, httpBatch, &bRes); code != http.StatusOK || bRes.Accepted != 2 || bRes.Deduplicated != 0 {
		t.Fatalf("HTTP telemetry batch failed: %d %+v", code, bRes)
	}
	// Replay exact same HTTP batch -> accepted=0, deduplicated=2!
	if code, _ := doJSON(t, client, hs.URL, "POST", telPath, dev1Tok, httpBatch, &bRes); code != http.StatusOK || bRes.Accepted != 0 || bRes.Deduplicated != 2 {
		t.Fatalf("HTTP replay dedup failed: %d %+v", code, bRes)
	}

	// Verify live alert on BOTH Guardian WS and Guardian SSE!
	var gEv protocol.RealtimeEvent
	_ = gWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := gWS.ReadJSON(&gEv); err != nil || gEv.Type != protocol.EventAlertCreated {
		t.Fatalf("expected alert.created on Guardian WS, got %+v err=%v", gEv, err)
	}
	sawSSEAlert := false
	deadline := time.After(2 * time.Second)
	for !sawSSEAlert {
		select {
		case evName := <-sseAlertCh:
			if evName == protocol.EventAlertCreated {
				sawSSEAlert = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for alert.created on Guardian SSE")
		}
	}

	// WS telemetry_batch + replay dedup
	wsBatch := protocol.TelemetryBatchMessage{
		Type:           protocol.MsgTypeTelemetryBatch,
		BatchID:        "b_ep_ws",
		DeviceWallTime: &now,
		Events: []protocol.TelemetryEnvelope{{
			EventID:       "ep_ev_ws_1",
			ModuleID:      extproof.ModuleID,
			EventType:     extproof.EventTypeThresholdBreach,
			SchemaVersion: 1,
			OccurredAt:    now,
			Payload:       json.RawMessage(`{"tag":"science","score":97}`),
		}},
	}
	if err := dWS.WriteJSON(wsBatch); err != nil {
		t.Fatalf("write ws telemetry: %v", err)
	}
	var tAck protocol.TelemetryAckMessage
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := dWS.ReadJSON(&tAck); err != nil || tAck.Accepted != 1 || tAck.Deduplicated != 0 {
		t.Fatalf("expected WS telemetry_ack accepted=1, got %+v err=%v", tAck, err)
	}
	// Replay over WS
	_ = dWS.WriteJSON(wsBatch)
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := dWS.ReadJSON(&tAck); err != nil || tAck.Accepted != 0 || tAck.Deduplicated != 1 {
		t.Fatalf("expected WS replay deduplicated=1, got %+v err=%v", tAck, err)
	}

	// (f2) Disabling extproof via PATCH removes extproof.* capabilities on reconnect
	if code, _ := doJSON(t, client, hs.URL, "PATCH", "/api/v1/modules/"+extproof.ModuleID, regA.AccessToken, map[string]any{"enabled": false}, nil); code != http.StatusOK {
		t.Fatalf("PATCH disable extproof failed: %d", code)
	}
	dWS2, hAck2 := dialDeviceWS([]string{"core.presence.v1", extproof.CapCheckinV1, extproof.CapRuleV1})
	defer func() { _ = dWS2.Close() }()
	for _, c := range hAck2.EnabledCapabilities {
		if strings.HasPrefix(c, "extproof.") {
			t.Fatalf("disabled extproof capability leaked into hello_ack: %v", hAck2.EnabledCapabilities)
		}
	}
	// Re-enable cleanly
	if code, _ := doJSON(t, client, hs.URL, "PATCH", "/api/v1/modules/"+extproof.ModuleID, regA.AccessToken, map[string]any{"enabled": true}, nil); code != http.StatusOK {
		t.Fatalf("PATCH re-enable extproof failed: %d", code)
	}

	// (g) Module-Owned Routes & Full RBAC + 405 Method Not Allowed
	eventsPath := "/api/v1/modules/extproof/devices/" + dev1ID + "/events"
	notesPath := "/api/v1/modules/extproof/devices/" + dev1ID + "/notes"
	if code, _ := doJSON(t, client, hs.URL, "GET", eventsPath, "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth GET extproof events, got %d", code)
	}
	if code, _ := doJSON(t, client, hs.URL, "GET", eventsPath, regB.AccessToken, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-group GET extproof events, got %d", code)
	}
	if code, _ := doJSON(t, client, hs.URL, "GET", eventsPath, dev2Tok, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 other-device GET extproof events, got %d", code)
	}
	var evList struct {
		Events []extproof.EventRecord `json:"events"`
		Count  int                    `json:"count"`
	}
	if code, _ := doJSON(t, client, hs.URL, "GET", eventsPath, regA.AccessToken, nil, &evList); code != http.StatusOK || evList.Count != 3 {
		t.Fatalf("expected 200 count=3 for owning guardian GET extproof events, got %d %+v", code, evList)
	}
	if code, _ := doJSON(t, client, hs.URL, "GET", eventsPath, dev1Tok, nil, &evList); code != http.StatusOK || evList.Count != 3 {
		t.Fatalf("expected 200 count=3 for self device GET extproof events, got %d %+v", code, evList)
	}
	// Notes RBAC: device_token -> 403, Group B -> 403, Group A -> 201
	if code, _ := doJSON(t, client, hs.URL, "POST", notesPath, dev1Tok, map[string]any{"body": "nope"}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 device POST note, got %d", code)
	}
	if code, _ := doJSON(t, client, hs.URL, "POST", notesPath, regB.AccessToken, map[string]any{"body": "nope"}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-group POST note, got %d", code)
	}
	if code, _ := doJSON(t, client, hs.URL, "POST", notesPath, regA.AccessToken, map[string]any{"body": "Focus session verified"}, nil); code != http.StatusCreated {
		t.Fatalf("expected 201 guardian POST note, got %d", code)
	}
	var notesList struct {
		Notes []extproof.NoteRecord `json:"notes"`
	}
	if code, _ := doJSON(t, client, hs.URL, "GET", notesPath, dev1Tok, nil, &notesList); code != http.StatusOK || len(notesList.Notes) != 1 {
		t.Fatalf("expected 200 with 1 note, got %d %+v", code, notesList)
	}
	// Wrong HTTP method -> JSON 405 METHOD_NOT_ALLOWED with Allow header
	code405, hdr405 := doJSON(t, client, hs.URL, "DELETE", eventsPath, regA.AccessToken, nil, nil)
	if code405 != http.StatusMethodNotAllowed || hdr405.Get("Allow") == "" {
		t.Fatalf("expected 405 with Allow header, got %d Allow=%q", code405, hdr405.Get("Allow"))
	}

	// (h) HandleCommand check
	cmdRes, err := mod.HandleCommand(ctx, modules.Actor{Kind: "guardian"}, dev1ID, protocol.CommandEnvelope{
		CommandID: "cmd_1", ModuleID: extproof.ModuleID, CommandType: "ping",
	})
	if err != nil || cmdRes.Status != "executed" {
		t.Fatalf("HandleCommand ping failed: %+v err=%v", cmdRes, err)
	}
}
