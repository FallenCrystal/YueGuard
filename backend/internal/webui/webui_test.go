package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
)

func TestLiveWebUIHandlers(t *testing.T) {
	// Verify singleton idempotence (server.go mounts AdminHandler twice).
	if AdminHandler() != AdminHandler() {
		t.Fatalf("AdminHandler() should return singleton handler")
	}
	if AppHandler() != AppHandler() {
		t.Fatalf("AppHandler() should return singleton handler")
	}

	appCases := []string{
		"/",
		"/app",
		"/app/",
		"/app/devices",
		"/app/guardian/devices/dev_123",
		"/app/apps/com.example.game",
	}
	for _, target := range appCases {
		rec := httptest.NewRecorder()
		AppHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("AppHandler GET %s expected 200, got %d", target, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Fatalf("AppHandler GET %s unexpected Content-Type: %q", target, ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Fatalf("AppHandler GET %s unexpected Cache-Control: %q", target, cc)
		}
		if rec.Header().Get("ETag") == "" {
			t.Fatalf("AppHandler GET %s missing ETag", target)
		}
		assertSecurityHeaders(t, rec)
	}

	adminCases := []string{
		"/admin",
		"/admin/",
		"/admin/fleet",
		"/admin/modules",
	}
	for _, target := range adminCases {
		rec := httptest.NewRecorder()
		AdminHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("AdminHandler GET %s expected 200, got %d", target, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Fatalf("AdminHandler GET %s unexpected Content-Type: %q", target, ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Fatalf("AdminHandler GET %s unexpected Cache-Control: %q", target, cc)
		}
		if rec.Header().Get("ETag") == "" {
			t.Fatalf("AdminHandler GET %s missing ETag", target)
		}
		assertSecurityHeaders(t, rec)
	}

	// HEAD requests return 0 body bytes with Content-Length > 0.
	for _, tc := range []struct {
		name string
		h    http.Handler
		path string
	}{
		{"app", AppHandler(), "/"},
		{"admin", AdminHandler(), "/admin"},
	} {
		rec := httptest.NewRecorder()
		tc.h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s HEAD %s expected 200, got %d", tc.name, tc.path, rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("%s HEAD %s expected empty body, got %d bytes", tc.name, tc.path, rec.Body.Len())
		}
		if rec.Header().Get("Content-Length") == "" || rec.Header().Get("Content-Length") == "0" {
			t.Fatalf("%s HEAD %s expected positive Content-Length, got %q", tc.name, tc.path, rec.Header().Get("Content-Length"))
		}
	}

	// Disallowed methods return 405 + Allow + JSON error envelope.
	for _, tc := range []struct {
		h      http.Handler
		method string
		path   string
	}{
		{AppHandler(), http.MethodPost, "/"},
		{AppHandler(), http.MethodPut, "/app"},
		{AdminHandler(), http.MethodDelete, "/admin"},
	} {
		rec := httptest.NewRecorder()
		tc.h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s expected 405, got %d", tc.method, tc.path, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
			t.Fatalf("%s %s expected Allow 'GET, HEAD', got %q", tc.method, tc.path, allow)
		}
		var payload struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("%s %s expected JSON error body, got %q (%v)", tc.method, tc.path, rec.Body.String(), err)
		}
		if payload.Error.Code != "METHOD_NOT_ALLOWED" {
			t.Fatalf("%s %s unexpected error code %q", tc.method, tc.path, payload.Error.Code)
		}
	}

	// .gitkeep MUST never be exposed.
	for _, tc := range []struct {
		h    http.Handler
		path string
	}{
		{AppHandler(), "/.gitkeep"},
		{AppHandler(), "/app/.gitkeep"},
		{AdminHandler(), "/admin/.gitkeep"},
	} {
		rec := httptest.NewRecorder()
		tc.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s expected 404, got %d", tc.path, rec.Code)
		}
	}
}

func TestSyntheticEmbeddedBundle(t *testing.T) {
	sampleFS := fstest.MapFS{
		"index.html":            &fstest.MapFile{Data: []byte("<!doctype html><html><body><div id=\"root\">app</div></body></html>")},
		"assets/app-abc123.js":  &fstest.MapFile{Data: []byte("console.log('yueguard');")},
		"assets/mod-abc123.mjs": &fstest.MapFile{Data: []byte("export const ok = true;")},
		"assets/style-def.css":  &fstest.MapFile{Data: []byte("body { margin: 0; }")},
		"assets/font-1.woff2":   &fstest.MapFile{Data: []byte("wOF2dummy")},
		"assets/font-1.woff":    &fstest.MapFile{Data: []byte("wOFFdummy")},
		"manifest.webmanifest":  &fstest.MapFile{Data: []byte(`{"name":"YueGuard"}`)},
		"meta.json":             &fstest.MapFile{Data: []byte(`{"v":1}`)},
		"favicon.ico":           &fstest.MapFile{Data: []byte{0, 0, 1, 0}},
		"logo.svg":              &fstest.MapFile{Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)},
		"icon.png":              &fstest.MapFile{Data: []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}},
		".gitkeep":              &fstest.MapFile{Data: []byte{}},
		"assets/.hidden":        &fstest.MapFile{Data: []byte("secret")},
	}

	appH := newSPAHandler(sampleFS, spaConfig{prefix: "/app", fallbackTitle: "App", fallbackHeading: "App"})
	adminH := newSPAHandler(sampleFS, spaConfig{prefix: "/admin", fallbackTitle: "Admin", fallbackHeading: "Admin"})

	// Exact MIME & Cache-Control matrix.
	mimeCases := []struct {
		h            http.Handler
		path         string
		wantMIME     string
		wantCache    string
		wantContains string
	}{
		{appH, "/app/assets/app-abc123.js", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", "yueguard"},
		{appH, "/assets/app-abc123.js", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", "yueguard"},
		{appH, "/app/assets/mod-abc123.mjs", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", "export"},
		{appH, "/app/assets/style-def.css", "text/css; charset=utf-8", "public, max-age=31536000, immutable", "margin"},
		{appH, "/app/assets/font-1.woff2", "font/woff2", "public, max-age=31536000, immutable", "wOF2"},
		{appH, "/app/assets/font-1.woff", "font/woff", "public, max-age=31536000, immutable", "wOFF"},
		{appH, "/app/manifest.webmanifest", "application/manifest+json; charset=utf-8", "no-cache", "YueGuard"},
		{appH, "/app/meta.json", "application/json; charset=utf-8", "no-cache", `"v":1`},
		{appH, "/app/logo.svg", "image/svg+xml", "no-cache", "<svg"},
		{appH, "/app/icon.png", "image/png", "no-cache", "PNG"},
		{appH, "/app/favicon.ico", "image/x-icon", "no-cache", ""},
		{appH, "/app/index.html", "text/html; charset=utf-8", "no-cache", `id="root"`},
		{adminH, "/admin/assets/app-abc123.js", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", "yueguard"},
		{adminH, "/admin/assets/font-1.woff2", "font/woff2", "public, max-age=31536000, immutable", "wOF2"},
	}

	for _, tc := range mimeCases {
		rec := httptest.NewRecorder()
		tc.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", tc.path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != tc.wantMIME {
			t.Fatalf("GET %s MIME = %q, want %q", tc.path, ct, tc.wantMIME)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != tc.wantCache {
			t.Fatalf("GET %s Cache-Control = %q, want %q", tc.path, cc, tc.wantCache)
		}
		if tc.wantContains != "" && !strings.Contains(rec.Body.String(), tc.wantContains) {
			t.Fatalf("GET %s body %q does not contain %q", tc.path, rec.Body.String(), tc.wantContains)
		}
		etag := rec.Header().Get("ETag")
		if !strings.HasPrefix(etag, "\"") || !strings.HasSuffix(etag, "\"") {
			t.Fatalf("GET %s expected strong quoted ETag, got %q", tc.path, etag)
		}
		assertSecurityHeaders(t, rec)

		// Conditional If-None-Match -> 304 Not Modified with 0 body bytes.
		condReq := httptest.NewRequest(http.MethodGet, tc.path, nil)
		condReq.Header.Set("If-None-Match", etag)
		condRec := httptest.NewRecorder()
		tc.h.ServeHTTP(condRec, condReq)
		if condRec.Code != http.StatusNotModified {
			t.Fatalf("GET %s with matching If-None-Match expected 304, got %d", tc.path, condRec.Code)
		}
		if condRec.Body.Len() != 0 {
			t.Fatalf("GET %s 304 expected 0 body bytes, got %d", tc.path, condRec.Body.Len())
		}
	}

	// SPA deep link containing dots (Android package ID) falls back to index.html.
	pkgRec := httptest.NewRecorder()
	appH.ServeHTTP(pkgRec, httptest.NewRequest(http.MethodGet, "/app/apps/com.tencent.tmgp.sgame", nil))
	if pkgRec.Code != http.StatusOK || !strings.Contains(pkgRec.Body.String(), `id="root"`) {
		t.Fatalf("GET /app/apps/com.tencent.tmgp.sgame expected 200 index.html, got %d %q", pkgRec.Code, pkgRec.Body.String())
	}

	// Missing static assets MUST return 404 (never index.html).
	missingCases := []struct {
		h      http.Handler
		method string
		path   string
	}{
		{appH, http.MethodGet, "/app/assets/missing.js"},
		{appH, http.MethodGet, "/app/assets/missing-no-ext"},
		{appH, http.MethodGet, "/app/assets/"},
		{appH, http.MethodHead, "/app/assets/missing.js"},
		{adminH, http.MethodGet, "/admin/assets/missing.css"},
		{appH, http.MethodGet, "/missing.woff2"},
		{adminH, http.MethodGet, "/admin/missing.webmanifest"},
		{appH, http.MethodGet, "/app/nonexistent.html"},
		{appH, http.MethodGet, "/app/.gitkeep"},
		{appH, http.MethodGet, "/app/assets/.hidden"},
	}
	for _, tc := range missingCases {
		rec := httptest.NewRecorder()
		tc.h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s expected 404, got %d (body=%q)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), `id="root"`) {
			t.Fatalf("%s %s leaked index.html on missing asset", tc.method, tc.path)
		}
		if tc.method == http.MethodHead && rec.Body.Len() != 0 {
			t.Fatalf("HEAD %s expected 0 body bytes, got %d", tc.path, rec.Body.Len())
		}
	}

	// Path traversal and malformed paths MUST return 404 (never cleaned to index.html).
	traversalReqs := []*http.Request{
		httptest.NewRequest(http.MethodGet, "/../../etc/passwd", nil),
		httptest.NewRequest(http.MethodGet, "/app/../../../etc/passwd", nil),
		httptest.NewRequest(http.MethodGet, "/admin/../app/index.html", nil),
		{Method: http.MethodGet, URL: &url.URL{Path: "/app/../secret", RawPath: "/app/%2e%2e/secret"}},
		{Method: http.MethodGet, URL: &url.URL{Path: "/app/foo\\bar", RawPath: "/app/foo%5cbar"}},
		{Method: http.MethodGet, URL: &url.URL{Path: "/app/null\x00byte", RawPath: "/app/null%00byte"}},
	}
	for _, req := range traversalReqs {
		rec := httptest.NewRecorder()
		appH.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("traversal %q (raw=%q) expected 404, got %d", req.URL.Path, req.URL.RawPath, rec.Code)
		}
	}
}

func TestFallbackPlaceholderMode(t *testing.T) {
	emptyFS := fstest.MapFS{
		".gitkeep": &fstest.MapFile{Data: []byte{}},
	}
	h := newSPAHandler(emptyFS, spaConfig{
		prefix:          "/app",
		fallbackTitle:   "YueGuard App",
		fallbackHeading: "Placeholder",
	})

	for _, target := range []string{"/", "/app", "/app/devices"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Placeholder") {
			t.Fatalf("fallback GET %s expected 200 placeholder, got %d %q", target, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("ETag") == "" {
			t.Fatalf("fallback GET %s missing ETag", target)
		}
	}

	for _, target := range []string{"/missing.js", "/.gitkeep", "/app/.gitkeep"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("fallback GET %s expected 404, got %d", target, rec.Code)
		}
	}
}

func assertSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options=nosniff, got %q", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "strict-origin-when-cross-origin" {
		t.Fatalf("expected Referrer-Policy=strict-origin-when-cross-origin, got %q", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Fatalf("expected X-Frame-Options=SAMEORIGIN, got %q", got)
	}
}
