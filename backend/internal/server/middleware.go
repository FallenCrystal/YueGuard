package server

import (
	"bufio"
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

// responseRecorder tracks status/bytes while strictly preserving http.Hijacker,
// http.Flusher, and Unwrap() for WebSocket upgrades and SSE http.ResponseController.
type responseRecorder struct {
	w           http.ResponseWriter
	status      int
	wroteHeader bool
	bytes       int
}

func (rr *responseRecorder) Header() http.Header {
	return rr.w.Header()
}

func (rr *responseRecorder) WriteHeader(code int) {
	if rr.wroteHeader {
		return
	}
	rr.status = code
	rr.wroteHeader = true
	rr.w.WriteHeader(code)
}

func (rr *responseRecorder) Write(p []byte) (int, error) {
	if !rr.wroteHeader {
		rr.WriteHeader(http.StatusOK)
	}
	n, err := rr.w.Write(p)
	rr.bytes += n
	return n, err
}

func (rr *responseRecorder) Flush() {
	if f, ok := rr.w.(http.Flusher); ok {
		f.Flush()
	}
}

func (rr *responseRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := rr.w.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("underlying ResponseWriter does not implement http.Hijacker")
	}
	rr.wroteHeader = true
	return h.Hijack()
}

func (rr *responseRecorder) Unwrap() http.ResponseWriter {
	return rr.w
}

// hasRawTraversalOrInvalidPath rejects raw wire path-traversal or malformed path
// attempts BEFORE http.ServeMux normalizes ".." segments into 301 redirects.
func hasRawTraversalOrInvalidPath(r *http.Request) bool {
	candidates := make([]string, 0, 3)
	if r.URL != nil {
		if r.URL.Path != "" {
			candidates = append(candidates, r.URL.Path)
		}
		if r.URL.RawPath != "" {
			candidates = append(candidates, r.URL.RawPath)
		}
	}
	if r.RequestURI != "" {
		rawURI := r.RequestURI
		if q := strings.IndexByte(rawURI, '?'); q >= 0 {
			rawURI = rawURI[:q]
		}
		if strings.HasPrefix(rawURI, "http://") || strings.HasPrefix(rawURI, "https://") {
			if idx := strings.Index(rawURI, "://"); idx >= 0 {
				rest := rawURI[idx+3:]
				if slash := strings.IndexByte(rest, '/'); slash >= 0 {
					rawURI = rest[slash:]
				} else {
					rawURI = ""
				}
			}
		}
		if rawURI != "" {
			candidates = append(candidates, rawURI)
		}
	}

	for _, p := range candidates {
		if containsTraversalOrInvalidChars(p) {
			return true
		}
	}
	return false
}

func containsTraversalOrInvalidChars(p string) bool {
	if strings.ContainsRune(p, 0) || strings.Contains(p, "\\") {
		return true
	}
	lower := strings.ToLower(p)
	if strings.Contains(lower, "%2e%2e") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%00") {
		return true
	}
	normalizedSlash := strings.ReplaceAll(lower, "%2f", "/")
	for _, seg := range strings.Split(normalizedSlash, "/") {
		if seg == ".." || seg == "%2e." || seg == ".%2e" {
			return true
		}
	}
	return false
}

func recoveryAndLoggingMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		rr := &responseRecorder{w: w, status: http.StatusOK}

		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				logger.Error("panic recovered in http handler",
					"method", r.Method,
					"path", r.URL.Path,
					"panic", fmt.Sprint(rec),
					"stack", string(debug.Stack()),
				)
				if !rr.wroteHeader {
					protocol.WriteError(rr, http.StatusInternalServerError, "INTERNAL_ERROR", "internal server error")
				}
			}
			logger.Debug("http request completed",
				"method", r.Method,
				"path", r.URL.Path,
				"status", rr.status,
				"bytes", rr.bytes,
				"duration_ms", time.Since(start).Milliseconds(),
			)
		}()

		if hasRawTraversalOrInvalidPath(r) {
			rr.Header().Set("Content-Type", "text/plain; charset=utf-8")
			rr.Header().Set("Cache-Control", "no-cache")
			rr.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
			rr.Header().Set("X-Frame-Options", "SAMEORIGIN")
			rr.WriteHeader(http.StatusNotFound)
			if r.Method != http.MethodHead {
				_, _ = rr.Write([]byte("404 page not found\n"))
			}
			return
		}

		next.ServeHTTP(rr, r)
	})
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, If-None-Match, If-Match")
			w.Header().Set("Access-Control-Expose-Headers", "ETag, Allow")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// statusProbeWriter captures Go ServeMux's default 404/405/redirect output when pattern == "".
type statusProbeWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (p *statusProbeWriter) Header() http.Header {
	if p.header == nil {
		p.header = make(http.Header)
	}
	return p.header
}

func (p *statusProbeWriter) WriteHeader(code int) {
	if p.status == 0 {
		p.status = code
	}
}

func (p *statusProbeWriter) Write(b []byte) (int, error) {
	if p.status == 0 {
		p.status = http.StatusOK
	}
	return p.body.Write(b)
}

// wrapAPIMux wraps apiMux so unmatched routes (404/405) return uniform JSON error envelopes
// while matched routes execute directly on the original http.ResponseWriter (preserving WS/SSE).
func wrapAPIMux(apiMux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, pattern := apiMux.Handler(r)
		if pattern != "" {
			// Must invoke apiMux.ServeHTTP (not h.ServeHTTP directly) so Go 1.22+
			// wildcard path values (r.PathValue) are populated on r.
			apiMux.ServeHTTP(w, r)
			return
		}

		probe := &statusProbeWriter{}
		h.ServeHTTP(probe, r)

		switch probe.status {
		case http.StatusMethodNotAllowed:
			if allow := probe.Header().Get("Allow"); allow != "" {
				w.Header().Set("Allow", allow)
			}
			protocol.WriteError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		case http.StatusMovedPermanently, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			if loc := probe.Header().Get("Location"); loc != "" {
				w.Header().Set("Location", loc)
			}
			w.WriteHeader(probe.status)
		default:
			protocol.WriteError(w, http.StatusNotFound, "NOT_FOUND", "endpoint not found")
		}
	})
}
