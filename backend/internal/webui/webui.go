package webui

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

var (
	appOnce      sync.Once
	appHandler   http.Handler
	adminOnce    sync.Once
	adminHandler http.Handler
)

// AppHandler serves the Unified Guardian + Guarded M3 Web App at /, /app, and /app/*.
func AppHandler() http.Handler {
	appOnce.Do(func() {
		sub, err := fs.Sub(appDistFS, "dist/app")
		if err != nil {
			panic("webui: sub dist/app: " + err.Error())
		}
		appHandler = newSPAHandler(sub, spaConfig{
			prefix:          "/app",
			fallbackTitle:   "YueGuard App",
			fallbackHeading: "YueGuard Unified Guardian & Guarded App (run make build to embed assets)",
		})
	})
	return appHandler
}

// AdminHandler serves the Backend M3 Management Console at /admin, /admin/, and /admin/*.
func AdminHandler() http.Handler {
	adminOnce.Do(func() {
		sub, err := fs.Sub(adminDistFS, "dist/admin")
		if err != nil {
			panic("webui: sub dist/admin: " + err.Error())
		}
		adminHandler = newSPAHandler(sub, spaConfig{
			prefix:          "/admin",
			fallbackTitle:   "YueGuard Admin Console",
			fallbackHeading: "YueGuard Backend Management Console (run make build to embed assets)",
		})
	})
	return adminHandler
}

type spaConfig struct {
	prefix          string
	fallbackTitle   string
	fallbackHeading string
}

type assetMeta struct {
	etag         string
	contentType  string
	cacheControl string
}

type spaHandler struct {
	fsys         fs.FS
	prefix       string
	files        map[string]assetMeta
	hasIndex     bool
	fallbackHTML []byte
	fallbackETag string
}

// deterministicMIMETypes provides Alpine/distroless-safe MIME mappings under X-Content-Type-Options: nosniff.
var deterministicMIMETypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".htm":         "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".cjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".map":         "application/json; charset=utf-8",
	".webmanifest": "application/manifest+json; charset=utf-8",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".jpg":         "image/jpeg",
	".jpeg":        "image/jpeg",
	".gif":         "image/gif",
	".webp":        "image/webp",
	".avif":        "image/avif",
	".ico":         "image/x-icon",
	".woff2":       "font/woff2",
	".woff":        "font/woff",
	".ttf":         "font/ttf",
	".otf":         "font/otf",
	".eot":         "application/vnd.ms-fontobject",
	".wasm":        "application/wasm",
	".xml":         "application/xml; charset=utf-8",
	".txt":         "text/plain; charset=utf-8",
	".pdf":         "application/pdf",
}

func newSPAHandler(fsys fs.FS, cfg spaConfig) http.Handler {
	prefix := strings.TrimSuffix(cfg.prefix, "/")
	files := make(map[string]assetMeta)

	_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return nil
		}
		if hasDotSegment(p) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		data, readErr := fs.ReadFile(fsys, p)
		if readErr != nil {
			return nil
		}
		sum := sha256.Sum256(data)
		etag := fmt.Sprintf("\"%s\"", hex.EncodeToString(sum[:16]))
		cc := "no-cache"
		if strings.HasPrefix(p, "assets/") {
			cc = "public, max-age=31536000, immutable"
		}
		files[p] = assetMeta{
			etag:         etag,
			contentType:  contentTypeForFile(p, data),
			cacheControl: cc,
		}
		return nil
	})

	_, hasIndex := files["index.html"]
	fallbackHTML := []byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>" +
		cfg.fallbackTitle + "</title></head><body><main><h1>" + cfg.fallbackHeading + "</h1></main></body></html>")
	fallbackSum := sha256.Sum256(fallbackHTML)
	fallbackETag := fmt.Sprintf("\"%s\"", hex.EncodeToString(fallbackSum[:16]))

	return &spaHandler{
		fsys:         fsys,
		prefix:       prefix,
		files:        files,
		hasIndex:     hasIndex,
		fallbackHTML: fallbackHTML,
		fallbackETag: fallbackETag,
	}
}

func (h *spaHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]string{
				"code":    "METHOD_NOT_ALLOWED",
				"message": "method not allowed",
			},
		})
		return
	}

	if hasTraversalOrInvalidPath(r.URL.Path, r.URL.RawPath) {
		writeNotFound(w, r)
		return
	}

	clean := path.Clean("/" + r.URL.Path)
	rel := stripSurfacePrefix(clean, h.prefix)
	rel = strings.TrimSuffix(rel, "/")

	if rel != "" && hasDotSegment(rel) {
		writeNotFound(w, r)
		return
	}

	if rel != "" && fs.ValidPath(rel) {
		if meta, ok := h.files[rel]; ok {
			h.serveEmbeddedFile(w, r, rel, meta)
			return
		}
	}

	if rel != "" && isStaticAssetPath(rel) {
		writeNotFound(w, r)
		return
	}

	if h.hasIndex {
		h.serveEmbeddedFile(w, r, "index.html", h.files["index.html"])
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", h.fallbackETag)
	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(h.fallbackHTML))
}

func (h *spaHandler) serveEmbeddedFile(w http.ResponseWriter, r *http.Request, rel string, meta assetMeta) {
	f, err := h.fsys.Open(rel)
	if err != nil {
		writeNotFound(w, r)
		return
	}
	defer f.Close()

	var rs io.ReadSeeker
	if seeker, ok := f.(io.ReadSeeker); ok {
		rs = seeker
	} else {
		data, readErr := io.ReadAll(f)
		if readErr != nil {
			writeNotFound(w, r)
			return
		}
		rs = bytes.NewReader(data)
	}

	w.Header().Set("Content-Type", meta.contentType)
	w.Header().Set("Cache-Control", meta.cacheControl)
	w.Header().Set("ETag", meta.etag)
	http.ServeContent(w, r, path.Base(rel), time.Time{}, rs)
}

func writeNotFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("404 page not found\n"))
	}
}

func hasTraversalOrInvalidPath(urlPath, rawPath string) bool {
	if strings.ContainsRune(urlPath, 0) || strings.ContainsRune(rawPath, 0) {
		return true
	}
	if strings.Contains(urlPath, "\\") || strings.Contains(rawPath, "\\") {
		return true
	}
	for _, seg := range strings.Split(urlPath, "/") {
		if seg == ".." {
			return true
		}
	}
	if rawPath != "" {
		lowerRaw := strings.ToLower(rawPath)
		if strings.Contains(lowerRaw, "%2e%2e") ||
			strings.Contains(lowerRaw, "%5c") ||
			strings.Contains(lowerRaw, "%00") {
			return true
		}
		for _, seg := range strings.Split(rawPath, "/") {
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

func stripSurfacePrefix(cleanPath, prefix string) string {
	if prefix != "" {
		if cleanPath == prefix {
			return ""
		}
		if strings.HasPrefix(cleanPath, prefix+"/") {
			return strings.TrimPrefix(cleanPath, prefix+"/")
		}
	}
	return strings.TrimPrefix(cleanPath, "/")
}

func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if strings.HasPrefix(seg, ".") && seg != "" {
			return true
		}
	}
	return false
}

func isStaticAssetPath(rel string) bool {
	if rel == "assets" || strings.HasPrefix(rel, "assets/") {
		return true
	}
	ext := strings.ToLower(path.Ext(rel))
	if ext == "" {
		return false
	}
	_, isStatic := deterministicMIMETypes[ext]
	return isStatic
}

func contentTypeForFile(name string, data []byte) string {
	ext := strings.ToLower(path.Ext(name))
	if ct, ok := deterministicMIMETypes[ext]; ok {
		return ct
	}
	if ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	if len(data) == 0 {
		return "application/octet-stream"
	}
	sample := data
	if len(sample) > 512 {
		sample = sample[:512]
	}
	return http.DetectContentType(sample)
}
