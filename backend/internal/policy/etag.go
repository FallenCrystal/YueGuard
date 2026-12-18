package policy

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/fallencrystal/yueguard/internal/store"
)

// NormalizeETag trims whitespace, optional weak prefix W/, and optional surrounding double quotes.
func NormalizeETag(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "W/") || strings.HasPrefix(s, "w/") {
		s = strings.TrimSpace(s[2:])
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	return strings.TrimSpace(s)
}

// FormatETag formats a policy hash as a quoted strong HTTP ETag.
func FormatETag(policyHash string) string {
	return `"` + policyHash + `"`
}

// ETagMatches checks whether any If-None-Match header value matches policyHash.
// Handles quoted ("sha256:..."), unquoted (sha256:...), weak (W/"sha256:..."), comma lists, and "*".
func ETagMatches(headerValues []string, policyHash string) bool {
	if policyHash == "" {
		return false
	}
	for _, hdr := range headerValues {
		for _, part := range strings.Split(hdr, ",") {
			norm := NormalizeETag(part)
			if norm == "*" || (norm != "" && norm == policyHash) {
				return true
			}
		}
	}
	return false
}

// ExtractConcurrencyCheck parses If-Match header, optional body expected_policy_version,
// and optional ?expected_policy_version query param into a store.ConcurrencyCheck.
func ExtractConcurrencyCheck(r *http.Request, bodyExpectedVersion *int64) (store.ConcurrencyCheck, error) {
	var check store.ConcurrencyCheck

	if bodyExpectedVersion != nil {
		v := *bodyExpectedVersion
		check.ExpectedVersion = &v
	} else if qv := strings.TrimSpace(r.URL.Query().Get("expected_policy_version")); qv != "" {
		n, err := strconv.ParseInt(qv, 10, 64)
		if err != nil || n < 0 {
			return store.ConcurrencyCheck{}, errInvalidConcurrencyHeader
		}
		check.ExpectedVersion = &n
	}

	ifMatch := strings.TrimSpace(r.Header.Get("If-Match"))
	if ifMatch != "" && ifMatch != "*" {
		norm := NormalizeETag(ifMatch)
		if strings.HasPrefix(norm, "sha256:") {
			check.ExpectedHash = &norm
		} else if n, err := strconv.ParseInt(norm, 10, 64); err == nil {
			if check.ExpectedVersion != nil && *check.ExpectedVersion != n {
				// Conflicting expectations — force conflict mismatch via ExpectedHash sentinel.
				mismatch := "sha256:mismatch"
				check.ExpectedHash = &mismatch
			} else {
				check.ExpectedVersion = &n
			}
		} else {
			// Non-wildcard unknown If-Match tag should fail optimistic concurrency check (409).
			check.ExpectedHash = &norm
		}
	}
	return check, nil
}
