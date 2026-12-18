package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

// PrincipalKind distinguishes authenticated Guardian/Admin users from paired Guarded devices.
type PrincipalKind string

const (
	PrincipalUser   PrincipalKind = "user"
	PrincipalDevice PrincipalKind = "device"
)

// Principal represents a verified caller extracted from either a Guardian/Admin JWT or a device_token.
type Principal struct {
	Kind     PrincipalKind
	UserID   string
	Email    string
	GroupID  string
	Role     string // "OWNER" | "GUARDIAN" | "DEVICE"
	IsAdmin  bool
	DeviceID string
}

type principalCtxKey struct{}

// PrincipalFromContext retrieves the authenticated Principal stored by Middleware.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

// ContextWithPrincipal injects a Principal into ctx (useful for unit tests and internal adapters).
func ContextWithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// Middleware provides unified authentication (JWT + device_token) and RBAC/tenant authorization helpers.
type Middleware struct {
	store     store.Store
	jwtSecret string
	clock     func() time.Time
}

// NewMiddleware creates an auth Middleware backed by store and JWT secret.
func NewMiddleware(st store.Store, jwtSecret string, clock func() time.Time) *Middleware {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Middleware{
		store:     st,
		jwtSecret: jwtSecret,
		clock:     clock,
	}
}

// ExtractToken pulls a bearer token from Authorization header (or ?token= if allowQuery is true).
func ExtractToken(r *http.Request, allowQuery bool) (string, bool) {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHdr != "" {
		parts := strings.SplitN(authHdr, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			tok := strings.TrimSpace(parts[1])
			if tok != "" {
				return tok, true
			}
		}
		// Malformed Authorization header present — do not silently ignore it.
		return "", false
	}
	if allowQuery {
		vals := r.URL.Query()["token"]
		if len(vals) != 1 {
			return "", false
		}
		tok := vals[0]
		if tok == "" || strings.TrimSpace(tok) != tok {
			return "", false
		}
		return tok, true
	}
	return "", false
}

// AuthenticateRequest resolves either an active device_token or a valid Guardian/Admin JWT.
// Invalid, missing, expired, or revoked credentials ALWAYS return 401 UNAUTHORIZED.
// Valid credentials ALWAYS return a typed Principal so downstream RBAC returns 403 FORBIDDEN on wrong role/scope!
func (m *Middleware) AuthenticateRequest(r *http.Request, allowQuery bool) (Principal, error) {
	rawToken, ok := ExtractToken(r, allowQuery)
	if !ok || rawToken == "" {
		return Principal{}, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "missing or malformed authentication token")
	}

	// Device tokens start with "ygd_" (or opaque non-JWT tokens).
	if strings.HasPrefix(rawToken, "ygd_") || strings.Count(rawToken, ".") != 2 {
		dev, err := m.store.GetDeviceByTokenHash(r.Context(), HashTokenSHA256(rawToken))
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return Principal{}, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "invalid or revoked device token")
			}
			return Principal{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to verify device token")
		}
		if dev.RevokedAt != nil {
			return Principal{}, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "device token has been revoked")
		}
		return Principal{
			Kind:     PrincipalDevice,
			GroupID:  dev.GroupID,
			Role:     "DEVICE",
			DeviceID: dev.ID,
		}, nil
	}

	// Parse Guardian/Admin JWT.
	claims, err := ParseAccessToken(m.jwtSecret, rawToken, m.clock())
	if err != nil {
		return Principal{}, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "invalid or expired access token")
	}
	return Principal{
		Kind:    PrincipalUser,
		UserID:  claims.Subject,
		Email:   claims.Email,
		GroupID: claims.GroupID,
		Role:    claims.Role,
		IsAdmin: claims.IsAdmin,
	}, nil
}

// RequireAuthenticated accepts any valid Guardian/Admin JWT OR valid active device_token.
func (m *Middleware) RequireAuthenticated(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := m.AuthenticateRequest(r, false)
		if err != nil {
			protocol.WriteAPIError(w, err)
			return
		}
		next(w, r.WithContext(ContextWithPrincipal(r.Context(), p)))
	}
}

// RequireGuardian allows authenticated Guardian/Admin users; valid device_tokens receive 403 FORBIDDEN.
func (m *Middleware) RequireGuardian(next http.HandlerFunc) http.HandlerFunc {
	return m.RequireAuthenticated(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFromContext(r.Context())
		if p.Kind != PrincipalUser {
			protocol.WriteError(w, http.StatusForbidden, "FORBIDDEN", "guardian credentials required")
			return
		}
		next(w, r)
	})
}

// RequireAdmin allows only Admin JWTs (is_admin == true); non-admin users and valid device_tokens receive 403 FORBIDDEN.
func (m *Middleware) RequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return m.RequireAuthenticated(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFromContext(r.Context())
		if p.Kind != PrincipalUser || !p.IsAdmin {
			protocol.WriteError(w, http.StatusForbidden, "FORBIDDEN", "admin privileges required")
			return
		}
		next(w, r)
	})
}

// RequireAdminOrOwner allows Admin users or any Group OWNER; regular GUARDIANs and device_tokens receive 403 FORBIDDEN.
func (m *Middleware) RequireAdminOrOwner(next http.HandlerFunc) http.HandlerFunc {
	return m.RequireAuthenticated(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFromContext(r.Context())
		if p.Kind != PrincipalUser {
			protocol.WriteError(w, http.StatusForbidden, "FORBIDDEN", "admin or group owner privileges required")
			return
		}
		if p.IsAdmin {
			next(w, r)
			return
		}
		isOwner, err := m.store.IsUserAnyGroupOwner(r.Context(), p.UserID)
		if err != nil {
			protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to check group owner role")
			return
		}
		if !isOwner {
			protocol.WriteError(w, http.StatusForbidden, "FORBIDDEN", "admin or group owner privileges required")
			return
		}
		next(w, r)
	})
}

// AuthorizeGroupMember verifies p is a Guardian member of groupID (checked against DB for multi-group support).
func (m *Middleware) AuthorizeGroupMember(ctx context.Context, p Principal, groupID string) (*store.GroupMember, error) {
	if p.Kind != PrincipalUser {
		return nil, protocol.NewAPIError(http.StatusForbidden, "FORBIDDEN", "guardian credentials required")
	}
	member, err := m.store.GetGroupMember(ctx, groupID, p.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, protocol.NewAPIError(http.StatusForbidden, "FORBIDDEN", "access denied for this guard group")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to check group membership")
	}
	return member, nil
}

// AuthorizeGroupOwner verifies p is an OWNER of groupID.
func (m *Middleware) AuthorizeGroupOwner(ctx context.Context, p Principal, groupID string) (*store.GroupMember, error) {
	member, err := m.AuthorizeGroupMember(ctx, p, groupID)
	if err != nil {
		return nil, err
	}
	if member.Role != "OWNER" {
		return nil, protocol.NewAPIError(http.StatusForbidden, "FORBIDDEN", "group owner privileges required")
	}
	return member, nil
}

// AuthorizeDeviceGuardian verifies p is a Guardian belonging to the device's owning group.
// Valid device_tokens receive 403 FORBIDDEN; unknown device returns 404 NOT_FOUND for Guardians.
func (m *Middleware) AuthorizeDeviceGuardian(ctx context.Context, p Principal, deviceID string) (*store.Device, error) {
	if p.Kind != PrincipalUser {
		return nil, protocol.NewAPIError(http.StatusForbidden, "FORBIDDEN", "guardian credentials required")
	}
	dev, err := m.store.GetDeviceByID(ctx, deviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to look up device")
	}
	if _, err := m.AuthorizeGroupMember(ctx, p, dev.GroupID); err != nil {
		return nil, err
	}
	return dev, nil
}

// AuthorizeDeviceGuardianOrSelf permits either the device itself (via device_token) or a Guardian of its group.
// A device_token requesting a different deviceID receives 403 FORBIDDEN immediately.
func (m *Middleware) AuthorizeDeviceGuardianOrSelf(ctx context.Context, p Principal, deviceID string) (*store.Device, error) {
	if p.Kind == PrincipalDevice {
		if p.DeviceID != deviceID {
			return nil, protocol.NewAPIError(http.StatusForbidden, "FORBIDDEN", "cannot access another device")
		}
		dev, err := m.store.GetDeviceByID(ctx, deviceID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
			}
			return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to look up device")
		}
		if dev.RevokedAt != nil {
			return nil, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "device token has been revoked")
		}
		return dev, nil
	}
	return m.AuthorizeDeviceGuardian(ctx, p, deviceID)
}

// AuthorizeDeviceSelfOnly permits ONLY the device itself via its own active device_token.
// Guardian JWTs or other devices' tokens receive 403 FORBIDDEN.
func (m *Middleware) AuthorizeDeviceSelfOnly(ctx context.Context, p Principal, deviceID string) (*store.Device, error) {
	if p.Kind != PrincipalDevice {
		return nil, protocol.NewAPIError(http.StatusForbidden, "FORBIDDEN", "device credentials required")
	}
	if p.DeviceID != deviceID {
		return nil, protocol.NewAPIError(http.StatusForbidden, "FORBIDDEN", "cannot act on another device")
	}
	dev, err := m.store.GetDeviceByID(ctx, deviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to look up device")
	}
	if dev.RevokedAt != nil {
		return nil, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "device token has been revoked")
	}
	return dev, nil
}
