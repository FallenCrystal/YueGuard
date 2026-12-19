package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

// AlertEmitter is a narrow consumer interface for emitting tamper.auth_failed alerts without circular imports.
type AlertEmitter interface {
	Dispatch(ctx context.Context, alert protocol.AlertEnvelope) (protocol.AlertEnvelope, error)
}

// GroupPolicyBumper is a narrow consumer interface invoked when a group's Guardian protection PIN changes.
type GroupPolicyBumper interface {
	BumpPolicyForGroup(ctx context.Context, groupID string) error
}

// UserDTO is the public user payload returned by auth endpoints.
type UserDTO struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
	IsAdmin     bool   `json:"is_admin"`
}

// GroupDTO is the public group payload returned by auth and group endpoints.
type GroupDTO struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	HasProtectionPIN bool       `json:"has_protection_pin"`
	PinUpdatedAt     *time.Time `json:"pin_updated_at,omitempty"`
}

// GroupDetailDTO extends GroupDTO with members for GET /api/v1/groups/{gid}.
type GroupDetailDTO struct {
	GroupDTO
	Members []store.GroupMemberDetail `json:"members"`
}

// AuthResponse is returned by register and login.
type AuthResponse struct {
	User         UserDTO  `json:"user"`
	Group        GroupDTO `json:"group"`
	AccessToken  string   `json:"access_token"`
	RefreshToken string   `json:"refresh_token"`
}

// TokenPairResponse is returned by /auth/refresh.
type TokenPairResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

// MeResponse is returned by GET /api/v1/auth/me.
type MeResponse struct {
	User  UserDTO  `json:"user"`
	Group GroupDTO `json:"group"`
}

// ProtectionPINResponse is returned by PUT /api/v1/groups/{gid}/protection-pin.
type ProtectionPINResponse struct {
	HasProtectionPIN bool      `json:"has_protection_pin"`
	PinUpdatedAt     time.Time `json:"pin_updated_at"`
}

// PINVerifyResult captures the outcome of VerifyDevicePIN for both /verify-pin and /unpair.
type PINVerifyResult struct {
	Valid             bool
	Locked            bool
	RetryAfterSec     int
	AttemptsRemaining int
}

// Service implements Guardian authentication, Guard Group management, and Protection PIN verification.
type Service struct {
	cfg          config.Config
	store        store.Store
	alerts       AlertEmitter
	policyBumper GroupPolicyBumper
	clock        func() time.Time
}

// NewService constructs an auth.Service.
func NewService(cfg config.Config, st store.Store, alerts AlertEmitter, policyBumper GroupPolicyBumper, clock func() time.Time) *Service {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		cfg:          cfg,
		store:        st,
		alerts:       alerts,
		policyBumper: policyBumper,
		clock:        clock,
	}
}

// SetPolicyBumper wires the policy bumper post-construction in the server composition root.
func (s *Service) SetPolicyBumper(b GroupPolicyBumper) {
	s.policyBumper = b
}

// SetAlertEmitter wires the alert dispatcher post-construction in the server composition root.
func (s *Service) SetAlertEmitter(a AlertEmitter) {
	s.alerts = a
}

// BootstrapAdminIfConfigured seeds an admin account idempotently when bootstrap env vars are set.
func (s *Service) BootstrapAdminIfConfigured(ctx context.Context) error {
	if s.cfg.BootstrapAdminEmail == "" || s.cfg.BootstrapAdminPassword == "" {
		return nil
	}
	if _, err := s.store.GetUserByEmail(ctx, s.cfg.BootstrapAdminEmail); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	pwHash, err := HashSecret(s.cfg.BootstrapAdminPassword, s.cfg.Argon2MemoryKB)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(s.cfg.BootstrapAdminName)
	if name == "" {
		name = "Admin"
	}
	_, _, _, err = s.store.RegisterUserWithGroup(ctx, store.RegisterParams{
		UserID:       "usr_" + uuid.NewString(),
		Email:        strings.ToLower(strings.TrimSpace(s.cfg.BootstrapAdminEmail)),
		PasswordHash: pwHash,
		DisplayName:  name,
		GroupID:      "grp_" + uuid.NewString(),
		GroupName:    defaultGroupName(name),
		ForceAdmin:   true,
		Now:          s.clock().UTC(),
	})
	if errors.Is(err, store.ErrConflict) {
		return nil
	}
	return err
}

func normalizeEmail(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || len(trimmed) > 254 {
		return "", protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid email address")
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed || !strings.Contains(trimmed, "@") {
		return "", protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid email address")
	}
	return trimmed, nil
}

const (
	maxNameRunes           = 100
	defaultGroupNameSuffix = "'s Guard Group"
)

func defaultGroupName(displayName string) string {
	maxPrefix := maxNameRunes - utf8.RuneCountInString(defaultGroupNameSuffix) // 86 runes
	prefix := displayName
	if runes := []rune(displayName); len(runes) > maxPrefix {
		prefix = string(runes[:maxPrefix])
	}
	return prefix + defaultGroupNameSuffix
}

func validatePIN(pin string) error {
	runeLen := utf8.RuneCountInString(pin)
	if runeLen < 4 || runeLen > 12 {
		return protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "protection PIN must be between 4 and 12 characters")
	}
	if strings.TrimSpace(pin) != pin {
		return protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "protection PIN must not have leading or trailing whitespace")
	}
	for _, r := range pin {
		if r < 0x20 || r == 0x7f {
			return protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "protection PIN contains invalid control characters")
		}
	}
	return nil
}

func toUserDTO(u *store.User, role string) UserDTO {
	if role == "" {
		role = "OWNER"
	}
	return UserDTO{
		ID:          u.ID,
		Email:       u.Email,
		DisplayName: u.DisplayName,
		Role:        role,
		IsAdmin:     u.IsAdmin,
	}
}

func toGroupDTO(g *store.GuardGroup) GroupDTO {
	return GroupDTO{
		ID:               g.ID,
		Name:             g.Name,
		HasProtectionPIN: g.ProtectionPinHash != "",
		PinUpdatedAt:     g.PinUpdatedAt,
	}
}

func (s *Service) issueTokens(ctx context.Context, u *store.User, groupID, role string, now time.Time) (string, string, error) {
	accessTok, err := MintAccessToken(s.cfg.JWTSecret, u.ID, u.Email, groupID, role, u.IsAdmin, now, s.cfg.AccessTokenTTL())
	if err != nil {
		return "", "", protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to issue access token")
	}
	rawRefresh, err := GenerateOpaqueToken("ygr_", 32)
	if err != nil {
		return "", "", protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to issue refresh token")
	}
	err = s.store.CreateRefreshToken(ctx, store.RefreshToken{
		ID:        "rtk_" + uuid.NewString(),
		UserID:    u.ID,
		TokenHash: HashTokenSHA256(rawRefresh),
		FamilyID:  "fam_" + uuid.NewString(),
		ExpiresAt: now.Add(s.cfg.RefreshTokenTTL()),
		CreatedAt: now,
	})
	if err != nil {
		return "", "", protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to store refresh token")
	}
	return accessTok, rawRefresh, nil
}

// Register creates a new Guardian account and its initial Guard Group.
// The first registered user atomically receives is_admin: true.
func (s *Service) Register(ctx context.Context, email, password, displayName, groupName string) (*AuthResponse, error) {
	if !s.cfg.AllowPublicRegistration {
		return nil, protocol.NewAPIError(http.StatusForbidden, "REGISTRATION_DISABLED", "public registration is disabled")
	}
	normEmail, err := normalizeEmail(email)
	if err != nil {
		return nil, err
	}
	if len(password) < 6 || len(password) > 128 {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "password must be between 6 and 128 characters")
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" || utf8.RuneCountInString(displayName) > maxNameRunes {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "display_name is required (1..100 characters)")
	}
	groupName = strings.TrimSpace(groupName)
	if groupName != "" {
		if utf8.RuneCountInString(groupName) > maxNameRunes {
			return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "group_name exceeds 100 characters")
		}
	} else {
		groupName = defaultGroupName(displayName)
	}

	pwHash, err := HashSecret(password, s.cfg.Argon2MemoryKB)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to hash password")
	}

	now := s.clock().UTC()
	u, g, m, err := s.store.RegisterUserWithGroup(ctx, store.RegisterParams{
		UserID:       "usr_" + uuid.NewString(),
		Email:        normEmail,
		PasswordHash: pwHash,
		DisplayName:  displayName,
		GroupID:      "grp_" + uuid.NewString(),
		GroupName:    groupName,
		Now:          now,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, protocol.NewAPIError(http.StatusConflict, "CONFLICT", "an account with this email already exists")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to register user")
	}

	accessTok, refreshTok, err := s.issueTokens(ctx, u, g.ID, m.Role, now)
	if err != nil {
		return nil, err
	}
	return &AuthResponse{
		User:         toUserDTO(u, m.Role),
		Group:        toGroupDTO(g),
		AccessToken:  accessTok,
		RefreshToken: refreshTok,
	}, nil
}

// Login authenticates a Guardian via email + Argon2id password.
func (s *Service) Login(ctx context.Context, email, password string) (*AuthResponse, error) {
	normEmail, err := normalizeEmail(email)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "invalid email or password")
	}
	if password == "" {
		return nil, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "invalid email or password")
	}
	u, err := s.store.GetUserByEmail(ctx, normEmail)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "invalid email or password")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to authenticate user")
	}
	ok, err := VerifySecret(password, u.PasswordHash)
	if err != nil || !ok {
		return nil, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "invalid email or password")
	}

	g, m, err := s.store.GetPrimaryGroupForUser(ctx, u.ID)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load guard group")
	}

	now := s.clock().UTC()
	accessTok, refreshTok, err := s.issueTokens(ctx, u, g.ID, m.Role, now)
	if err != nil {
		return nil, err
	}
	return &AuthResponse{
		User:         toUserDTO(u, m.Role),
		Group:        toGroupDTO(g),
		AccessToken:  accessTok,
		RefreshToken: refreshTok,
	}, nil
}

// Refresh rotates a refresh token; presenting an already-revoked token revokes its entire family and returns 401.
func (s *Service) Refresh(ctx context.Context, rawRefreshToken string) (*TokenPairResponse, error) {
	rawRefreshToken = strings.TrimSpace(rawRefreshToken)
	if rawRefreshToken == "" {
		return nil, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "refresh token is required")
	}
	now := s.clock().UTC()
	nextRaw, err := GenerateOpaqueToken("ygr_", 32)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to generate refresh token")
	}
	nextRec := store.RefreshToken{
		ID:        "rtk_" + uuid.NewString(),
		TokenHash: HashTokenSHA256(nextRaw),
		ExpiresAt: now.Add(s.cfg.RefreshTokenTTL()),
		CreatedAt: now,
	}

	u, err := s.store.RotateRefreshToken(ctx, HashTokenSHA256(rawRefreshToken), nextRec, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrRefreshTokenRevoked) || errors.Is(err, store.ErrRefreshTokenExpired) {
			return nil, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "invalid, expired, or revoked refresh token")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to rotate refresh token")
	}

	g, m, err := s.store.GetPrimaryGroupForUser(ctx, u.ID)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load guard group")
	}
	accessTok, err := MintAccessToken(s.cfg.JWTSecret, u.ID, u.Email, g.ID, m.Role, u.IsAdmin, now, s.cfg.AccessTokenTTL())
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to issue access token")
	}
	return &TokenPairResponse{
		AccessToken:  accessTok,
		RefreshToken: nextRaw,
	}, nil
}

// Logout revokes the given refresh token (or all of the user's refresh tokens if omitted).
func (s *Service) Logout(ctx context.Context, userID, rawRefreshToken string) error {
	now := s.clock().UTC()
	rawRefreshToken = strings.TrimSpace(rawRefreshToken)
	if rawRefreshToken != "" {
		return s.store.RevokeRefreshToken(ctx, HashTokenSHA256(rawRefreshToken), userID, now)
	}
	return s.store.RevokeAllUserRefreshTokens(ctx, userID, now)
}

// GetMe loads the current user and primary guard group.
func (s *Service) GetMe(ctx context.Context, userID string) (*MeResponse, error) {
	u, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, protocol.NewAPIError(http.StatusUnauthorized, "UNAUTHORIZED", "user not found")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load user")
	}
	g, m, err := s.store.GetPrimaryGroupForUser(ctx, u.ID)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load guard group")
	}
	return &MeResponse{
		User:  toUserDTO(u, m.Role),
		Group: toGroupDTO(g),
	}, nil
}

// GetGroupDetail returns a Guard Group with its member list.
func (s *Service) GetGroupDetail(ctx context.Context, groupID string) (*GroupDetailDTO, error) {
	g, err := s.store.GetGroup(ctx, groupID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "guard group not found")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load guard group")
	}
	members, err := s.store.ListGroupMembers(ctx, groupID)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list group members")
	}
	return &GroupDetailDTO{
		GroupDTO: toGroupDTO(g),
		Members:  members,
	}, nil
}

// AddGroupMember adds an existing registered user to a Guard Group.
func (s *Service) AddGroupMember(ctx context.Context, groupID, email, role string) (*store.GroupMemberDetail, error) {
	normEmail, err := normalizeEmail(email)
	if err != nil {
		return nil, err
	}
	role = strings.ToUpper(strings.TrimSpace(role))
	if role == "" {
		role = "GUARDIAN"
	}
	if role != "GUARDIAN" && role != "OWNER" {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "role must be GUARDIAN or OWNER")
	}
	targetUser, err := s.store.GetUserByEmail(ctx, normEmail)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "user with specified email not found")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to find user")
	}

	now := s.clock().UTC()
	m, err := s.store.AddGroupMember(ctx, groupID, targetUser.ID, role, now)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, protocol.NewAPIError(http.StatusConflict, "CONFLICT", "user is already a member of this guard group")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to add group member")
	}
	return &store.GroupMemberDetail{
		GroupID:     m.GroupID,
		UserID:      targetUser.ID,
		Email:       targetUser.Email,
		DisplayName: targetUser.DisplayName,
		Role:        m.Role,
		JoinedAt:    m.JoinedAt,
	}, nil
}

// SetProtectionPIN sets/rotates the Argon2id Guardian protection PIN for a group
// and bumps policy metadata on all paired devices in the group (pushing only to ACTIVE devices).
func (s *Service) SetProtectionPIN(ctx context.Context, groupID, pin string) (*ProtectionPINResponse, error) {
	if err := validatePIN(pin); err != nil {
		return nil, err
	}
	pinHash, err := HashSecret(pin, s.cfg.Argon2MemoryKB)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to hash protection PIN")
	}
	now := s.clock().UTC()
	if err := s.store.UpdateGroupProtectionPIN(ctx, groupID, pinHash, now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "guard group not found")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to update protection PIN")
	}
	if s.policyBumper != nil {
		if err := s.policyBumper.BumpPolicyForGroup(ctx, groupID); err != nil {
			return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to sync PIN policy update")
		}
	}
	return &ProtectionPINResponse{
		HasProtectionPIN: true,
		PinUpdatedAt:     now,
	}, nil
}

// VerifyDevicePIN verifies a Guardian protection PIN against the device's owning group with
// 3-strike exponential lockout (30s -> 120s -> 600s) and immediate critical tamper.auth_failed alert on lockout.
func (s *Service) VerifyDevicePIN(ctx context.Context, device *store.Device, pin string) (PINVerifyResult, error) {
	if strings.TrimSpace(pin) == "" {
		return PINVerifyResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "pin is required")
	}
	grp, err := s.store.GetGroup(ctx, device.GroupID)
	if err != nil {
		return PINVerifyResult{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load guard group")
	}
	if grp.ProtectionPinHash == "" {
		return PINVerifyResult{}, protocol.NewAPIError(http.StatusBadRequest, "PIN_NOT_CONFIGURED", "protection PIN is not configured for this group")
	}

	now := s.clock().UTC()
	// Fast-path lockout check before spending Argon2id CPU.
	lockState, err := s.store.GetPINLockState(ctx, device.ID, now)
	if err != nil {
		return PINVerifyResult{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to check PIN lockout state")
	}
	if lockState.Locked {
		return PINVerifyResult{
			Valid:             false,
			Locked:            true,
			RetryAfterSec:     lockState.RetryAfterSec,
			AttemptsRemaining: 0,
		}, nil
	}

	valid, err := VerifySecret(pin, grp.ProtectionPinHash)
	if err != nil {
		return PINVerifyResult{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to verify protection PIN")
	}

	outcome, err := s.store.RecordPINAttempt(ctx, device.ID, valid, now)
	if err != nil {
		return PINVerifyResult{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to record PIN attempt")
	}

	if outcome.JustLocked && s.alerts != nil {
		payloadBytes, _ := json.Marshal(map[string]any{
			"device_id":       device.ID,
			"device_name":     device.Name,
			"lockout_level":   outcome.LockoutLevel,
			"retry_after_sec": outcome.RetryAfterSec,
			"failed_attempts": 3,
		})
		_, _ = s.alerts.Dispatch(ctx, protocol.AlertEnvelope{
			GroupID:    device.GroupID,
			DeviceID:   device.ID,
			ModuleID:   "core",
			AlertType:  "tamper.auth_failed",
			Severity:   protocol.SeverityCritical,
			Title:      "Guardian PIN Tamper Lockout",
			Message:    fmt.Sprintf("3 consecutive invalid Guardian PIN attempts on device %q; locked for %ds", device.Name, outcome.RetryAfterSec),
			OccurredAt: now,
			Payload:    payloadBytes,
		})
	}

	return PINVerifyResult{
		Valid:             outcome.Valid,
		Locked:            outcome.Locked,
		RetryAfterSec:     outcome.RetryAfterSec,
		AttemptsRemaining: outcome.AttemptsRemaining,
	}, nil
}
