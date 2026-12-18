package pairing

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

// Unambiguous 31-character pairing code alphabet (excludes 0/O/1/I/L).
const pairingAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

var allowedPlatforms = map[string]struct{}{
	"android": {},
	"linux":   {},
	"web":     {},
	"ios":     {},
	"sim":     {},
}

// PairingTokenResponse is returned by POST /api/v1/groups/{gid}/pairing-tokens.
type PairingTokenResponse struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"`
	QRURI     string    `json:"qr_uri"`
	Label     string    `json:"label,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// PairDeviceRequest is the payload for POST /api/v1/devices/pair.
type PairDeviceRequest struct {
	Code         string   `json:"code"`
	DeviceName   string   `json:"device_name"`
	Platform     string   `json:"platform"`
	AppVersion   string   `json:"app_version"`
	Capabilities []string `json:"capabilities"`
}

// PairDeviceResponse is returned by POST /api/v1/devices/pair.
type PairDeviceResponse struct {
	Device              protocol.DeviceSummary `json:"device"`
	DeviceToken         string                 `json:"device_token"`
	OfflineUnlockSecret string                 `json:"offline_unlock_secret"`
	PolicyBundle        protocol.PolicyBundle  `json:"policy_bundle"`
}

// Service implements single-use pairing code creation, atomic device provisioning, and fleet read models.
type Service struct {
	cfg   config.Config
	store store.Store
	clock func() time.Time
}

// NewService constructs a pairing.Service.
func NewService(cfg config.Config, st store.Store, clock func() time.Time) *Service {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		cfg:   cfg,
		store: st,
		clock: clock,
	}
}

// GeneratePairingCode generates a bias-free YUE-XXXX-XX pairing code using crypto/rand.
func GeneratePairingCode() (string, error) {
	maxVal := big.NewInt(int64(len(pairingAlphabet)))
	buf := make([]byte, 6)
	for i := range buf {
		n, err := rand.Int(rand.Reader, maxVal)
		if err != nil {
			return "", fmt.Errorf("crypto/rand pairing code: %w", err)
		}
		buf[i] = pairingAlphabet[n.Int64()]
	}
	return fmt.Sprintf("YUE-%s-%s", string(buf[0:4]), string(buf[4:6])), nil
}

// BuildQRURI constructs yueguard://pair?code=<CODE>&server=<URL_ENCODED_BASE>.
func BuildQRURI(code, serverBaseURL string) string {
	if serverBaseURL == "" {
		return "yueguard://pair?code=" + url.QueryEscape(code)
	}
	return "yueguard://pair?code=" + url.QueryEscape(code) + "&server=" + url.QueryEscape(serverBaseURL)
}

// CreatePairingToken generates and stores a single-use TTL pairing token for groupID.
func (s *Service) CreatePairingToken(ctx context.Context, groupID, createdBy string, ttlSec *int, label, serverBaseURL string) (*PairingTokenResponse, error) {
	ttl := s.cfg.PairingTTLSec
	if ttlSec != nil {
		if *ttlSec < 1 || *ttlSec > 86400 {
			return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "ttl_sec must be between 1 and 86400")
		}
		ttl = *ttlSec
	}
	label = strings.TrimSpace(label)
	if utf8.RuneCountInString(label) > 100 {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "label exceeds 100 characters")
	}

	now := s.clock().UTC()
	expiresAt := now.Add(time.Duration(ttl) * time.Second)

	for attempt := 0; attempt < 5; attempt++ {
		code, err := GeneratePairingCode()
		if err != nil {
			return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to generate pairing code")
		}
		tok := store.PairingToken{
			ID:        "ptk_" + uuid.NewString(),
			GroupID:   groupID,
			Code:      code,
			Label:     label,
			CreatedBy: createdBy,
			ExpiresAt: expiresAt,
			CreatedAt: now,
		}
		err = s.store.CreatePairingToken(ctx, tok)
		if err == nil {
			return &PairingTokenResponse{
				ID:        tok.ID,
				Code:      tok.Code,
				QRURI:     BuildQRURI(tok.Code, serverBaseURL),
				Label:     tok.Label,
				ExpiresAt: tok.ExpiresAt,
			}, nil
		}
		if errors.Is(err, store.ErrConflict) {
			continue
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to store pairing token")
	}
	return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to allocate unique pairing code")
}

// RedeemPairingCode atomically redeems a single-use pairing code and provisions device credentials.
func (s *Service) RedeemPairingCode(ctx context.Context, req PairDeviceRequest) (*PairDeviceResponse, error) {
	code := strings.ToUpper(strings.TrimSpace(req.Code))
	if code == "" {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "code is required")
	}
	deviceName := strings.TrimSpace(req.DeviceName)
	if deviceName == "" || utf8.RuneCountInString(deviceName) > 120 {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "device_name must be 1..120 characters")
	}
	platform := strings.ToLower(strings.TrimSpace(req.Platform))
	if _, ok := allowedPlatforms[platform]; !ok {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "platform must be one of android, linux, web, ios, sim")
	}
	appVersion := strings.TrimSpace(req.AppVersion)
	if appVersion == "" {
		appVersion = "1.0.0"
	}
	if len(appVersion) > 32 {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "app_version exceeds 32 characters")
	}
	caps := req.Capabilities
	if caps == nil {
		caps = []string{}
	}

	rawDeviceToken, err := auth.GenerateOpaqueToken("ygd_", 32)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to generate device token")
	}
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to generate offline unlock secret")
	}
	offlineSecret := hex.EncodeToString(secretBytes)

	dev, bundle, err := s.store.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code:                code,
		DeviceID:            "dev_" + uuid.NewString(),
		DeviceName:          deviceName,
		Platform:            platform,
		AppVersion:          appVersion,
		Capabilities:        caps,
		DeviceTokenHash:     auth.HashTokenSHA256(rawDeviceToken),
		OfflineUnlockSecret: offlineSecret,
		Now:                 s.clock().UTC(),
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return nil, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "pairing code not found")
		case errors.Is(err, store.ErrPairingCodeUsed):
			return nil, protocol.NewAPIError(http.StatusConflict, "PAIRING_CODE_USED", "pairing code has already been used")
		case errors.Is(err, store.ErrPairingCodeExpired):
			return nil, protocol.NewAPIError(http.StatusGone, "PAIRING_CODE_EXPIRED", "pairing code has expired")
		default:
			return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to redeem pairing code")
		}
	}

	return &PairDeviceResponse{
		Device:              ToDeviceSummary(*dev),
		DeviceToken:         rawDeviceToken,
		OfflineUnlockSecret: offlineSecret,
		PolicyBundle:        bundle,
	}, nil
}

// ListGroupDevices lists all devices belonging to groupID as DeviceSummary items.
func (s *Service) ListGroupDevices(ctx context.Context, groupID string) ([]protocol.DeviceSummary, error) {
	rows, err := s.store.ListGroupDevices(ctx, groupID)
	if err != nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list group devices")
	}
	out := make([]protocol.DeviceSummary, 0, len(rows))
	for _, r := range rows {
		out = append(out, ToDeviceSummary(r))
	}
	return out, nil
}

// GetDeviceDetail returns full DeviceDetail (never exposing token hash or offline unlock secret).
func (s *Service) GetDeviceDetail(ctx context.Context, deviceID string) (*protocol.DeviceDetail, error) {
	dwp, err := s.store.GetDeviceDetail(ctx, deviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
		}
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load device detail")
	}
	detail := ToDeviceDetail(*dwp)
	return &detail, nil
}

// ToDeviceSummary converts store.DeviceWithPresence into protocol.DeviceSummary.
func ToDeviceSummary(d store.DeviceWithPresence) protocol.DeviceSummary {
	caps := d.Capabilities
	if caps == nil {
		caps = []string{}
	}
	perms := d.Permissions
	return protocol.DeviceSummary{
		ID:            d.ID,
		GroupID:       d.GroupID,
		Name:          d.Name,
		DeviceName:    d.Name,
		Platform:      d.Platform,
		AppVersion:    d.AppVersion,
		PresenceState: d.Presence.PresenceState,
		PolicyVersion: d.PolicyVersion,
		Capabilities:  caps,
		Permissions:   &perms,
		LastSeenAt:    d.Presence.LastSeenAt,
		StandbySince:  d.Presence.StandbySince,
		ResumeAt:      d.Presence.PausedUntil,
		CreatedAt:     d.CreatedAt,
	}
}

// ToDeviceDetail converts store.DeviceWithPresence into protocol.DeviceDetail.
func ToDeviceDetail(d store.DeviceWithPresence) protocol.DeviceDetail {
	return protocol.DeviceDetail{
		DeviceSummary:     ToDeviceSummary(d),
		TimezoneOffsetMin: d.TimezoneOffsetMin,
		ActiveConnID:      d.Presence.ActiveConnID,
		LastStateChangeAt: d.Presence.LastStateChangeAt,
		LastExitInfo:      d.Presence.LastExitInfo,
		PolicyHash:        d.PolicyHash,
		LastSyncedVersion: d.LastSyncedVersion,
		LastSyncedAt:      d.LastSyncedAt,
		InterruptionCount: d.InterruptionCount,
		RevokedAt:         d.RevokedAt,
	}
}
