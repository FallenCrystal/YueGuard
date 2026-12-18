package store

import (
	"errors"
	"strings"
)

var (
	ErrNotFound              = errors.New("not found")
	ErrConflict              = errors.New("conflict")
	ErrPolicyVersionConflict = errors.New("policy version conflict")
	ErrPairingCodeUsed       = errors.New("pairing code already used")
	ErrPairingCodeExpired    = errors.New("pairing code expired")
	ErrRefreshTokenRevoked   = errors.New("refresh token revoked")
	ErrRefreshTokenExpired   = errors.New("refresh token expired")
)

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY constraint failed")
}
