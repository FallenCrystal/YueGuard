package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	jwtIssuer    = "yueguard"
	jwtTokenType = "access"
)

// AccessClaims holds the signed claims of a Guardian/Admin JWT access token.
type AccessClaims struct {
	Email   string `json:"email"`
	GroupID string `json:"group_id"`
	Role    string `json:"role"` // "OWNER" | "GUARDIAN"
	IsAdmin bool   `json:"is_admin"`
	Type    string `json:"typ"` // "access"
	jwt.RegisteredClaims
}

// MintAccessToken creates a signed HS256 JWT access token.
func MintAccessToken(secret string, userID, email, groupID, role string, isAdmin bool, now time.Time, ttl time.Duration) (string, error) {
	nowUTC := now.UTC()
	claims := AccessClaims{
		Email:   email,
		GroupID: groupID,
		Role:    role,
		IsAdmin: isAdmin,
		Type:    jwtTokenType,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Subject:   userID,
			ID:        uuid.NewString(),
			IssuedAt:  jwt.NewNumericDate(nowUTC),
			ExpiresAt: jwt.NewNumericDate(nowUTC.Add(ttl)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString([]byte(secret))
}

// ParseAccessToken validates an HS256 JWT strictly checking algorithm, claims, and RFC 4648 §3.5 canonical base64url encoding.
func ParseAccessToken(secret, tokenStr string, now time.Time) (*AccessClaims, error) {
	if tokenStr == "" {
		return nil, errors.New("empty token")
	}
	claims := &AccessClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithTimeFunc(func() time.Time { return now.UTC() }),
		jwt.WithIssuer(jwtIssuer),
		jwt.WithStrictDecoding(),
	)
	tok, err := parser.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, fmt.Errorf("unexpected signing method %q", t.Method.Alg())
		}
		return []byte(secret), nil
	})
	if err != nil || !tok.Valid {
		return nil, errors.New("invalid or expired access token")
	}
	if claims.Type != jwtTokenType || claims.Subject == "" {
		return nil, errors.New("invalid token claims")
	}
	return claims, nil
}
