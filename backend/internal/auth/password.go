package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argon2Time    uint32 = 2
	argon2Threads uint8  = 1
	argon2KeyLen  uint32 = 32
	argon2SaltLen        = 16
)

// HashSecret hashes a password or PIN with Argon2id into canonical PHC format:
// $argon2id$v=19$m=<memKB>,t=2,p=1$<raw-std-b64-salt>$<raw-std-b64-hash>
func HashSecret(secret string, memoryKB uint32) (string, error) {
	if memoryKB < 4096 {
		memoryKB = 19456
	}
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(secret), salt, argon2Time, memoryKB, argon2Threads, argon2KeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memoryKB, argon2Time, argon2Threads, b64Salt, b64Hash), nil
}

// VerifySecret verifies plaintext against a PHC-formatted Argon2id hash in constant time.
// Malformed PHC strings safely return (false, nil).
func VerifySecret(secret, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, nil
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, nil
	}

	var (
		memory  uint32
		iters   uint32
		threads uint8
	)
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false, nil
		}
		v, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false, nil
		}
		switch pair[0] {
		case "m":
			memory = uint32(v)
		case "t":
			iters = uint32(v)
		case "p":
			if v == 0 || v > 255 {
				return false, nil
			}
			threads = uint8(v)
		default:
			return false, nil
		}
	}
	if memory == 0 || iters == 0 || threads == 0 {
		return false, nil
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, nil
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false, nil
	}

	derived := argon2.IDKey([]byte(secret), salt, iters, memory, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(derived, expected) == 1, nil
}

// HashTokenSHA256 computes lowercase hex(sha256(raw)) for refresh and device tokens at rest.
func HashTokenSHA256(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateOpaqueToken creates a prefixed cryptographically random URL-safe token.
func GenerateOpaqueToken(prefix string, numBytes int) (string, error) {
	if numBytes <= 0 {
		numBytes = 32
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(buf), nil
}
