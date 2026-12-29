package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"strings"
)

const (
	tokenBytes    = 32
	redactedToken = "[REDACTED]"
)

// Token is a bearer secret.
//
// Its normal string and logging representations never expose the value.
type Token struct {
	value string
}

func (t Token) String() string { return redactedToken }

// GoString keeps the value out of %#v.
func (t Token) GoString() string { return redactedToken }

// LogValue keeps the value out of structured logs.
func (t Token) LogValue() slog.Value { return slog.StringValue(redactedToken) }

// Reveal returns the plaintext token for its authorized, one-time delivery.
func (t Token) Reveal() string { return t.value }

// generateToken returns 32 random bytes behind the prefix and their digest.
func generateToken(prefix string) (Token, [sha256.Size]byte) {
	var random [tokenBytes]byte
	defer clear(random[:])

	rand.Read(random[:])

	value := prefix + base64.RawURLEncoding.EncodeToString(random[:])

	return Token{value: value}, sha256.Sum256([]byte(value))
}

// hashToken accepts only the canonical form that generateToken produces.
func hashToken(prefix, value string) (digest [sha256.Size]byte, ok bool) {
	encoded, found := strings.CutPrefix(value, prefix)
	if !found || len(encoded) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return digest, false
	}

	var decoded [tokenBytes]byte
	defer clear(decoded[:])

	n, err := base64.RawURLEncoding.Strict().Decode(decoded[:], []byte(encoded))
	if err != nil || n != tokenBytes || base64.RawURLEncoding.EncodeToString(decoded[:]) != encoded {
		return digest, false
	}

	return sha256.Sum256([]byte(value)), true
}
