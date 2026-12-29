package security

import (
	"crypto/sha256"
	"errors"
)

const (
	EnrollmentTokenPrefix = "sfae_v1_"
	EnrollmentTokenBytes  = tokenBytes
)

var ErrInvalidEnrollmentToken = errors.New(
	"invalid enrollment token",
)

// EnrollmentToken contains a bootstrap secret.
type EnrollmentToken = Token

// GenerateEnrollmentToken generates a random bootstrap token
// and its SHA-256 digest.
func GenerateEnrollmentToken() (
	EnrollmentToken,
	[sha256.Size]byte,
) {
	return generateToken(EnrollmentTokenPrefix)
}

// HashEnrollmentToken validates the canonical token format
// and computes its SHA-256 digest.
func HashEnrollmentToken(
	value string,
) ([sha256.Size]byte, error) {
	digest, ok := hashToken(EnrollmentTokenPrefix, value)
	if !ok {
		return digest, ErrInvalidEnrollmentToken
	}

	return digest, nil
}
