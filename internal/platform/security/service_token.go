package security

import "crypto/sha256"

// ServiceTokenPrefix marks the tokens services send to the API.
const ServiceTokenPrefix = "sfst_v1_"

// GenerateServiceToken generates a random service token and its SHA-256 digest.
func GenerateServiceToken() (Token, [sha256.Size]byte) {
	return generateToken(ServiceTokenPrefix)
}

// HashServiceToken returns the digest of a well-formed service token.
func HashServiceToken(value string) ([sha256.Size]byte, bool) {
	return hashToken(ServiceTokenPrefix, value)
}
