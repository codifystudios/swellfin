package secrets_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

func TestDecodeValue(t *testing.T) {
	maximum := bytes.Repeat(
		[]byte{0xff},
		encryption.MaxSecretBytes,
	)

	oversized := make(
		[]byte,
		encryption.MaxSecretBytes+1,
	)

	tests := []struct {
		name     string
		encoded  string
		expected []byte
		valid    bool
	}{
		{
			name:     "explicit empty value",
			encoded:  "",
			expected: []byte{},
			valid:    true,
		},
		{
			name:     "plain text",
			encoded:  "YQ==",
			expected: []byte("a"),
			valid:    true,
		},
		{
			name: "binary value",
			encoded: base64.StdEncoding.EncodeToString(
				[]byte{0x00, 0xff, 0x01},
			),
			expected: []byte{0x00, 0xff, 0x01},
			valid:    true,
		},
		{
			name: "multiline value",
			encoded: base64.StdEncoding.EncodeToString(
				[]byte("line one\nline two\n"),
			),
			expected: []byte("line one\nline two\n"),
			valid:    true,
		},
		{
			name: "maximum size",
			encoded: base64.StdEncoding.EncodeToString(
				maximum,
			),
			expected: maximum,
			valid:    true,
		},
		{
			name: "oversized value",
			encoded: base64.StdEncoding.EncodeToString(
				oversized,
			),
		},
		{
			name:    "invalid encoding",
			encoded: "not base64",
		},
		{
			name:    "missing padding",
			encoded: "YQ",
		},
		{
			name:    "noncanonical padding bits",
			encoded: "YR==",
		},
		{
			name:    "encoded newline",
			encoded: "YQ==\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			value, err := secrets.DecodeValue(tt.encoded)
			defer clear(value)

			if tt.valid {
				if err != nil ||
					value == nil ||
					!bytes.Equal(
						value,
						tt.expected,
					) {
					t.Fatal("valid secret value rejected")
				}

				return
			}

			if !errors.Is(
				err,
				secrets.ErrInvalidInput,
			) || value != nil {
				t.Fatal("invalid secret value accepted")
			}
		})
	}
}
