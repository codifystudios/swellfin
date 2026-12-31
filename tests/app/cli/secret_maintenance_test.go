package cli_test

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestSecretMaintenanceCLIValidation(t *testing.T) {
	base := []string{
		"rewrap",
		"--from-provider", "local",
		"--from-key-id", "test-key",
		"--from-version", "1",
	}

	withArgs := func(args ...string) []string {
		result := append([]string{}, base...)

		return append(result, args...)
	}

	tests := []struct {
		name     string
		args     []string
		expected string
	}{
		{
			name: "invalid status workspace",
			args: []string{
				"keyring",
				"status",
				"--workspace",
				"invalid",
			},
			expected: "invalid workspace ID",
		},
		{
			name:     "missing source flags",
			args:     []string{"rewrap"},
			expected: "from-provider",
		},
		{
			name:     "missing explicit scope",
			args:     withArgs(),
			expected: "select --workspace or --all-workspaces",
		},
		{
			name: "conflicting scopes",
			args: withArgs(
				"--workspace",
				uuid.New().String(),
				"--all-workspaces",
			),
			expected: "mutually exclusive",
		},
		{
			name: "invalid workspace",
			args: withArgs(
				"--workspace",
				uuid.Nil.String(),
			),
			expected: "invalid workspace ID",
		},
		{
			name: "invalid limit",
			args: withArgs(
				"--all-workspaces",
				"--limit",
				"0",
			),
			expected: "batch limit",
		},
		{
			name: "oversized batch",
			args: withArgs(
				"--all-workspaces",
				"--limit",
				"1001",
			),
			expected: "batch limit",
		},
		{
			name: "invalid timeout",
			args: withArgs(
				"--all-workspaces",
				"--timeout",
				"0s",
			),
			expected: "timeout must be positive",
		},
		{
			name: "invalid source key version",
			args: []string{
				"rewrap",
				"--from-provider", "local",
				"--from-key-id", "test-key",
				"--from-version", "0",
				"--all-workspaces",
			},
			expected: "invalid secret input",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := executeSecretsCommand(
				tt.args...,
			)

			if err == nil ||
				!strings.Contains(
					err.Error(),
					tt.expected,
				) {
				t.Fatalf(
					"expected %q, got %v",
					tt.expected,
					err,
				)
			}
		})
	}
}
