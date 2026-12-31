package secrets_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

func TestValidateScope(t *testing.T) {
	workspaceID := uuid.New()
	projectID := uuid.New()
	environmentID := uuid.New()

	tests := []struct {
		name  string
		scope secrets.Scope
		valid bool
	}{
		{
			name: "workspace scope",
			scope: secrets.Scope{
				WorkspaceID: workspaceID,
			},
			valid: true,
		},
		{
			name: "project scope",
			scope: secrets.Scope{
				WorkspaceID: workspaceID,
				ProjectID:   projectID,
			},
			valid: true,
		},
		{
			name: "environment scope",
			scope: secrets.Scope{
				WorkspaceID:   workspaceID,
				ProjectID:     projectID,
				EnvironmentID: environmentID,
			},
			valid: true,
		},
		{
			name:  "empty scope",
			scope: secrets.Scope{},
		},
		{
			name: "missing workspace for project",
			scope: secrets.Scope{
				ProjectID: projectID,
			},
		},
		{
			name: "missing workspace for environment",
			scope: secrets.Scope{
				ProjectID:     projectID,
				EnvironmentID: environmentID,
			},
		},
		{
			name: "missing project for environment",
			scope: secrets.Scope{
				WorkspaceID:   workspaceID,
				EnvironmentID: environmentID,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.scope.Validate()

			if tt.valid {
				if err != nil {
					t.Fatal(err)
				}

				return
			}

			if !errors.Is(err, secrets.ErrInvalidInput) {
				t.Fatalf(
					"expected invalid input, got %v",
					err,
				)
			}
		})
	}
}

func TestScopeType(t *testing.T) {
	workspace := secrets.Scope{
		WorkspaceID: uuid.New(),
	}

	if workspace.Type() != secrets.ScopeWorkspace {
		t.Fatal("expected workspace scope")
	}

	project := secrets.Scope{
		WorkspaceID: uuid.New(),
		ProjectID:   uuid.New(),
	}

	if project.Type() != secrets.ScopeProject {
		t.Fatal("expected project scope")
	}

	environment := secrets.Scope{
		WorkspaceID:   uuid.New(),
		ProjectID:     uuid.New(),
		EnvironmentID: uuid.New(),
	}

	if environment.Type() != secrets.ScopeEnvironment {
		t.Fatal("expected environment scope")
	}
}

func TestValidateSecretName(t *testing.T) {
	tests := []struct {
		name  string
		value string
		valid bool
	}{
		{
			name:  "database password",
			value: "DATABASE_PASSWORD",
			valid: true,
		},
		{
			name:  "leading underscore",
			value: "_TOKEN",
			valid: true,
		},
		{
			name:  "numeric suffix",
			value: "API_KEY_2",
			valid: true,
		},
		{
			name: "maximum length",
			value: strings.Repeat(
				"A",
				secrets.MaxSecretNameBytes,
			),
			valid: true,
		},
		{
			name:  "empty name",
			value: "",
		},
		{
			name:  "lowercase name",
			value: "database_password",
		},
		{
			name:  "leading digit",
			value: "1TOKEN",
		},
		{
			name:  "hyphen",
			value: "API-TOKEN",
		},
		{
			name:  "whitespace",
			value: "API TOKEN",
		},
		{
			name:  "leading whitespace",
			value: " API_TOKEN",
		},
		{
			name:  "trailing newline",
			value: "API_TOKEN\n",
		},
		{
			name:  "unicode",
			value: "ÜBER",
		},
		{
			name:  "null byte",
			value: "API\x00TOKEN",
		},
		{
			name: "too long",
			value: strings.Repeat(
				"A",
				secrets.MaxSecretNameBytes+1,
			),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := secrets.ValidateName(tt.value)

			if tt.valid {
				if err != nil {
					t.Fatal(err)
				}

				return
			}

			if !errors.Is(err, secrets.ErrInvalidInput) {
				t.Fatalf(
					"expected invalid input, got %v",
					err,
				)
			}
		})
	}
}

func TestValidateSecretValue(t *testing.T) {
	tests := []struct {
		name  string
		value []byte
		valid bool
	}{
		{
			name:  "missing value",
			value: nil,
		},
		{
			name:  "explicit empty value",
			value: []byte{},
			valid: true,
		},
		{
			name:  "normal value",
			value: []byte("example-value"),
			valid: true,
		},
		{
			name:  "multiline value",
			value: []byte("line one\nline two\n"),
			valid: true,
		},
		{
			name:  "whitespace preserved",
			value: []byte("  example-value  "),
			valid: true,
		},
		{
			name:  "binary value",
			value: []byte{0x00, 0xff, 0x01},
			valid: true,
		},
		{
			name: "maximum size",
			value: make(
				[]byte,
				encryption.MaxSecretBytes,
			),
			valid: true,
		},
		{
			name: "oversized value",
			value: make(
				[]byte,
				encryption.MaxSecretBytes+1,
			),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := secrets.ValidateValue(tt.value)

			if tt.valid {
				if err != nil {
					t.Fatal(err)
				}

				return
			}

			if !errors.Is(err, secrets.ErrInvalidInput) {
				t.Fatalf(
					"expected invalid input, got %v",
					err,
				)
			}
		})
	}
}

func TestValidateSecretInputs(t *testing.T) {
	err := secrets.CreateInput{
		Name:  "API_TOKEN",
		Value: []byte("example-value"),
	}.Validate()
	if err != nil {
		t.Fatal(err)
	}

	err = secrets.CreateInput{
		Name:  "API_TOKEN",
		Value: nil,
	}.Validate()
	if !errors.Is(err, secrets.ErrInvalidInput) {
		t.Fatal("missing value must be rejected")
	}

	err = secrets.CreateInput{
		Name:  "invalid-name",
		Value: []byte("example-value"),
	}.Validate()
	if !errors.Is(err, secrets.ErrInvalidInput) {
		t.Fatal("invalid name must be rejected")
	}

	err = secrets.UpdateValueInput{
		Value: []byte{},
	}.Validate()
	if err != nil {
		t.Fatal(err)
	}

	err = secrets.UpdateValueInput{
		Value: nil,
	}.Validate()
	if !errors.Is(err, secrets.ErrInvalidInput) {
		t.Fatal("missing update value must be rejected")
	}
}

func TestSanitizeSecretErrors(t *testing.T) {
	if secrets.SanitizeError(nil) != nil {
		t.Fatal("nil error must remain nil")
	}

	knownErrors := []error{
		secrets.ErrInvalidInput,
		secrets.ErrNotFound,
		secrets.ErrConflict,
		secrets.ErrEncryptionUnavailable,
		secrets.ErrInternal,
		workspaces.ErrAccessDenied,
		context.Canceled,
		context.DeadlineExceeded,
	}

	for _, expected := range knownErrors {
		t.Run(expected.Error(), func(t *testing.T) {
			wrapped := fmt.Errorf(
				"private diagnostic information: %w",
				expected,
			)

			actual := secrets.SanitizeError(wrapped)

			if actual != expected {
				t.Fatalf(
					"expected %v, got %v",
					expected,
					actual,
				)
			}
		})
	}

	t.Run("unknown error is sanitized", func(t *testing.T) {
		actual := secrets.SanitizeError(
			errors.New("private provider response"),
		)

		if actual != secrets.ErrInternal {
			t.Fatal("unknown error must be sanitized")
		}
	})
}
