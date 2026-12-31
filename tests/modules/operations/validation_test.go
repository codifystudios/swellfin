package operations_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/operations"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
)

func TestValidateCreateInput(t *testing.T) {
	workspaceID := uuid.New()

	tests := []struct {
		name        string
		workspaceID uuid.UUID
		kind        operations.Kind
		key         string
		valid       bool
	}{
		{
			name:        "valid operation",
			workspaceID: workspaceID,
			kind:        operations.KindNoop,
			key:         "request-123",
			valid:       true,
		},
		{
			name:        "maximum key length",
			workspaceID: workspaceID,
			kind:        operations.KindNoop,
			key:         strings.Repeat("a", 128),
			valid:       true,
		},
		{
			name:        "structured key",
			workspaceID: workspaceID,
			kind:        operations.KindNoop,
			key:         "request:main-1_2.3",
			valid:       true,
		},
		{
			name: "missing workspace",
			kind: operations.KindNoop,
			key:  "request-123",
		},
		{
			name:        "unsupported operation",
			workspaceID: workspaceID,
			kind:        operations.Kind("unknown"),
			key:         "request-123",
		},
		{
			name:        "empty operation kind",
			workspaceID: workspaceID,
			key:         "request-123",
		},
		{
			name:        "empty key",
			workspaceID: workspaceID,
			kind:        operations.KindNoop,
		},
		{
			name:        "oversized key",
			workspaceID: workspaceID,
			kind:        operations.KindNoop,
			key:         strings.Repeat("a", 129),
		},
		{
			name:        "whitespace in key",
			workspaceID: workspaceID,
			kind:        operations.KindNoop,
			key:         "request 123",
		},
		{
			name:        "newline in key",
			workspaceID: workspaceID,
			kind:        operations.KindNoop,
			key:         "request-123\n",
		},
		{
			name:        "unicode in key",
			workspaceID: workspaceID,
			kind:        operations.KindNoop,
			key:         "request-ä",
		},
		{
			name:        "null byte in key",
			workspaceID: workspaceID,
			kind:        operations.KindNoop,
			key:         "request\x00123",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy, err := operations.CreateInput{
				Kind:           test.kind,
				IdempotencyKey: test.key,
			}.Validate(test.workspaceID)

			if !test.valid {
				if !errors.Is(err, operations.ErrInvalidInput) {
					t.Fatalf(
						"expected invalid input, got %v",
						err,
					)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if policy.MaxAttempts != jobs.OperationMaxAttempts {
				t.Fatalf(
					"unexpected maximum attempts: %d",
					policy.MaxAttempts,
				)
			}

			if policy.Timeout != 30*time.Second {
				t.Fatalf(
					"unexpected timeout: %s",
					policy.Timeout,
				)
			}
		})
	}
}

func TestStatusIsTerminal(t *testing.T) {
	tests := []struct {
		status   operations.Status
		terminal bool
	}{
		{operations.StatusQueued, false},
		{operations.StatusRunning, false},
		{operations.StatusRetrying, false},
		{operations.StatusCancelRequested, false},
		{operations.StatusSucceeded, true},
		{operations.StatusFailed, true},
		{operations.StatusCanceled, true},
		{operations.Status("unknown"), false},
	}

	for _, test := range tests {
		t.Run(string(test.status), func(t *testing.T) {
			if actual := test.status.IsTerminal(); actual != test.terminal {
				t.Fatalf(
					"expected terminal=%t, got %t",
					test.terminal,
					actual,
				)
			}
		})
	}
}
