package commands

import (
	"errors"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

func TestNormalizeCommandInput(t *testing.T) {
	tests := []struct {
		name  string
		input EnqueueCommandInput
		want  EnqueueCommandInput
	}{
		{
			name: "defaults",
			input: EnqueueCommandInput{
				Kind: protocol.CommandNoop,
			},
			want: EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         DefaultCommandTTL,
				MaxAttempts: DefaultCommandMaxAttempts,
			},
		},
		{
			name: "minimum bounds",
			input: EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         MinCommandTTL,
				MaxAttempts: 1,
			},
			want: EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         MinCommandTTL,
				MaxAttempts: 1,
			},
		},
		{
			name: "maximum bounds",
			input: EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         MaxCommandTTL,
				MaxAttempts: MaxCommandAttempts,
			},
			want: EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         MaxCommandTTL,
				MaxAttempts: MaxCommandAttempts,
			},
		},
		{
			name: "custom TTL",
			input: EnqueueCommandInput{
				Kind: protocol.CommandNoop,
				TTL:  2 * time.Minute,
			},
			want: EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         2 * time.Minute,
				MaxAttempts: DefaultCommandMaxAttempts,
			},
		},
		{
			name: "custom attempt budget",
			input: EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				MaxAttempts: 2,
			},
			want: EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         DefaultCommandTTL,
				MaxAttempts: 2,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := normalizeCommandInput(test.input)
			if err != nil {
				t.Fatal(err)
			}

			if got != test.want {
				t.Fatalf(
					"unexpected normalized input: got %+v, want %+v",
					got,
					test.want,
				)
			}
		})
	}
}

func TestNormalizeCommandInputRejection(t *testing.T) {
	tests := []struct {
		name  string
		input EnqueueCommandInput
	}{
		{
			name:  "missing command kind",
			input: EnqueueCommandInput{},
		},
		{
			name: "unsupported command kind",
			input: EnqueueCommandInput{
				Kind: protocol.CommandKind("unknown"),
			},
		},
		{
			name: "arbitrary shell command",
			input: EnqueueCommandInput{
				Kind: protocol.CommandKind("shell"),
			},
		},
		{
			name: "incorrect command kind case",
			input: EnqueueCommandInput{
				Kind: protocol.CommandKind("NOOP"),
			},
		},
		{
			name: "negative TTL",
			input: EnqueueCommandInput{
				Kind: protocol.CommandNoop,
				TTL:  -time.Second,
			},
		},
		{
			name: "TTL below minimum",
			input: EnqueueCommandInput{
				Kind: protocol.CommandNoop,
				TTL:  MinCommandTTL - time.Nanosecond,
			},
		},
		{
			name: "TTL above maximum",
			input: EnqueueCommandInput{
				Kind: protocol.CommandNoop,
				TTL:  MaxCommandTTL + time.Nanosecond,
			},
		},
		{
			name: "negative attempt budget",
			input: EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				MaxAttempts: -1,
			},
		},
		{
			name: "attempt budget above maximum",
			input: EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				MaxAttempts: MaxCommandAttempts + 1,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := normalizeCommandInput(test.input)

			if !errors.Is(err, access.ErrInvalidInput) {
				t.Fatalf(
					"expected invalid input error, got %v",
					err,
				)
			}

			if got != (EnqueueCommandInput{}) {
				t.Fatalf(
					"expected empty normalized input, got %+v",
					got,
				)
			}
		})
	}
}

func TestCommandStateIsTerminal(t *testing.T) {
	tests := []struct {
		state    CommandState
		terminal bool
	}{
		{CommandQueued, false},
		{CommandLeased, false},
		{CommandSucceeded, true},
		{CommandFailed, true},
		{CommandExpired, true},
		{CommandCanceled, true},
		{CommandState(""), false},
		{CommandState("unknown"), false},
	}

	for _, test := range tests {
		t.Run(string(test.state), func(t *testing.T) {
			if got := test.state.IsTerminal(); got != test.terminal {
				t.Fatalf(
					"unexpected terminal state for %q: got %t, want %t",
					test.state,
					got,
					test.terminal,
				)
			}
		})
	}
}
