package commands_test

import (
	"errors"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/modules/agents/access"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

func TestNormalizeCommandInput(t *testing.T) {
	tests := []struct {
		name  string
		input commands.EnqueueCommandInput
		want  commands.EnqueueCommandInput
	}{
		{
			name: "defaults",
			input: commands.EnqueueCommandInput{
				Kind: protocol.CommandNoop,
			},
			want: commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         commands.DefaultCommandTTL,
				MaxAttempts: commands.DefaultCommandMaxAttempts,
			},
		},
		{
			name: "minimum bounds",
			input: commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         commands.MinCommandTTL,
				MaxAttempts: 1,
			},
			want: commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         commands.MinCommandTTL,
				MaxAttempts: 1,
			},
		},
		{
			name: "maximum bounds",
			input: commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         commands.MaxCommandTTL,
				MaxAttempts: commands.MaxCommandAttempts,
			},
			want: commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         commands.MaxCommandTTL,
				MaxAttempts: commands.MaxCommandAttempts,
			},
		},
		{
			name: "custom TTL",
			input: commands.EnqueueCommandInput{
				Kind: protocol.CommandNoop,
				TTL:  2 * time.Minute,
			},
			want: commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         2 * time.Minute,
				MaxAttempts: commands.DefaultCommandMaxAttempts,
			},
		},
		{
			name: "custom attempt budget",
			input: commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				MaxAttempts: 2,
			},
			want: commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         commands.DefaultCommandTTL,
				MaxAttempts: 2,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := test.input.Normalize()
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
		input commands.EnqueueCommandInput
	}{
		{
			name:  "missing command kind",
			input: commands.EnqueueCommandInput{},
		},
		{
			name: "unsupported command kind",
			input: commands.EnqueueCommandInput{
				Kind: protocol.CommandKind("unknown"),
			},
		},
		{
			name: "arbitrary shell command",
			input: commands.EnqueueCommandInput{
				Kind: protocol.CommandKind("shell"),
			},
		},
		{
			name: "incorrect command kind case",
			input: commands.EnqueueCommandInput{
				Kind: protocol.CommandKind("NOOP"),
			},
		},
		{
			name: "negative TTL",
			input: commands.EnqueueCommandInput{
				Kind: protocol.CommandNoop,
				TTL:  -time.Second,
			},
		},
		{
			name: "TTL below minimum",
			input: commands.EnqueueCommandInput{
				Kind: protocol.CommandNoop,
				TTL:  commands.MinCommandTTL - time.Nanosecond,
			},
		},
		{
			name: "TTL above maximum",
			input: commands.EnqueueCommandInput{
				Kind: protocol.CommandNoop,
				TTL:  commands.MaxCommandTTL + time.Nanosecond,
			},
		},
		{
			name: "negative attempt budget",
			input: commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				MaxAttempts: -1,
			},
		},
		{
			name: "attempt budget above maximum",
			input: commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				MaxAttempts: commands.MaxCommandAttempts + 1,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := test.input.Normalize()

			if !errors.Is(err, access.ErrInvalidInput) {
				t.Fatalf(
					"expected invalid input error, got %v",
					err,
				)
			}

			if got != (commands.EnqueueCommandInput{}) {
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
		state    commands.CommandState
		terminal bool
	}{
		{commands.CommandQueued, false},
		{commands.CommandLeased, false},
		{commands.CommandSucceeded, true},
		{commands.CommandFailed, true},
		{commands.CommandExpired, true},
		{commands.CommandCanceled, true},
		{commands.CommandState(""), false},
		{commands.CommandState("unknown"), false},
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
