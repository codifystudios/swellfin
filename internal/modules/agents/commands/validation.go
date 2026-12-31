package commands

import (
	"github.com/codify-studios/swellfin/internal/modules/agents/access"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

// Normalize checks the input and fills in the default TTL and attempts.
func (input EnqueueCommandInput) Normalize() (EnqueueCommandInput, error) {
	switch input.Kind {
	case protocol.CommandNoop:
		// Supported command.

	default:
		return EnqueueCommandInput{}, access.ErrInvalidInput
	}

	if input.TTL == 0 {
		input.TTL = DefaultCommandTTL
	}

	if input.TTL < MinCommandTTL ||
		input.TTL > MaxCommandTTL {
		return EnqueueCommandInput{}, access.ErrInvalidInput
	}

	if input.MaxAttempts == 0 {
		input.MaxAttempts = DefaultCommandMaxAttempts
	}

	if input.MaxAttempts < 1 ||
		input.MaxAttempts > MaxCommandAttempts {
		return EnqueueCommandInput{}, access.ErrInvalidInput
	}

	return input, nil
}
