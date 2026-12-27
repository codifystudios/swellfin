package agents

import (
	"github.com/codify-studios/swellfin/internal/agent/protocol"
)

func normalizeCommandInput(
	input EnqueueCommandInput,
) (EnqueueCommandInput, error) {
	switch input.Kind {
	case protocol.CommandNoop:
		// Supported command.

	default:
		return EnqueueCommandInput{}, ErrInvalidInput
	}

	if input.TTL == 0 {
		input.TTL = DefaultCommandTTL
	}

	if input.TTL < MinCommandTTL ||
		input.TTL > MaxCommandTTL {
		return EnqueueCommandInput{}, ErrInvalidInput
	}

	if input.MaxAttempts == 0 {
		input.MaxAttempts = DefaultCommandMaxAttempts
	}

	if input.MaxAttempts < 1 ||
		input.MaxAttempts > MaxCommandAttempts {
		return EnqueueCommandInput{}, ErrInvalidInput
	}

	return input, nil
}
