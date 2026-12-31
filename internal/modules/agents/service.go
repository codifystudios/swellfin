package agents

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents/access"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

// Service manages the enrollment, identity and sessions of agents.
type Service struct {
	guard    *access.Guard
	commands *commands.Service
}

// Option changes how NewService builds a Service.
type Option func(*access.Guard)

// WithClock replaces time.Now as the clock of the service. A nil clock keeps it.
func WithClock(now func() time.Time) Option {
	return func(guard *access.Guard) {
		if now != nil {
			guard.Now = now
		}
	}
}

// NewService returns the service of the module on the given database and authority.
func NewService(
	store *database.Store,
	authority *agentpki.Authority,
	options ...Option,
) *Service {
	guard := access.NewGuard(store, authority)
	for _, option := range options {
		option(guard)
	}

	return &Service{
		guard:    guard,
		commands: commands.NewService(guard),
	}
}

// g keeps a nil service answering with ErrUnavailable instead of panicking.
func (s *Service) g() *access.Guard {
	if s == nil {
		return nil
	}

	return s.guard
}

func (s *Service) commandService() *commands.Service {
	if s == nil {
		return nil
	}

	return s.commands
}

func (s *Service) EnqueueCommand(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	agentID uuid.UUID,
	input commands.EnqueueCommandInput,
) (commands.CommandSummary, error) {
	return s.commandService().EnqueueCommand(
		ctx,
		userID,
		workspaceID,
		targetID,
		agentID,
		input,
	)
}

func (s *Service) Poll(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.PollRequest,
) (protocol.PollResponse, error) {
	return s.commandService().Poll(ctx, connection, request)
}

func (s *Service) SubmitCommandResult(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.CommandResultRequest,
) (protocol.CommandResultResponse, error) {
	return s.commandService().SubmitCommandResult(ctx, connection, request)
}
