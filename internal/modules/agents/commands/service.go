// Package commands queues, delivers and finishes the commands of agents.
package commands

import "github.com/codify-studios/swellfin/internal/modules/agents/internal/access"

// Service handles the command queue of enrolled agents.
type Service struct {
	guard *access.Guard
}

// NewService returns a command service that shares the guard of its module.
func NewService(guard *access.Guard) *Service {
	return &Service{guard: guard}
}

// g keeps a nil service answering with ErrUnavailable instead of panicking.
func (s *Service) g() *access.Guard {
	if s == nil {
		return nil
	}

	return s.guard
}
