package protocol_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

type validatable interface {
	Validate() error
}

type validationCase struct {
	name    string
	message validatable
	wantErr error
}

func runValidationTests(
	t *testing.T,
	tests []validationCase,
) {
	t.Helper()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.message.Validate()

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf(
					"expected error %v, got %v",
					tt.wantErr,
					err,
				)
			}
		})
	}
}

func TestValidateEnrollment(t *testing.T) {
	versions := []protocol.Version{protocol.Version1}
	csr := []byte{1, 2, 3}

	runValidationTests(t, []validationCase{
		{
			name: "valid enrollment",
			message: protocol.EnrollmentRequest{
				SupportedVersions: versions,
				CSR:               csr,
			},
		},
		{
			name: "missing CSR",
			message: protocol.EnrollmentRequest{
				SupportedVersions: versions,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "maximum CSR size",
			message: protocol.EnrollmentRequest{
				SupportedVersions: versions,
				CSR:               make([]byte, protocol.MaxCSRBytes),
			},
		},
		{
			name: "oversized CSR",
			message: protocol.EnrollmentRequest{
				SupportedVersions: versions,
				CSR:               make([]byte, protocol.MaxCSRBytes+1),
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "unsupported protocol",
			message: protocol.EnrollmentRequest{
				SupportedVersions: []protocol.Version{65535},
				CSR:               csr,
			},
			wantErr: protocol.ErrUnsupportedVersion,
		},
		{
			name: "missing protocol versions",
			message: protocol.EnrollmentRequest{
				CSR: csr,
			},
			wantErr: protocol.ErrInvalidVersionOffer,
		},
	})
}

func TestValidateIdentity(t *testing.T) {
	agentID := uuid.New()
	workspaceID := uuid.New()
	targetID := uuid.New()

	runValidationTests(t, []validationCase{
		{
			name: "valid identity",
			message: protocol.Identity{
				AgentID:     agentID,
				WorkspaceID: workspaceID,
				TargetID:    targetID,
			},
		},
		{
			name: "missing agent",
			message: protocol.Identity{
				WorkspaceID: workspaceID,
				TargetID:    targetID,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "missing workspace",
			message: protocol.Identity{
				AgentID:  agentID,
				TargetID: targetID,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "missing target",
			message: protocol.Identity{
				AgentID:     agentID,
				WorkspaceID: workspaceID,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
	})
}

func TestValidateCredential(t *testing.T) {
	id := uuid.New()
	expiresAt := time.Now().Add(time.Hour)
	chain := [][]byte{{1, 2, 3}}

	runValidationTests(t, []validationCase{
		{
			name: "valid credential",
			message: protocol.Credential{
				ID:               id,
				CertificateChain: chain,
				ExpiresAt:        expiresAt,
			},
		},
		{
			name: "missing credential ID",
			message: protocol.Credential{
				CertificateChain: chain,
				ExpiresAt:        expiresAt,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "missing expiration",
			message: protocol.Credential{
				ID:               id,
				CertificateChain: chain,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "missing certificate chain",
			message: protocol.Credential{
				ID:        id,
				ExpiresAt: expiresAt,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "empty certificate",
			message: protocol.Credential{
				ID:               id,
				CertificateChain: [][]byte{nil},
				ExpiresAt:        expiresAt,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "oversized certificate",
			message: protocol.Credential{
				ID: id,
				CertificateChain: [][]byte{
					make([]byte, protocol.MaxCertificateBytes+1),
				},
				ExpiresAt: expiresAt,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "too many certificates",
			message: protocol.Credential{
				ID: id,
				CertificateChain: make(
					[][]byte,
					protocol.MaxCertificateChainLength+1,
				),
				ExpiresAt: expiresAt,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
	})
}

func TestValidateHello(t *testing.T) {
	versions := []protocol.Version{protocol.Version1}

	for _, version := range []string{
		"dev",
		"1.0.0",
		"v1.0.0-rc.1",
		"v1.0.0+build",
		strings.Repeat("a", protocol.MaxAgentVersionLength),
	} {
		t.Run("valid_"+version, func(t *testing.T) {
			request := protocol.HelloRequest{
				SupportedVersions: versions,
				AgentVersion:      version,
			}

			if err := request.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}

	for _, version := range []string{
		"",
		"invalid version",
		"version\n",
		"\x00version",
		"äöü",
		strings.Repeat("a", protocol.MaxAgentVersionLength+1),
	} {
		t.Run("invalid_"+version, func(t *testing.T) {
			request := protocol.HelloRequest{
				SupportedVersions: versions,
				AgentVersion:      version,
			}

			if !errors.Is(
				request.Validate(),
				protocol.ErrInvalidMessage,
			) {
				t.Fatal("expected invalid agent version")
			}
		})
	}
}

func TestValidateSession(t *testing.T) {
	session := protocol.SessionRef{
		Version:   protocol.Version1,
		SessionID: uuid.New(),
	}

	runValidationTests(t, []validationCase{
		{
			name:    "valid session",
			message: session,
		},
		{
			name: "unsupported version",
			message: protocol.SessionRef{
				Version:   65535,
				SessionID: uuid.New(),
			},
			wantErr: protocol.ErrUnsupportedVersion,
		},
		{
			name: "missing session ID",
			message: protocol.SessionRef{
				Version: protocol.Version1,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "valid heartbeat",
			message: protocol.HeartbeatRequest{
				Session: session,
			},
		},
		{
			name: "valid poll",
			message: protocol.PollRequest{
				Session: session,
			},
		},
	})
}

func TestValidateCommand(t *testing.T) {
	command := protocol.Command{
		ID:             uuid.New(),
		DeliveryID:     uuid.New(),
		Kind:           protocol.CommandNoop,
		LeaseExpiresAt: time.Now().Add(protocol.CommandLease),
	}

	unsupported := command
	unsupported.Kind = "shell"

	missingID := command
	missingID.ID = uuid.Nil

	missingDelivery := command
	missingDelivery.DeliveryID = uuid.Nil

	missingExpiration := command
	missingExpiration.LeaseExpiresAt = time.Time{}

	runValidationTests(t, []validationCase{
		{
			name:    "valid command",
			message: command,
		},
		{
			name:    "reject arbitrary shell command",
			message: unsupported,
			wantErr: protocol.ErrUnsupportedCommand,
		},
		{
			name:    "missing command ID",
			message: missingID,
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name:    "missing delivery ID",
			message: missingDelivery,
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name:    "missing expiration",
			message: missingExpiration,
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name:    "empty poll response",
			message: protocol.PollResponse{},
		},
		{
			name: "poll response with valid command",
			message: protocol.PollResponse{
				Command: &command,
			},
		},
		{
			name: "poll response with unsupported command",
			message: protocol.PollResponse{
				Command: &unsupported,
			},
			wantErr: protocol.ErrUnsupportedCommand,
		},
	})
}

func TestValidateCommandResult(t *testing.T) {
	base := protocol.CommandResultRequest{
		Session: protocol.SessionRef{
			Version:   protocol.Version1,
			SessionID: uuid.New(),
		},
		CommandID:  uuid.New(),
		DeliveryID: uuid.New(),
		Outcome:    protocol.CommandSucceeded,
	}

	tests := []struct {
		name    string
		outcome protocol.CommandOutcome
		code    protocol.CommandErrorCode
		wantErr error
	}{
		{
			name:    "successful command",
			outcome: protocol.CommandSucceeded,
		},
		{
			name:    "failed command",
			outcome: protocol.CommandFailed,
			code:    protocol.CommandErrorExecutionFailed,
		},
		{
			name:    "unsupported command",
			outcome: protocol.CommandFailed,
			code:    protocol.CommandErrorUnsupported,
		},
		{
			name:    "expired command",
			outcome: protocol.CommandFailed,
			code:    protocol.CommandErrorExpired,
		},
		{
			name:    "success with error",
			outcome: protocol.CommandSucceeded,
			code:    protocol.CommandErrorExecutionFailed,
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name:    "failure without error",
			outcome: protocol.CommandFailed,
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name:    "unknown error code",
			outcome: protocol.CommandFailed,
			code:    "arbitrary error message",
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name:    "unknown outcome",
			outcome: "unknown",
			wantErr: protocol.ErrInvalidMessage,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := base
			request.Outcome = tt.outcome
			request.ErrorCode = tt.code

			if err := request.Validate(); !errors.Is(
				err,
				tt.wantErr,
			) {
				t.Fatalf(
					"expected error %v, got %v",
					tt.wantErr,
					err,
				)
			}
		})
	}

	missingDelivery := base
	missingDelivery.DeliveryID = uuid.Nil

	if !errors.Is(
		missingDelivery.Validate(),
		protocol.ErrInvalidMessage,
	) {
		t.Fatal("expected missing delivery to be rejected")
	}
}

func TestValidateCredentialRotation(t *testing.T) {
	session := protocol.SessionRef{
		Version:   protocol.Version1,
		SessionID: uuid.New(),
	}

	runValidationTests(t, []validationCase{
		{
			name: "valid rotation",
			message: protocol.RotateCredentialRequest{
				Session: session,
				CSR:     []byte{1, 2, 3},
			},
		},
		{
			name: "missing CSR",
			message: protocol.RotateCredentialRequest{
				Session: session,
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "oversized CSR",
			message: protocol.RotateCredentialRequest{
				Session: session,
				CSR:     make([]byte, protocol.MaxCSRBytes+1),
			},
			wantErr: protocol.ErrInvalidMessage,
		},
		{
			name: "missing session",
			message: protocol.RotateCredentialRequest{
				CSR: []byte{1, 2, 3},
			},
			wantErr: protocol.ErrUnsupportedVersion,
		},
	})
}
