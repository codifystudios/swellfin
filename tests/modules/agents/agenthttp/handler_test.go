package agenthttp_test

import (
	"context"
	"crypto/tls"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/security"
)

type testAgentService struct {
	calls atomic.Int32

	token      string
	identity   protocol.Identity
	credential protocol.Credential
	sessionID  uuid.UUID
}

// verifiedClient reports whether TLS 1.3 verified a client certificate.
func verifiedClient(connection *tls.ConnectionState) bool {
	return connection != nil && connection.HandshakeComplete && connection.Version == tls.VersionTLS13 &&
		len(connection.PeerCertificates) > 0 && len(connection.VerifiedChains) > 0
}

func newTestAgentService() *testAgentService {
	token, _ := security.GenerateEnrollmentToken()

	return &testAgentService{
		token: token.Reveal(),
		identity: protocol.Identity{
			AgentID:     uuid.New(),
			WorkspaceID: uuid.New(),
			TargetID:    uuid.New(),
		},
		credential: protocol.Credential{
			ID: uuid.New(),
			CertificateChain: [][]byte{
				[]byte("test certificate"),
			},
			ExpiresAt: time.Now().Add(time.Hour),
		},
		sessionID: uuid.New(),
	}
}

func (s *testAgentService) Enroll(
	ctx context.Context,
	token string,
	request protocol.EnrollmentRequest,
) (protocol.EnrollmentResponse, error) {
	s.calls.Add(1)

	if logging.RequestID(ctx) == uuid.Nil {
		return protocol.EnrollmentResponse{}, agents.ErrUnavailable
	}

	if token != s.token {
		return protocol.EnrollmentResponse{}, agents.ErrInvalidEnrollmentToken
	}

	if err := request.Validate(); err != nil {
		return protocol.EnrollmentResponse{}, agents.ErrInvalidInput
	}

	return protocol.EnrollmentResponse{
		Version:    protocol.CurrentVersion,
		Identity:   s.identity,
		Credential: s.credential,
	}, nil
}

func (s *testAgentService) Hello(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.HelloRequest,
) (protocol.HelloResponse, error) {
	s.calls.Add(1)

	if logging.RequestID(ctx) == uuid.Nil ||
		!verifiedClient(connection) {
		return protocol.HelloResponse{}, agents.ErrInvalidCredential
	}

	if err := request.Validate(); err != nil {
		return protocol.HelloResponse{}, agents.ErrInvalidInput
	}

	return protocol.HelloResponse{
		Version:   protocol.CurrentVersion,
		SessionID: s.sessionID,
		Identity:  s.identity,
		HeartbeatIntervalSeconds: int(
			protocol.HeartbeatInterval.Seconds(),
		),
	}, nil
}

func (s *testAgentService) Heartbeat(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.HeartbeatRequest,
) (protocol.HeartbeatResponse, error) {
	s.calls.Add(1)

	if logging.RequestID(ctx) == uuid.Nil ||
		!verifiedClient(connection) {
		return protocol.HeartbeatResponse{}, agents.ErrInvalidCredential
	}

	if err := request.Validate(); err != nil {
		return protocol.HeartbeatResponse{}, agents.ErrInvalidInput
	}

	if request.Session.SessionID != s.sessionID {
		return protocol.HeartbeatResponse{}, agents.ErrInvalidSession
	}

	return protocol.HeartbeatResponse{
		ServerTime: time.Now().UTC(),
	}, nil
}

func (s *testAgentService) RotateCredential(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.RotateCredentialRequest,
) (protocol.RotateCredentialResponse, error) {
	s.calls.Add(1)

	if logging.RequestID(ctx) == uuid.Nil ||
		!verifiedClient(connection) {
		return protocol.RotateCredentialResponse{}, agents.ErrInvalidCredential
	}

	if err := request.Validate(); err != nil {
		return protocol.RotateCredentialResponse{}, agents.ErrInvalidInput
	}

	if request.Session.SessionID != s.sessionID {
		return protocol.RotateCredentialResponse{}, agents.ErrInvalidSession
	}

	return protocol.RotateCredentialResponse{
		Credential: s.credential,
	}, nil
}
