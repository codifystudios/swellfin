package agenthttp_test

import (
	"crypto/tls"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/agents/agenthttp"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

type agentHTTPSession struct {
	client   *http.Client
	url      string
	identity protocol.Identity
	session  protocol.SessionRef
}

// postAgentJSON posts a request and decodes a successful response.
func postAgentJSON[Response any](
	t *testing.T,
	a agentHTTPSession,
	path string,
	request any,
) Response {
	t.Helper()

	status, data := postAgentTestRequest(t, a.client, a.url, path, "", request)
	if status != http.StatusOK {
		t.Fatalf("%s: unexpected status %d: %s", path, status, data)
	}

	var response Response

	if err := json.Unmarshal(data, &response, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}

	return response
}

func (a agentHTTPSession) requireError(
	t *testing.T,
	path string,
	request any,
	status int,
	code protocol.TransportErrorCode,
) {
	t.Helper()

	actual, data := postAgentTestRequest(t, a.client, a.url, path, "", request)
	requireAgentHTTPError(t, actual, data, status, code)
}

func newAgentHTTPSession(
	t *testing.T,
	f agentHTTPFixture,
) agentHTTPSession {
	t.Helper()

	serverCertificate := newTestServerCertificate(t, nil)

	config, err := agenthttp.NewTLSConfig(serverCertificate, f.authority)
	if err != nil {
		t.Fatal(err)
	}

	handler, err := agenthttp.NewHandler(f.service)
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewUnstartedServer(handler)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)

	token, err := f.service.CreateEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		agents.DefaultEnrollmentTokenTTL,
	)
	if err != nil {
		t.Fatal(err)
	}

	privateKey, csr, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	status, data := postAgentTestRequest(
		t,
		newAgentHTTPTestClient(t, serverCertificate.Leaf),
		server.URL,
		protocol.EnrollmentPath,
		token.Token.Reveal(),
		protocol.EnrollmentRequest{
			SupportedVersions: protocol.SupportedVersions(),
			CSR:               csr,
		},
	)
	if status != http.StatusOK {
		t.Fatalf("unexpected enrollment status: %d", status)
	}

	var enrollment protocol.EnrollmentResponse

	if err := json.Unmarshal(data, &enrollment); err != nil {
		t.Fatal(err)
	}

	client := newAgentHTTPTestClient(
		t,
		serverCertificate.Leaf,
		tls.Certificate{
			Certificate: enrollment.Credential.CertificateChain,
			PrivateKey:  privateKey,
		},
	)
	// Long polls outlast the default test client timeout.
	client.Timeout = protocol.MaxPollWait + 10*time.Second

	a := agentHTTPSession{
		client:   client,
		url:      server.URL,
		identity: enrollment.Identity,
	}

	hello := postAgentJSON[protocol.HelloResponse](
		t,
		a,
		protocol.HelloPath,
		protocol.HelloRequest{
			SupportedVersions: protocol.SupportedVersions(),
			AgentVersion:      "integration-test",
		},
	)

	a.session = protocol.SessionRef{
		Version:   hello.Version,
		SessionID: hello.SessionID,
	}

	return a
}

func TestAgentHTTPCommandIntegration(t *testing.T) {
	f := newAgentHTTPFixture(t)
	a := newAgentHTTPSession(t, f)

	enqueue := func() commands.CommandSummary {
		command, err := f.service.EnqueueCommand(
			f.ctx,
			f.ownerID,
			f.workspaceID,
			f.targetID,
			a.identity.AgentID,
			commands.EnqueueCommandInput{Kind: protocol.CommandNoop},
		)
		if err != nil {
			t.Error(err)
		}

		return command
	}

	poll := protocol.PollRequest{Session: a.session}
	command := enqueue()

	t.Log("delivering a command over HTTPS")

	first := postAgentJSON[protocol.PollResponse](t, a, protocol.PollPath, poll)
	if first.Command == nil || first.Command.ID != command.ID {
		t.Fatalf("unexpected delivery: %+v", first)
	}

	if err := first.Validate(); err != nil {
		t.Fatal(err)
	}

	repeated := postAgentJSON[protocol.PollResponse](t, a, protocol.PollPath, poll)
	if repeated.Command == nil ||
		repeated.Command.DeliveryID != first.Command.DeliveryID {
		t.Fatalf("expected the same delivery: %+v", repeated)
	}

	t.Log("submitting and replaying the result")

	result := protocol.CommandResultRequest{
		Session:    a.session,
		CommandID:  first.Command.ID,
		DeliveryID: first.Command.DeliveryID,
		Outcome:    protocol.CommandSucceeded,
	}

	for range 2 {
		response := postAgentJSON[protocol.CommandResultResponse](
			t,
			a,
			protocol.CommandResultPath,
			result,
		)
		if !response.Accepted {
			t.Fatal("result was not accepted")
		}
	}

	differing := result
	differing.Outcome = protocol.CommandFailed
	differing.ErrorCode = protocol.CommandErrorExecutionFailed
	a.requireError(
		t,
		protocol.CommandResultPath,
		differing,
		http.StatusConflict,
		protocol.TransportErrorConflict,
	)

	unknown := result
	unknown.CommandID = uuid.New()
	a.requireError(
		t,
		protocol.CommandResultPath,
		unknown,
		http.StatusNotFound,
		protocol.TransportErrorNotFound,
	)

	t.Log("completing a waiting long poll")

	queued := make(chan commands.CommandSummary, 1)

	timer := time.AfterFunc(time.Second, func() {
		queued <- enqueue()
	})
	defer timer.Stop()

	started := time.Now()
	waited := postAgentJSON[protocol.PollResponse](t, a, protocol.PollPath, poll)
	elapsed := time.Since(started)
	next := <-queued

	if waited.Command == nil || waited.Command.ID != next.ID {
		t.Fatalf("unexpected long poll delivery: %+v", waited)
	}

	if elapsed < time.Second || elapsed >= protocol.MaxPollWait {
		t.Fatalf("unexpected long poll duration: %s", elapsed)
	}

	t.Log("rejecting a revoked agent")

	if _, err := f.service.RevokeAgent(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		a.identity.AgentID,
	); err != nil {
		t.Fatal(err)
	}

	for path, request := range map[string]any{
		protocol.PollPath:          poll,
		protocol.CommandResultPath: result,
	} {
		a.requireError(
			t,
			path,
			request,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		)
	}
}
