package agenthttp_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/modules/agents/agenthttp"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

// waitingAgentService holds every enrollment until the test releases it.
type waitingAgentService struct {
	*testAgentService

	entered chan struct{}
	release chan struct{}
}

func (s *waitingAgentService) Enroll(
	ctx context.Context,
	token string,
	request protocol.EnrollmentRequest,
) (protocol.EnrollmentResponse, error) {
	s.entered <- struct{}{}
	<-s.release

	return s.testAgentService.Enroll(ctx, token, request)
}

func TestAgentHandlerEnrollmentLimit(t *testing.T) {
	service := &waitingAgentService{
		testAgentService: newTestAgentService(),
		entered:          make(chan struct{}, agenthttp.MaxConcurrentEnrollments),
		release:          make(chan struct{}),
	}

	handler, err := agenthttp.NewHandler(service)
	if err != nil {
		t.Fatal(err)
	}

	enroll := func() *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			protocol.EnrollmentPath,
			strings.NewReader(
				`{"supportedVersions":[1],"csr":"AQ=="}`,
			),
		)

		request.TLS = &tls.ConnectionState{
			Version:           tls.VersionTLS13,
			HandshakeComplete: true,
		}

		request.Header.Set(
			"Content-Type",
			"application/json",
		)
		request.Header.Set(
			"Authorization",
			"Bearer "+service.token,
		)

		recorder := httptest.NewRecorder()

		handler.ServeHTTP(recorder, request)

		return recorder
	}

	var waiting sync.WaitGroup

	release := sync.OnceFunc(func() { close(service.release) })
	defer waiting.Wait()
	defer release()

	for range agenthttp.MaxConcurrentEnrollments {
		waiting.Go(func() { enroll() })
	}

	for range agenthttp.MaxConcurrentEnrollments {
		select {
		case <-service.entered:
		case <-time.After(10 * time.Second):
			t.Fatal("enrollment did not reach the service")
		}
	}

	recorder := enroll()

	if recorder.Code != http.StatusTooManyRequests ||
		recorder.Header().Get("Retry-After") != "1" {
		t.Fatal("enrollment limit was not enforced")
	}

	release()
	waiting.Wait()

	if service.calls.Load() != agenthttp.MaxConcurrentEnrollments {
		t.Fatal("limited request called agent service")
	}
}
