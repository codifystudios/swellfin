package agenthttp_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

func TestAgentHTTPServiceErrors(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
		code   protocol.TransportErrorCode
	}{
		{
			"invalid input",
			agents.ErrInvalidInput,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"invalid enrollment token",
			agents.ErrInvalidEnrollmentToken,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"invalid credential",
			agents.ErrInvalidCredential,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"revoked agent",
			agents.ErrAgentRevoked,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"invalid session",
			agents.ErrInvalidSession,
			http.StatusConflict,
			protocol.TransportErrorInvalidSession,
		},
		{
			"pending rotation",
			agents.ErrCredentialRotationPending,
			http.StatusConflict,
			protocol.TransportErrorRotationPending,
		},
		{
			"already enrolled",
			agents.ErrAgentAlreadyEnrolled,
			http.StatusConflict,
			protocol.TransportErrorConflict,
		},
		{
			"service unavailable",
			agents.ErrUnavailable,
			http.StatusServiceUnavailable,
			protocol.TransportErrorUnavailable,
		},
		{
			"context deadline",
			context.DeadlineExceeded,
			http.StatusServiceUnavailable,
			protocol.TransportErrorUnavailable,
		},
		{
			"unexpected internal error",
			errors.New("internal database failure"),
			http.StatusServiceUnavailable,
			protocol.TransportErrorUnavailable,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			wrapped := fmt.Errorf(
				"sensitive-internal-information: %w",
				test.err,
			)

			recorder := serveError(t, wrapped)

			if recorder.Code != test.status {
				t.Fatalf(
					"unexpected HTTP status: %d",
					recorder.Code,
				)
			}

			if strings.Contains(
				recorder.Body.String(),
				"sensitive-internal-information",
			) {
				t.Fatal("internal error details were exposed")
			}

			var response protocol.TransportErrorResponse

			err := json.Unmarshal(
				recorder.Body.Bytes(),
				&response,
				json.RejectUnknownMembers(true),
			)
			if err != nil {
				t.Fatal(err)
			}

			if response.Code != test.code {
				t.Fatalf("unexpected error code: %s", response.Code)
			}

			if err := response.Validate(); err != nil {
				t.Fatal(err)
			}

			if recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("error response may be cached")
			}
		})
	}
}

func TestAgentJSONResponse(t *testing.T) {
	service := &answeringService{
		result: protocol.CommandResultResponse{
			Accepted: true,
		},
	}

	recorder := serveVerified(t, service, jsonRequest(t, protocol.CommandResultPath, "{}"))

	if recorder.Code != http.StatusOK {
		t.Fatal("unexpected response status")
	}

	if recorder.Header().Get("Content-Type") != "application/json" ||
		recorder.Header().Get("Cache-Control") != "no-store" ||
		recorder.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing response security headers")
	}

	var response protocol.CommandResultResponse

	err := json.Unmarshal(
		recorder.Body.Bytes(),
		&response,
	)
	if err != nil {
		t.Fatal(err)
	}

	if !response.Accepted {
		t.Fatal("response was not decoded")
	}
}

func TestAgentJSONResponseFailure(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		service *answeringService
	}{
		{
			// JSON has no years beyond 9999.
			"unsupported JSON value",
			protocol.HeartbeatPath,
			&answeringService{heartbeat: protocol.HeartbeatResponse{
				ServerTime: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
			}},
		},
		{
			"oversized response",
			protocol.RotateCredentialPath,
			&answeringService{rotation: protocol.RotateCredentialResponse{
				Credential: protocol.Credential{
					CertificateChain: [][]byte{make([]byte, protocol.MaxMessageBytes)},
				},
			}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := serveVerified(t, test.service, jsonRequest(t, test.path, "{}"))

			if recorder.Code != http.StatusInternalServerError {
				t.Fatal("unexpected encoding failure status")
			}

			var response protocol.TransportErrorResponse

			err := json.Unmarshal(
				recorder.Body.Bytes(),
				&response,
			)
			if err != nil {
				t.Fatal(err)
			}

			if response.Code != protocol.TransportErrorUnavailable {
				t.Fatal("unexpected encoding failure response")
			}
		})
	}
}
