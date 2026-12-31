package agenthttp

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/security"
)

// MaxConcurrentEnrollments is how many enrollments a Handler serves at once.
const MaxConcurrentEnrollments = 8

var ErrInvalidHandlerConfig = errors.New(
	"invalid agent HTTP handler configuration",
)

type AgentService interface {
	Enroll(
		context.Context,
		string,
		protocol.EnrollmentRequest,
	) (protocol.EnrollmentResponse, error)

	Hello(
		context.Context,
		*tls.ConnectionState,
		protocol.HelloRequest,
	) (protocol.HelloResponse, error)

	Heartbeat(
		context.Context,
		*tls.ConnectionState,
		protocol.HeartbeatRequest,
	) (protocol.HeartbeatResponse, error)

	RotateCredential(
		context.Context,
		*tls.ConnectionState,
		protocol.RotateCredentialRequest,
	) (protocol.RotateCredentialResponse, error)

	Poll(
		context.Context,
		*tls.ConnectionState,
		protocol.PollRequest,
	) (protocol.PollResponse, error)

	SubmitCommandResult(
		context.Context,
		*tls.ConnectionState,
		protocol.CommandResultRequest,
	) (protocol.CommandResultResponse, error)
}

type Handler struct {
	service         AgentService
	enrollmentSlots chan struct{}
}

func NewHandler(
	service AgentService,
) (*Handler, error) {
	if service == nil {
		return nil, ErrInvalidHandlerConfig
	}

	return &Handler{
		service: service,
		enrollmentSlots: make(
			chan struct{},
			MaxConcurrentEnrollments,
		),
	}, nil
}

func (h *Handler) ServeHTTP(
	w http.ResponseWriter,
	r *http.Request,
) {
	requestID := uuid.New()

	r = r.WithContext(
		logging.WithRequestID(
			r.Context(),
			requestID,
		),
	)

	w.Header().Set(
		"X-Request-ID",
		requestID.String(),
	)

	if !validTLSConnection(r.TLS) {
		writeHTTPFailure(
			w,
			unauthorizedFailure(),
		)
		return
	}

	if r.URL.RawPath != "" ||
		r.URL.RawQuery != "" ||
		r.URL.ForceQuery {
		writeHTTPFailure(
			w,
			&httpFailure{
				status: http.StatusBadRequest,
				code:   protocol.TransportErrorInvalidRequest,
			},
		)
		return
	}

	switch r.URL.Path {
	case protocol.EnrollmentPath,
		protocol.HelloPath,
		protocol.HeartbeatPath,
		protocol.RotateCredentialPath,
		protocol.PollPath,
		protocol.CommandResultPath:
		// Supported routes.

	default:
		writeHTTPFailure(
			w,
			&httpFailure{
				status: http.StatusNotFound,
				code:   protocol.TransportErrorNotFound,
			},
		)
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)

		writeHTTPFailure(
			w,
			&httpFailure{
				status: http.StatusMethodNotAllowed,
				code:   protocol.TransportErrorMethodNotAllowed,
			},
		)
		return
	}

	if r.URL.Path == protocol.EnrollmentPath {
		h.handleEnrollment(w, r)
		return
	}

	if !hasVerifiedClientCertificate(r.TLS) ||
		len(r.Header.Values("Authorization")) != 0 {
		writeHTTPFailure(
			w,
			unauthorizedFailure(),
		)
		return
	}

	switch r.URL.Path {
	case protocol.HelloPath:
		handleAuthenticatedRequest(
			w,
			r,
			h.service.Hello,
		)

	case protocol.HeartbeatPath:
		handleAuthenticatedRequest(
			w,
			r,
			h.service.Heartbeat,
		)

	case protocol.RotateCredentialPath:
		handleAuthenticatedRequest(
			w,
			r,
			h.service.RotateCredential,
		)

	case protocol.PollPath:
		handleAuthenticatedRequest(
			w,
			r,
			h.service.Poll,
		)

	case protocol.CommandResultPath:
		handleAuthenticatedRequest(
			w,
			r,
			h.service.SubmitCommandResult,
		)
	}
}

func (h *Handler) handleEnrollment(
	w http.ResponseWriter,
	r *http.Request,
) {
	// Enrollment establishes a new machine identity.
	// Existing machine credentials are not used here.
	if len(r.TLS.PeerCertificates) != 0 {
		writeHTTPFailure(
			w,
			unauthorizedFailure(),
		)
		return
	}

	token, ok := enrollmentBearerToken(r)
	if !ok {
		w.Header().Set(
			"WWW-Authenticate",
			"Bearer",
		)

		writeHTTPFailure(
			w,
			unauthorizedFailure(),
		)
		return
	}

	select {
	case h.enrollmentSlots <- struct{}{}:
		defer func() {
			<-h.enrollmentSlots
		}()

	default:
		w.Header().Set("Retry-After", "1")

		writeHTTPFailure(
			w,
			&httpFailure{
				status: http.StatusTooManyRequests,
				code:   protocol.TransportErrorRateLimited,
			},
		)
		return
	}

	request, failure := decodeRequest[protocol.EnrollmentRequest](
		w,
		r,
	)
	if failure != nil {
		writeHTTPFailure(w, failure)
		return
	}

	response, err := h.service.Enroll(
		r.Context(),
		token,
		request,
	)
	if err != nil {
		failure := mapServiceError(err)

		if failure.status == http.StatusUnauthorized {
			w.Header().Set(
				"WWW-Authenticate",
				"Bearer",
			)
		}

		writeHTTPFailure(w, failure)
		return
	}

	writeJSON(
		w,
		http.StatusOK,
		response,
	)
}

func handleAuthenticatedRequest[Request, Response any](
	w http.ResponseWriter,
	r *http.Request,
	execute func(
		context.Context,
		*tls.ConnectionState,
		Request,
	) (Response, error),
) {
	request, failure := decodeRequest[Request](
		w,
		r,
	)
	if failure != nil {
		writeHTTPFailure(w, failure)
		return
	}

	response, err := execute(
		r.Context(),
		r.TLS,
		request,
	)
	if err != nil {
		writeHTTPFailure(
			w,
			mapServiceError(err),
		)
		return
	}

	writeJSON(
		w,
		http.StatusOK,
		response,
	)
}

func validTLSConnection(
	connection *tls.ConnectionState,
) bool {
	return connection != nil &&
		connection.HandshakeComplete &&
		connection.Version == tls.VersionTLS13 &&
		!connection.DidResume
}

func hasVerifiedClientCertificate(
	connection *tls.ConnectionState,
) bool {
	return validTLSConnection(connection) &&
		len(connection.PeerCertificates) > 0 &&
		connection.PeerCertificates[0] != nil &&
		len(connection.VerifiedChains) > 0
}

func enrollmentBearerToken(
	r *http.Request,
) (string, bool) {
	values := r.Header.Values("Authorization")

	if len(values) != 1 {
		return "", false
	}

	scheme, token, found := strings.Cut(
		values[0],
		" ",
	)

	if !found ||
		!strings.EqualFold(scheme, "Bearer") {
		return "", false
	}

	if _, err := security.HashEnrollmentToken(token); err != nil {
		return "", false
	}

	return token, true
}

func unauthorizedFailure() *httpFailure {
	return &httpFailure{
		status: http.StatusUnauthorized,
		code:   protocol.TransportErrorUnauthorized,
	}
}
