package protocol

const (
	AgentPathPrefix = "/agent/v1"

	EnrollmentPath       = AgentPathPrefix + "/enroll"
	HelloPath            = AgentPathPrefix + "/hello"
	HeartbeatPath        = AgentPathPrefix + "/heartbeat"
	RotateCredentialPath = AgentPathPrefix + "/credentials/rotate"
	PollPath             = AgentPathPrefix + "/commands/poll"
	CommandResultPath    = AgentPathPrefix + "/commands/result"
)

type TransportErrorCode string

const (
	TransportErrorInvalidRequest       TransportErrorCode = "invalid_request"
	TransportErrorUnauthorized         TransportErrorCode = "unauthorized"
	TransportErrorInvalidSession       TransportErrorCode = "invalid_session"
	TransportErrorRotationPending      TransportErrorCode = "rotation_pending"
	TransportErrorConflict             TransportErrorCode = "conflict"
	TransportErrorPayloadTooLarge      TransportErrorCode = "payload_too_large"
	TransportErrorUnsupportedMediaType TransportErrorCode = "unsupported_media_type"
	TransportErrorMethodNotAllowed     TransportErrorCode = "method_not_allowed"
	TransportErrorNotFound             TransportErrorCode = "not_found"
	TransportErrorRateLimited          TransportErrorCode = "rate_limited"
	TransportErrorUnavailable          TransportErrorCode = "unavailable"
)

type TransportErrorResponse struct {
	Code TransportErrorCode `json:"code"`
}

func (r TransportErrorResponse) Validate() error {
	switch r.Code {
	case TransportErrorInvalidRequest,
		TransportErrorUnauthorized,
		TransportErrorInvalidSession,
		TransportErrorRotationPending,
		TransportErrorConflict,
		TransportErrorPayloadTooLarge,
		TransportErrorUnsupportedMediaType,
		TransportErrorMethodNotAllowed,
		TransportErrorNotFound,
		TransportErrorRateLimited,
		TransportErrorUnavailable:
		return nil

	default:
		return ErrInvalidMessage
	}
}
