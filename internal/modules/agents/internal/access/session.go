package access

import (
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

// SessionIdleTimeout ends a session that stopped sending heartbeats.
const SessionIdleTimeout = 3 * protocol.HeartbeatInterval

// RequireSession checks the session of an authenticated agent.
func RequireSession(
	auth Authenticated,
	session protocol.SessionRef,
) error {
	if err := session.Validate(); err != nil {
		return ErrInvalidSession
	}

	record := auth.Agent

	if record == nil ||
		record.SessionID == nil ||
		record.ProtocolVersion == nil ||
		record.SessionStartedAt == nil ||
		record.LastSeenAt == nil {
		return ErrInvalidSession
	}

	if *record.SessionID != session.SessionID ||
		*record.ProtocolVersion != int(session.Version) {
		return ErrInvalidSession
	}

	if record.LastSeenAt.Before(*record.SessionStartedAt) ||
		auth.Now.Before(*record.LastSeenAt) {
		return ErrInvalidSession
	}

	if !auth.Now.Before(
		record.LastSeenAt.Add(SessionIdleTimeout),
	) {
		return ErrInvalidSession
	}

	return nil
}
