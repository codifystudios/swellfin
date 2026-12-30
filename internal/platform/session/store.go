package session

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/alexedwards/scs/v2"
)

const storeTimeout = 3 * time.Second

// PostgresStore keeps sessions in PostgreSQL. It stores the SHA-256 hash of a
// token, never the token.
type PostgresStore struct {
	db *sql.DB
}

var _ scs.CtxStore = (*PostgresStore)(nil)

// NewPostgresStore returns a store on the sessions table.
func NewPostgresStore(db *sql.DB) *PostgresStore {
	return &PostgresStore{db: db}
}

func tokenHash(token string) []byte {
	hash := sha256.Sum256([]byte(token))

	return hash[:]
}

// Find implements scs.Store.
func (s *PostgresStore) Find(token string) ([]byte, bool, error) {
	return s.FindCtx(context.Background(), token)
}

// Commit implements scs.Store.
func (s *PostgresStore) Commit(token string, data []byte, expiry time.Time) error {
	return s.CommitCtx(context.Background(), token, data, expiry)
}

// Delete implements scs.Store.
func (s *PostgresStore) Delete(token string) error {
	return s.DeleteCtx(context.Background(), token)
}

// FindCtx implements scs.CtxStore. An expired session is not found.
func (s *PostgresStore) FindCtx(ctx context.Context, token string) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()

	var data []byte

	err := s.db.QueryRowContext(ctx,
		"SELECT data FROM sessions WHERE token_hash = $1 AND expires_at > $2",
		tokenHash(token), time.Now(),
	).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, err
	}

	return data, true, nil
}

// CommitCtx implements scs.CtxStore.
func (s *PostgresStore) CommitCtx(ctx context.Context, token string, data []byte, expiry time.Time) error {
	if !expiry.After(time.Now()) {
		return s.DeleteCtx(ctx, token)
	}

	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, data, expires_at) VALUES ($1, $2, $3)
		ON CONFLICT (token_hash) DO UPDATE SET data = EXCLUDED.data, expires_at = EXCLUDED.expires_at`,
		tokenHash(token), data, expiry,
	)

	return err
}

// DeleteCtx implements scs.CtxStore.
func (s *PostgresStore) DeleteCtx(ctx context.Context, token string) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()

	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE token_hash = $1", tokenHash(token))

	return err
}

// DeleteExpired removes what nobody can use anymore.
func (s *PostgresStore) DeleteExpired(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()

	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= $1", time.Now())

	return err
}

// RunCleanup deletes expired sessions until ctx ends.
func (s *PostgresStore) RunCleanup(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		if err := s.DeleteExpired(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "expired session cleanup failed", "error", err)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
