package realtime

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	notifyChannel  = "swellfin_events"
	publishTimeout = 3 * time.Second
	reconnectDelay = time.Second
)

// Notifier publishes events through PostgreSQL, so that every server gets them.
type Notifier struct {
	db *sql.DB
}

// NewNotifier returns a publisher on the database.
func NewNotifier(db *sql.DB) *Notifier {
	return &Notifier{db: db}
}

// PublishWorkspaceEvent implements WorkspacePublisher.
func (n *Notifier) PublishWorkspaceEvent(workspaceID uuid.UUID, eventType WorkspaceEventType) error {
	return n.publish(Event{Kind: KindWorkspace, WorkspaceID: workspaceID, Type: eventType})
}

// PublishSecretChanged implements SecretPublisher.
func (n *Notifier) PublishSecretChanged(workspaceID uuid.UUID) error {
	return n.publish(Event{Kind: KindSecret, WorkspaceID: workspaceID})
}

func (n *Notifier) publish(event Event) error {
	if event.WorkspaceID == uuid.Nil {
		return ErrInvalidWorkspaceChannel
	}

	payload, err := json.Marshal(event)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), publishTimeout)
	defer cancel()

	if _, err := n.db.ExecContext(ctx, "SELECT pg_notify($1, $2)", notifyChannel, string(payload)); err != nil {
		return fmt.Errorf("notify: %w", err)
	}

	return nil
}

// Listener moves events from PostgreSQL to a hub.
type Listener struct {
	databaseURL string
	hub         *Hub
	cancel      context.CancelFunc
	done        chan struct{}
}

// Listen connects and delivers events until Close. A lost connection is
// opened again, after which subscribers are told to resync.
func Listen(ctx context.Context, databaseURL string, hub *Hub) (*Listener, error) {
	conn, err := connect(ctx, databaseURL)
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithCancel(context.Background())
	listener := &Listener{databaseURL: databaseURL, hub: hub, cancel: cancel, done: make(chan struct{})}

	go listener.run(runCtx, conn)

	return listener, nil
}

// Close stops listening and waits until the connection is closed.
func (l *Listener) Close() {
	l.cancel()
	<-l.done
}

func connect(ctx context.Context, databaseURL string) (*pgx.Conn, error) {
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("connect event listener: %w", err)
	}

	if _, err := conn.Exec(ctx, "LISTEN "+notifyChannel); err != nil {
		_ = conn.Close(ctx)

		return nil, fmt.Errorf("listen for events: %w", err)
	}

	return conn, nil
}

func (l *Listener) run(ctx context.Context, conn *pgx.Conn) {
	defer close(l.done)

	for {
		l.receive(ctx, conn)

		closeCtx, cancel := context.WithTimeout(context.Background(), publishTimeout)
		_ = conn.Close(closeCtx)

		cancel()

		if ctx.Err() != nil {
			return
		}

		slog.WarnContext(ctx, "event listener lost its connection")

		if conn = l.reconnect(ctx); conn == nil {
			return
		}

		slog.InfoContext(ctx, "event listener connected again")
		l.hub.Deliver(Event{Kind: KindResync})
	}
}

func (l *Listener) receive(ctx context.Context, conn *pgx.Conn) {
	for {
		notification, err := conn.WaitForNotification(ctx)
		if err != nil {
			return
		}

		var event Event
		if err := json.Unmarshal([]byte(notification.Payload), &event); err != nil {
			slog.WarnContext(ctx, "unreadable event notification")

			continue
		}

		l.hub.Deliver(event)
	}
}

// reconnect tries until it succeeds; nil means the listener was closed.
func (l *Listener) reconnect(ctx context.Context) *pgx.Conn {
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(reconnectDelay):
		}

		if conn, err := connect(ctx, l.databaseURL); err == nil {
			return conn
		}
	}
}
