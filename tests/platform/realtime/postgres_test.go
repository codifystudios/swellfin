package realtime_test

import (
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/codify-studios/swellfin/internal/platform/realtime"
)

func next(t *testing.T, subscription *realtime.Subscription) realtime.Event {
	t.Helper()

	select {
	case event, open := <-subscription.Events():
		if !open {
			t.Fatal("subscription closed")
		}

		return event
	case <-time.After(10 * time.Second):
		t.Fatal("no event")

		return realtime.Event{}
	}
}

func TestNotifyReachesListenerAndSurvivesLostConnection(t *testing.T) {
	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	if !strings.Contains(databaseURL, "/swellfin_test?") {
		t.Fatal("tests require the swellfin_test database")
	}

	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	hub := realtime.NewHub()
	defer hub.Close()

	// A name of its own, to end only the connection of this test.
	name := "events-test-" + uuid.NewString()[:8]

	listener, err := realtime.Listen(t.Context(), databaseURL+"&application_name="+name, hub)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	workspaceID := uuid.New()

	subscription := hub.Subscribe(workspaceID)
	defer subscription.Close()

	notifier := realtime.NewNotifier(db)

	if err := notifier.PublishWorkspaceEvent(uuid.New(), realtime.EventTargetCreated); err != nil {
		t.Fatal(err)
	}

	if err := notifier.PublishWorkspaceEvent(workspaceID, realtime.EventProjectCreated); err != nil {
		t.Fatal(err)
	}

	// The event of the other workspace is not delivered.
	if event := next(t, subscription); event.Type != realtime.EventProjectCreated {
		t.Fatalf("event = %+v", event)
	}

	if _, err := db.ExecContext(t.Context(),
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1", name,
	); err != nil {
		t.Fatal(err)
	}

	if event := next(t, subscription); event.Kind != realtime.KindResync {
		t.Fatalf("event = %+v, want a resync", event)
	}

	if err := notifier.PublishSecretChanged(workspaceID); err != nil {
		t.Fatal(err)
	}

	if event := next(t, subscription); event.Kind != realtime.KindSecret {
		t.Fatalf("event = %+v", event)
	}
}
