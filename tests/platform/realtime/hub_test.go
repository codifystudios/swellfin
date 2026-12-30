package realtime_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/realtime"
)

func TestHubDropsForSlowReadersAndCloses(t *testing.T) {
	hub := realtime.NewHub()
	workspaceID := uuid.New()
	subscription := hub.Subscribe(workspaceID)

	// Nobody reads: delivering must not block.
	for range 100 {
		hub.Deliver(realtime.Event{Kind: realtime.KindSecret, WorkspaceID: workspaceID})
	}

	if !subscription.Missed() || subscription.Missed() {
		t.Fatal("dropped events have to be reported once")
	}

	hub.Close()

	for range subscription.Events() {
	}

	if hub.Subscribe(workspaceID) != nil {
		t.Fatal("a closed hub accepted a subscriber")
	}
}
