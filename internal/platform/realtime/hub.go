package realtime

import (
	"sync"

	"github.com/google/uuid"
)

// subscriptionBuffer is how many events a slow reader may fall behind.
const subscriptionBuffer = 16

// Hub hands events to the subscribers of this server.
type Hub struct {
	mu          sync.Mutex
	closed      bool
	subscribers map[*Subscription]struct{}
}

// Subscription receives the events of one workspace.
type Subscription struct {
	hub       *Hub
	workspace uuid.UUID
	events    chan Event
	// missed is set when the buffer was full; guarded by the hub.
	missed bool
}

// NewHub returns a hub without subscribers.
func NewHub() *Hub {
	return &Hub{subscribers: map[*Subscription]struct{}{}}
}

// Subscribe returns nil if the hub is closed.
func (h *Hub) Subscribe(workspaceID uuid.UUID) *Subscription {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return nil
	}

	subscription := &Subscription{
		hub:       h,
		workspace: workspaceID,
		events:    make(chan Event, subscriptionBuffer),
	}
	h.subscribers[subscription] = struct{}{}

	return subscription
}

// Events is closed when the hub closes.
func (s *Subscription) Events() <-chan Event { return s.events }

// Missed reports, once, that events were dropped since the last call.
func (s *Subscription) Missed() bool {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()

	missed := s.missed
	s.missed = false

	return missed
}

// Close ends the subscription.
func (s *Subscription) Close() {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()

	delete(s.hub.subscribers, s)
}

// Deliver gives the event to the subscribers of its workspace; a resync goes
// to everyone. It never waits for a reader.
func (h *Hub) Deliver(event Event) {
	h.mu.Lock()
	defer h.mu.Unlock()

	for subscription := range h.subscribers {
		if event.Kind != KindResync && subscription.workspace != event.WorkspaceID {
			continue
		}

		select {
		case subscription.events <- event:
		default:
			subscription.missed = true
		}
	}
}

// Close ends every subscription and refuses new ones.
func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.closed = true

	for subscription := range h.subscribers {
		close(subscription.events)
		delete(h.subscribers, subscription)
	}
}
