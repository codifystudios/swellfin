package faultdb_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

// Rules have to see the audit inserts of GORM, including empty references.
func TestFaultsSeeGORMInserts(t *testing.T) {
	url := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	if !strings.Contains(url, "/swellfin_test?") {
		t.Fatal("tests require the swellfin_test database")
	}

	store, faults := faultdb.Open(context.Background(), t, url)
	t.Cleanup(func() { _ = store.Close() })

	injected := errors.New("injected")

	var seen []faultdb.AuditRow

	faults.FailAudit(func(row faultdb.AuditRow) error {
		seen = append(seen, row)

		return injected
	})

	workspaceID, resourceID := uuid.New(), uuid.New()

	for _, event := range []model.AuditEvent{
		{ID: uuid.New(), WorkspaceID: &workspaceID, ResourceID: &resourceID, ActorType: model.ActorTypeSystem, Action: "test.full", ResourceType: "test", Outcome: model.OutcomeSuccess},
		{ID: uuid.New(), ActorType: model.ActorTypeSystem, Action: "test.empty", ResourceType: "test", Outcome: model.OutcomeSuccess},
	} {
		if err := store.ORM(t.Context()).Create(&event).Error; !errors.Is(err, injected) {
			t.Fatalf("%s: got %v", event.Action, err)
		}
	}

	want := []faultdb.AuditRow{
		{Action: "test.full", WorkspaceID: workspaceID, ResourceID: resourceID},
		{Action: "test.empty"},
	}
	if len(seen) != 2 || seen[0] != want[0] || seen[1] != want[1] {
		t.Fatalf("rules saw %+v", seen)
	}
}
