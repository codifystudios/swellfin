package environments

import (
	"context"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func openEnvironmentTest(
	t *testing.T,
) (context.Context, *database.Store, *ent.Client, string) {
	t.Helper()

	ctx, store, client, hash, _ := openFaultyEnvironmentTest(t)

	return ctx, store, client, hash
}

// openFaultyEnvironmentTest also returns the rules that make audit writes fail.
func openFaultyEnvironmentTest(
	t *testing.T,
) (context.Context, *database.Store, *ent.Client, string, *faultdb.Faults) {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsedURL, err := url.Parse(databaseURL)
	if err != nil || parsedURL.Path != "/swellfin_test" {
		t.Fatal("environment tests require swellfin_test database")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		60*time.Second,
	)
	t.Cleanup(cancel)

	store, faults := faultdb.Open(ctx, t, databaseURL)

	t.Cleanup(func() {
		store.Close()
	})

	hash, err := security.HashPassword(
		"integration-test-password",
	)
	if err != nil {
		t.Fatal(err)
	}

	return ctx, store, store.Client, hash, faults
}
