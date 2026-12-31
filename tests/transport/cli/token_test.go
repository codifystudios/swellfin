package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/spf13/cobra"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/servicetokens"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/transport/cli"
	"github.com/codify-studios/swellfin/tests/dbq"
)

// emptyInstance gives the commands a schema of their own, because setup only
// works where nothing exists yet.
func emptyInstance(t *testing.T) *database.Store {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsed, err := url.Parse(databaseURL)
	if err != nil || parsed.Path != "/swellfin_test" {
		t.Fatal("CLI tests require swellfin_test database")
	}

	admin, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })

	// The name is generated here, so it can be part of the statement.
	schema := "cli_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})

	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	t.Setenv("SWELLFIN_DATABASE_URL", parsed.String())

	store, err := database.Open(t.Context(), parsed.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	dbq.Migrate(t.Context(), t, store.SQLDB())

	return store
}

func run(t *testing.T, cmd *cobra.Command, args ...string) (stdout, stderr string, err error) {
	t.Helper()

	var out, errOut bytes.Buffer

	cmd.SetArgs(args)
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err = cmd.ExecuteContext(t.Context())

	return out.String(), errOut.String(), err
}

func setup(t *testing.T, args ...string) (string, string, error) {
	t.Helper()

	return run(t, cli.NewSetupCommand(), append([]string{"--headless", "--slug", "tidefly"}, args...)...)
}

func tokenCount(t *testing.T, client *gorm.DB) int {
	t.Helper()

	count, err := dbq.Count[model.ServiceToken](client.WithContext(t.Context()))
	if err != nil {
		t.Fatal(err)
	}

	return count
}

func TestHeadlessSetup(t *testing.T) {
	store := emptyInstance(t)
	client := store.Session().ORM
	file := filepath.Join(t.TempDir(), "token")

	stdout, stderr, err := setup(t, "--token-name", "tidefly", "--token-role", "owner", "--token-file", file)
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}

	token := strings.TrimSpace(string(data))
	if info.Mode().Perm() != 0o600 || strings.Contains(stdout+stderr, token) {
		t.Fatalf("mode %v, output %q %q", info.Mode(), stdout, stderr)
	}

	if _, err := servicetokens.NewService(store).Authenticate(t.Context(), token); err != nil {
		t.Fatal(err)
	}

	users, err := dbq.Count[model.User](client.WithContext(t.Context()))
	if err != nil || users != 0 {
		t.Fatalf("users %d, %v", users, err)
	}

	event, err := dbq.Only[model.AuditEvent](client.WithContext(t.Context()))
	if err != nil || event.ActorType != model.ActorTypeSystem || event.ActorID != nil {
		t.Fatalf("audit %+v, %v", event, err)
	}

	second := filepath.Join(t.TempDir(), "token")
	if _, _, err := setup(t, "--token-name", "again", "--token-file", second); err == nil {
		t.Fatal("set up twice")
	}

	if _, err := os.Stat(second); !os.IsNotExist(err) || tokenCount(t, client) != 1 {
		t.Fatalf("a failed setup left something: %v", err)
	}
}

func TestHeadlessSetupKeepsExistingFiles(t *testing.T) {
	store := emptyInstance(t)
	client := store.Session().ORM
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"--token-name", "a", "--token-file", file},
		{"--token-name", "a", "--token-role", "root"},
		{"--token-name", "a", "--token-days", "366"},
		{"--token-name", "a", "--email", "a@example.com"},
		{},
	} {
		if _, _, err := setup(t, args...); err == nil {
			t.Fatalf("%v: accepted", args)
		}
	}

	data, err := os.ReadFile(file)
	if err != nil || string(data) != "keep" {
		t.Fatalf("file: %q, %v", data, err)
	}

	workspaces, err := dbq.Count[model.Workspace](client.WithContext(t.Context()))
	if err != nil || workspaces != 0 {
		t.Fatalf("workspaces %d, %v", workspaces, err)
	}
}

func TestTokenCommands(t *testing.T) {
	store := emptyInstance(t)
	tokens := servicetokens.NewService(store)
	if _, _, err := setup(t, "--token-name", "first"); err != nil {
		t.Fatal(err)
	}

	token := func(args ...string) (string, string, error) {
		return run(t, cli.NewTokenCommand(), append(args, "--workspace", "tidefly")...)
	}

	stdout, stderr, err := token("create", "--name", "second", "--role", "viewer")
	if err != nil {
		t.Fatal(err)
	}

	value := strings.TrimSpace(stdout)
	caller, err := tokens.Authenticate(t.Context(), value)
	if err != nil || strings.Contains(stderr, value) {
		t.Fatalf("token %v, stderr %q", err, stderr)
	}

	listed, _, err := token("list")
	if err != nil || !strings.Contains(listed, caller.ID.String()) || strings.Contains(listed, value) {
		t.Fatalf("list: %q, %v", listed, err)
	}

	if _, _, err := token("revoke", caller.ID.String()); err != nil {
		t.Fatal(err)
	}

	if _, err := tokens.Authenticate(t.Context(), value); err == nil {
		t.Fatal("revoked token works")
	}

	if _, _, err := run(t, cli.NewTokenCommand(), "list", "--workspace", "other"); err == nil {
		t.Fatal("unknown workspace accepted")
	}
}
