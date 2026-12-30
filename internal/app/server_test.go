package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/centrifugal/centrifuge-go"
	"github.com/google/uuid"
	"go.uber.org/fx"

	"github.com/codify-studios/swellfin/internal/platform/config"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/project"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/servicetoken"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

const serverTestPassword = "integration-test-password"

func TestServerGraph(t *testing.T) {
	for _, headless := range []bool{false, true} {
		err := fx.ValidateApp(serverOptions(
			config.Config{Headless: headless},
			serverResources{},
			make(serveErrors, 1),
		))
		if err != nil {
			t.Fatalf("headless %t: %v", headless, err)
		}
	}
}

func serverTestConfig(t *testing.T) config.Config {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	valkeyURL := os.Getenv("SWELLFIN_TEST_VALKEY_URL")
	if databaseURL == "" || valkeyURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL and SWELLFIN_TEST_VALKEY_URL are not set")
	}

	parsed, err := url.Parse(databaseURL)
	if err != nil || parsed.Path != "/swellfin_test" {
		t.Fatal("server tests require swellfin_test database")
	}

	keyring := t.TempDir() + "/keyring.json"
	if err := encryption.CreateKeyring(keyring, "server-test"); err != nil {
		t.Fatal(err)
	}

	return config.Config{
		DatabaseURL: databaseURL,
		ValkeyURL:   valkeyURL,
		HTTPAddress: freeAddress(t),
		Secrets: config.SecretsConfig{
			Provider:    "local",
			KeyringFile: keyring,
		},
	}
}

func freeAddress(t *testing.T) string {
	t.Helper()

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	return address
}

// createServerTestUser returns the email and workspace of a new owner. It does
// not use auth.Setup, which only works on an empty instance.
func createServerTestUser(t *testing.T, databaseURL string) (string, uuid.UUID) {
	t.Helper()

	store, err := database.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	hash, err := security.HashPassword(serverTestPassword)
	if err != nil {
		t.Fatal(err)
	}

	userID, workspaceID := uuid.New(), uuid.New()
	email := userID.String() + "@example.com"

	err = database.WithTx(t.Context(), store.Client, func(client *ent.Client) error {
		if _, err := client.User.Create().
			SetID(userID).
			SetEmail(email).
			SetDisplayName("Server Test").
			SetPasswordHash(hash).
			Save(t.Context()); err != nil {
			return err
		}

		if _, err := client.Workspace.Create().
			SetID(workspaceID).
			SetName("Server Test").
			SetSlug("test-" + workspaceID.String()).
			Save(t.Context()); err != nil {
			return err
		}

		_, err := client.WorkspaceMembership.Create().
			SetUserID(userID).
			SetWorkspaceID(workspaceID).
			SetRole(workspacemembership.RoleOwner).
			Save(t.Context())

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		ctx := context.Background()
		client := store.Client

		_, projectErr := client.Project.Delete().
			Where(project.WorkspaceIDEQ(workspaceID)).Exec(ctx)
		_, auditErr := client.AuditEvent.Delete().
			Where(auditevent.WorkspaceIDEQ(workspaceID)).Exec(ctx)
		_, tokenErr := client.ServiceToken.Delete().
			Where(servicetoken.WorkspaceIDEQ(workspaceID)).Exec(ctx)
		_, memberErr := client.WorkspaceMembership.Delete().
			Where(workspacemembership.WorkspaceIDEQ(workspaceID)).Exec(ctx)
		workspaceErr := client.Workspace.DeleteOneID(workspaceID).Exec(ctx)
		userErr := client.User.DeleteOneID(userID).Exec(ctx)

		for _, err := range []error{projectErr, auditErr, tokenErr, memberErr, workspaceErr, userErr} {
			if err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})

	return email, workspaceID
}

func waitUntilReady(t *testing.T, address string, result <-chan error) {
	t.Helper()

	deadline := time.Now().Add(30 * time.Second)

	for time.Now().Before(deadline) {
		select {
		case err := <-result:
			t.Fatalf("server stopped early: %v", err)
		default:
		}

		request, err := http.NewRequestWithContext(
			t.Context(), http.MethodGet, "http://"+address+"/readyz", nil,
		)
		if err != nil {
			t.Fatal(err)
		}

		response, err := http.DefaultClient.Do(request)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}

		time.Sleep(50 * time.Millisecond)
	}

	t.Fatal("server did not become ready")
}

func loginCookie(t *testing.T, address, email string) string {
	t.Helper()

	body, err := json.Marshal(map[string]string{
		"email":    email,
		"password": serverTestPassword,
	})
	if err != nil {
		t.Fatal(err)
	}

	request, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"http://"+address+"/api/auth/login",
		strings.NewReader(string(body)),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()

	cookies := response.Cookies()
	if response.StatusCode != http.StatusOK || len(cookies) != 1 {
		t.Fatalf("login failed: HTTP %d", response.StatusCode)
	}

	return cookies[0].Name + "=" + cookies[0].Value
}

func TestRunServerIntegration(t *testing.T) {
	cfg := serverTestConfig(t)
	email, workspaceID := createServerTestUser(t, cfg.DatabaseURL)

	ctx, stop := context.WithCancel(t.Context())
	defer stop()

	result := make(chan error, 1)
	go func() { result <- RunServer(ctx, cfg) }()

	waitUntilReady(t, cfg.HTTPAddress, result)

	cookie := loginCookie(t, cfg.HTTPAddress, email)

	client := centrifuge.NewJsonClient(
		"ws://"+cfg.HTTPAddress+"/ws",
		centrifuge.Config{
			Header: http.Header{
				"Cookie": []string{cookie},
				"Origin": []string{"http://" + cfg.HTTPAddress},
			},
		},
	)
	defer client.Close()

	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}

	data, err := json.Marshal(map[string]uuid.UUID{"workspaceId": workspaceID})
	if err != nil {
		t.Fatal(err)
	}

	rpcCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Fails with an internal error if the router lacks the secret service.
	if _, err := client.RPC(rpcCtx, "secret.list", data); err != nil {
		t.Fatalf("list secrets: %v", err)
	}

	reply, err := client.RPC(rpcCtx, "workspace.list", []byte("{}"))
	if err != nil {
		t.Fatalf("list workspaces over RPC: %v", err)
	}

	// Both APIs answer the same; the HTTP body ends with a newline.
	if got := getWorkspaces(t, cfg.HTTPAddress, cookie); !bytes.Equal(bytes.TrimSpace(got), reply.Data) {
		t.Fatalf("HTTP %s differs from RPC %s", got, reply.Data)
	}

	requireProjectEvent(t, client, cfg.HTTPAddress, cookie, workspaceID)
	requireServiceToken(t, cfg.HTTPAddress, cookie, workspaceID)

	client.Close()
	stop()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(40 * time.Second):
		t.Fatal("server did not stop")
	}
}

func TestRunServerAddressInUse(t *testing.T) {
	cfg := serverTestConfig(t)

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", cfg.HTTPAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	err = RunServer(ctx, cfg)
	if err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("expected address error, got %v", err)
	}
}

// getWorkspaces calls the HTTP API with the session of the dashboard.
func getWorkspaces(t *testing.T, address, cookie string) []byte {
	t.Helper()

	request, err := http.NewRequestWithContext(
		t.Context(), http.MethodGet, "http://"+address+"/api/v1/workspaces", nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Cookie", cookie)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()

	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("list workspaces: HTTP %d %v: %s", response.StatusCode, err, body)
	}

	return body
}

// requireProjectEvent checks that a change over HTTP reaches open dashboards.
func requireProjectEvent(
	t *testing.T,
	client *centrifuge.Client,
	address, cookie string,
	workspaceID uuid.UUID,
) {
	t.Helper()

	subscription, err := client.NewSubscription(realtime.WorkspaceChannel(workspaceID))
	if err != nil {
		t.Fatal(err)
	}

	subscribed := make(chan struct{}, 1)
	events := make(chan string, 1)
	subscription.OnSubscribed(func(centrifuge.SubscribedEvent) { subscribed <- struct{}{} })
	subscription.OnPublication(func(event centrifuge.PublicationEvent) { events <- string(event.Data) })

	if err := subscription.Subscribe(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-subscribed:
	case <-time.After(10 * time.Second):
		t.Fatal("subscription not confirmed")
	}

	request, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"http://"+address+"/api/v1/workspaces/"+workspaceID.String()+"/projects",
		strings.NewReader(`{"name":"Event","slug":"event"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cookie", cookie)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()

	if response.StatusCode != http.StatusCreated {
		t.Fatalf("create project: HTTP %d", response.StatusCode)
	}

	select {
	case event := <-events:
		if event != `{"type":"project.created"}` {
			t.Fatalf("unexpected event %s", event)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no project event")
	}
}
