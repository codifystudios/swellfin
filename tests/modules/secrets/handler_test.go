package secrets_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/apitest"
	"github.com/codify-studios/swellfin/tests/dbq"
)

// The marker must never come back, neither as text nor encoded.
const marker = "do-not-echo-this-value"

var encodedMarker = base64.StdEncoding.EncodeToString([]byte(marker))

type fixture struct {
	*apitest.Env
	projectID, otherProjectID string
}

func newEncryption(t *testing.T) *encryption.Service {
	t.Helper()

	key := make([]byte, encryption.KeyBytes)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	data, err := json.Marshal(encryption.Keyring{
		FormatVersion: 1,
		KeyID:         "api-test",
		ActiveVersion: 1,
		Keys:          []encryption.KeyringEntry{{Version: 1, Key: base64.StdEncoding.EncodeToString(key)}},
	})
	if err != nil {
		t.Fatal(err)
	}

	provider, err := encryption.ParseLocalProvider(data)
	if err != nil {
		t.Fatal(err)
	}

	service, err := encryption.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}

	return service
}

func newFixture(t *testing.T, crypto *encryption.Service) fixture {
	t.Helper()

	env := apitest.New(t, func(api huma.API, store *database.Store, events *apitest.Events) {
		secrets.RegisterRoutes(api, secrets.NewService(store, crypto), events)
		projects.RegisterRoutes(api, projects.NewService(store, workspaces.NewService(store.Session())), events)
		environments.RegisterRoutes(api, environments.NewService(store, workspaces.NewService(store.Session())), events)
	})

	create := func(slug string) string {
		data := env.Call(t, env.OwnerID, http.MethodPost, env.Base()+"/projects",
			`{"name":"`+slug+`","slug":"`+slug+`"}`, http.StatusCreated, "")

		return apitest.Decode[struct{ ID string }](t, data).ID
	}
	f := fixture{Env: env, projectID: create("shop"), otherProjectID: create("blog")}
	// Only the secret operations are under test from here on.
	*env.Events = nil

	return f
}

func (f fixture) collection() string { return f.Base() + "/secrets" }

func createBody(name, value string) string {
	return `{"name":"` + name + `","valueBase64":"` + value + `"}`
}

func (f fixture) create(t *testing.T, query, name string) secrets.Summary {
	t.Helper()

	return apitest.Decode[secrets.Summary](t, f.Call(t, f.OwnerID, http.MethodPost, f.collection()+query,
		createBody(name, encodedMarker), http.StatusCreated, ""))
}

func (f fixture) secretCount(t *testing.T) int {
	t.Helper()

	count, err := dbq.Count[model.Secret](f.Store.Session().ORM.WithContext(t.Context()).Where("workspace_id = ?", f.WorkspaceID))
	if err != nil {
		t.Fatal(err)
	}

	return count
}

func requireNoValue(t *testing.T, data []byte) {
	t.Helper()

	if bytes.Contains(data, []byte(marker)) || bytes.Contains(data, []byte(encodedMarker[:16])) {
		t.Fatalf("response exposes the value: %s", data)
	}
}

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()

	logs := &bytes.Buffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	return logs
}

func TestSecretLifecycle(t *testing.T) {
	f := newFixture(t, newEncryption(t))
	logs := captureLogs(t)

	body := f.Call(t, f.AdminID, http.MethodPost, f.collection(), createBody("API_KEY", encodedMarker),
		http.StatusCreated, "")
	requireNoValue(t, body)
	created := apitest.Decode[secrets.Summary](t, body)
	item := f.collection() + "/" + created.ID

	change := `{"valueBase64":"` + encodedMarker + `"}`
	requireNoValue(t, f.Call(t, f.AdminID, http.MethodPut, item+"/value", change, http.StatusOK, ""))

	versions := f.Call(t, f.OwnerID, http.MethodGet, item+"/versions", "", http.StatusOK, "")
	requireNoValue(t, versions)
	if got := apitest.Decode[secrets.VersionsResponse](t, versions); len(got.Versions) != 2 {
		t.Fatalf("versions: %+v", got)
	}

	requireNoValue(t, f.Call(t, f.OwnerID, http.MethodGet, item, "", http.StatusOK, ""))
	list := f.Call(t, f.OwnerID, http.MethodGet, f.collection(), "", http.StatusOK, "")
	requireNoValue(t, list)
	if got := apitest.Decode[secrets.ListResponse](t, list); len(got.Secrets) != 1 {
		t.Fatalf("list: %+v", got)
	}

	f.Call(t, f.AdminID, http.MethodPost, item+"/disable", "", http.StatusOK, "")
	f.Call(t, f.AdminID, http.MethodPost, item+"/disable", "", http.StatusOK, "")
	f.Call(t, f.AdminID, http.MethodPost, item+"/enable", "", http.StatusOK, "")

	f.Call(t, f.AdminID, http.MethodDelete, item+"?confirmationName=API_KEY", "",
		http.StatusForbidden, "permission_denied")
	f.Call(t, f.OwnerID, http.MethodDelete, item+"?confirmationName=API_KEY", "", http.StatusConflict, "secret_conflict")
	f.Call(t, f.AdminID, http.MethodPost, item+"/disable", "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodDelete, item+"?confirmationName=WRONG", "", http.StatusBadRequest, "invalid_request")
	f.Call(t, f.OwnerID, http.MethodDelete, item+"?confirmationName=API_KEY", "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodGet, item, "", http.StatusNotFound, "secret_not_found")

	// create, update, disable, enable, disable, delete
	if want := slices.Repeat([]string{string(apitest.SecretChanged)}, 6); len(*f.Events) != len(want) {
		t.Fatalf("events: %v", *f.Events)
	}

	audit := slices.DeleteFunc(f.Audit(t), func(entry string) bool { return !strings.Contains(entry, " secret.") })
	wantAudit := []string{
		f.AdminID.String() + " secret.created",
		f.AdminID.String() + " secret.value.updated",
		f.AdminID.String() + " secret.disabled",
		f.AdminID.String() + " secret.enabled",
		f.AdminID.String() + " secret.disabled",
		f.OwnerID.String() + " secret.deleted",
	}
	if !slices.Equal(audit, wantAudit) {
		t.Fatalf("audit: %v", audit)
	}

	requireNoValue(t, logs.Bytes())
}

func TestSecretValueNeverEchoed(t *testing.T) {
	f := newFixture(t, newEncryption(t))
	logs := captureLogs(t)
	f.create(t, "", "TAKEN")

	for name, test := range map[string]struct {
		body   string
		status int
		code   string
	}{
		"bad base64":     {createBody("A", encodedMarker+"!"), http.StatusBadRequest, "invalid_request"},
		"line break":     {createBody("A", encodedMarker+`\n`), http.StatusBadRequest, "invalid_request"},
		"malformed JSON": {`{"name":"A","valueBase64":"` + encodedMarker, http.StatusBadRequest, ""},
		"wrong type":     {`{"name":"A","valueBase64":["` + encodedMarker + `"]}`, http.StatusUnprocessableEntity, ""},
		"unknown field": {
			`{"name":"A","valueBase64":"` + encodedMarker + `","extra":"` + marker + `"}`,
			http.StatusUnprocessableEntity, "",
		},
		"missing name":   {`{"valueBase64":"` + encodedMarker + `"}`, http.StatusUnprocessableEntity, ""},
		"invalid name":   {createBody("not valid", encodedMarker), http.StatusBadRequest, "invalid_request"},
		"duplicate name": {createBody("TAKEN", encodedMarker), http.StatusConflict, "secret_conflict"},
	} {
		t.Run(name, func(t *testing.T) {
			requireNoValue(t, f.Call(t, f.OwnerID, http.MethodPost, f.collection(), test.body, test.status, test.code))
		})
	}

	if len(*f.Events) != 1 || f.secretCount(t) != 1 {
		t.Fatalf("failed requests changed something: %v", *f.Events)
	}

	requireNoValue(t, logs.Bytes())
}

func TestSecretValueSize(t *testing.T) {
	f := newFixture(t, newEncryption(t))
	encode := func(size int) string { return base64.StdEncoding.EncodeToString(make([]byte, size)) }

	f.Call(t, f.OwnerID, http.MethodPost, f.collection(), createBody("LARGEST", encode(encryption.MaxSecretBytes)),
		http.StatusCreated, "")
	f.Call(t, f.OwnerID, http.MethodPost, f.collection(), createBody("TOO_LARGE", encode(encryption.MaxSecretBytes+1)),
		http.StatusBadRequest, "invalid_request")
	f.Call(t, f.OwnerID, http.MethodPost, f.collection(), createBody("EMPTY", ""), http.StatusCreated, "")
}

func TestSecretScope(t *testing.T) {
	f := newFixture(t, newEncryption(t))
	query := "?projectId=" + f.projectID
	created := f.create(t, query, "PROJECT_KEY")
	item := f.collection() + "/" + created.ID

	f.Call(t, f.OwnerID, http.MethodGet, item+query, "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodGet, item, "", http.StatusNotFound, "secret_not_found")
	f.Call(t, f.OwnerID, http.MethodGet, item+"?projectId="+f.otherProjectID, "",
		http.StatusNotFound, "secret_not_found")

	foreign := "/api/v1/workspaces/" + f.ForeignWorkspaceID.String() + "/secrets"
	f.Call(t, f.OutsiderID, http.MethodGet, foreign+"/"+created.ID, "", http.StatusNotFound, "secret_not_found")
	f.Call(t, f.OutsiderID, http.MethodGet, foreign+query, "", http.StatusNotFound, "secret_not_found")

	// A scope that cannot be read must not widen to a larger one.
	for _, broken := range []string{
		"?projectId=",
		"?projectId=" + uuid.Nil.String(),
		"?projectId=nope",
		"?projectID=" + f.projectID,
		query + "&environmentId=",
		query + "&environmentId=" + uuid.Nil.String(),
		"?environmentId=" + uuid.NewString(),
	} {
		t.Run(broken, func(t *testing.T) {
			status := http.StatusBadRequest
			if strings.Contains(broken, "projectID") || strings.Contains(broken, "nope") {
				status = http.StatusUnprocessableEntity
			}

			f.Call(t, f.OwnerID, http.MethodPost, f.collection()+broken, createBody("WIDE", encodedMarker), status, "")
			f.Call(t, f.OwnerID, http.MethodGet, f.collection()+broken, "", status, "")
		})
	}

	if count := f.secretCount(t); count != 1 {
		t.Fatalf("secrets: %d", count)
	}
}

func TestSecretRoles(t *testing.T) {
	f := newFixture(t, newEncryption(t))

	for _, user := range []uuid.UUID{f.MemberID, f.ViewerID, f.OutsiderID} {
		f.Call(t, user, http.MethodGet, f.collection(), "", http.StatusForbidden, "permission_denied")
		f.Call(t, user, http.MethodPost, f.collection(), createBody("A", encodedMarker),
			http.StatusForbidden, "permission_denied")
	}

	f.Call(t, uuid.Nil, http.MethodGet, f.collection(), "", http.StatusUnauthorized, "")

	if len(*f.Events) != 0 {
		t.Fatalf("events: %v", *f.Events)
	}
}

func TestSecretConflictsAndEncryption(t *testing.T) {
	f := newFixture(t, newEncryption(t))
	f.Call(t, f.OwnerID, http.MethodPost, f.Base()+"/projects/"+f.projectID+"/archive", "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodPost, f.collection()+"?projectId="+f.projectID, createBody("A", encodedMarker),
		http.StatusConflict, "secret_conflict")

	without := newFixture(t, nil)
	requireNoValue(t, without.Call(t, without.OwnerID, http.MethodPost, without.collection(),
		createBody("A", encodedMarker), http.StatusServiceUnavailable, "encryption_unavailable"))
}

func TestSecretEnvironmentScope(t *testing.T) {
	f := newFixture(t, newEncryption(t))
	project := "?projectId=" + f.projectID
	data := f.Call(t, f.OwnerID, http.MethodPost, f.Base()+"/projects/"+f.projectID+"/environments",
		`{"name":"Prod","slug":"prod"}`, http.StatusCreated, "")
	query := project + "&environmentId=" + apitest.Decode[struct{ ID string }](t, data).ID

	created := f.create(t, query, "ENV_KEY")
	if created.Scope != secrets.ScopeEnvironment {
		t.Fatalf("scope: %s", created.Scope)
	}

	item := f.collection() + "/" + created.ID
	f.Call(t, f.OwnerID, http.MethodGet, item+query, "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodGet, item+project, "", http.StatusNotFound, "secret_not_found")
	f.Call(t, f.OwnerID, http.MethodGet, item, "", http.StatusNotFound, "secret_not_found")
}
