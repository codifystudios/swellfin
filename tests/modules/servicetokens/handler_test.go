package servicetokens_test

import (
	"bytes"
	"crypto/sha256"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/servicetokens"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/tests/apitest"
	"github.com/codify-studios/swellfin/tests/dbq"
)

const newToken = `{"name":"tidefly","role":"member"}`

func newEnv(t *testing.T) *apitest.Env {
	t.Helper()

	return apitest.New(t, func(api huma.API, store *database.Store, _ *apitest.Events) {
		servicetokens.RegisterRoutes(api, servicetokens.NewService(store))
	})
}

func collection(env *apitest.Env) string { return env.Base() + "/service-tokens" }

func create(t *testing.T, env *apitest.Env, body string) servicetokens.CreateResponse {
	t.Helper()

	return apitest.Decode[servicetokens.CreateResponse](t,
		env.Call(t, env.OwnerID, http.MethodPost, collection(env), body, http.StatusCreated, ""))
}

func TestTokenIsShownOnceAndStoredAsHash(t *testing.T) {
	env := newEnv(t)
	logs := &bytes.Buffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	created := create(t, env, newToken)
	if !strings.HasPrefix(created.Token, security.ServiceTokenPrefix) {
		t.Fatal("unexpected token format")
	}

	record, err := dbq.Only[model.ServiceToken](env.Store.Session().ORM.WithContext(t.Context()).Where("workspace_id = ?", env.WorkspaceID))
	if err != nil {
		t.Fatal(err)
	}

	if digest := sha256.Sum256([]byte(created.Token)); !bytes.Equal(record.TokenHash, digest[:]) {
		t.Fatal("stored value is not the SHA-256 of the token")
	}

	item := collection(env) + "/" + created.ServiceToken.ID
	listed := env.Call(t, env.OwnerID, http.MethodGet, collection(env), "", http.StatusOK, "")
	revoked := env.Call(t, env.OwnerID, http.MethodDelete, item, "", http.StatusOK, "")
	again := env.Call(t, env.OwnerID, http.MethodDelete, item, "", http.StatusOK, "")

	first := apitest.Decode[servicetokens.Summary](t, revoked)
	second := apitest.Decode[servicetokens.Summary](t, again)
	if first.RevokedAt == nil || second.RevokedAt == nil || !first.RevokedAt.Equal(*second.RevokedAt) {
		t.Fatalf("revocation changed: %v, %v", first.RevokedAt, second.RevokedAt)
	}

	for _, data := range [][]byte{listed, revoked, logs.Bytes()} {
		if bytes.Contains(data, []byte(created.Token)) {
			t.Fatalf("token exposed: %s", data)
		}
	}

	want := []string{
		env.OwnerID.String() + " service_token.created",
		env.OwnerID.String() + " service_token.revoked",
	}
	if audit := env.Audit(t); !slices.Equal(audit, want) {
		t.Fatalf("audit: %v", audit)
	}
}

func TestTokenLifetime(t *testing.T) {
	env := newEnv(t)

	for body, days := range map[string]int{
		newToken: 90,
		`{"name":"a","role":"viewer","expiresInDays":1}`:  1,
		`{"name":"b","role":"admin","expiresInDays":365}`: 365,
	} {
		token := create(t, env, body).ServiceToken
		got := token.ExpiresAt.Sub(token.CreatedAt)
		if want := time.Duration(days) * 24 * time.Hour; got != want {
			t.Fatalf("%s: lifetime %s, want %s", body, got, want)
		}
	}
}

func TestTokenInput(t *testing.T) {
	env := newEnv(t)

	for body, status := range map[string]int{
		`{"name":"a","role":"owner"}`:                      http.StatusUnprocessableEntity,
		`{"name":"a","role":"member","expiresInDays":0}`:   http.StatusUnprocessableEntity,
		`{"name":"a","role":"member","expiresInDays":366}`: http.StatusUnprocessableEntity,
		`{"name":"a"}`:                  http.StatusUnprocessableEntity,
		`{"name":"  ","role":"member"}`: http.StatusBadRequest,
	} {
		env.Call(t, env.OwnerID, http.MethodPost, collection(env), body, status, "invalid_request")
	}

	if audit := env.Audit(t); len(audit) != 0 {
		t.Fatalf("audit: %v", audit)
	}
}

func TestOnlyOwnersManageTokens(t *testing.T) {
	env := newEnv(t)
	item := collection(env) + "/" + create(t, env, newToken).ServiceToken.ID

	for _, user := range []uuid.UUID{env.AdminID, env.MemberID, env.ViewerID, env.OutsiderID} {
		env.Call(t, user, http.MethodGet, collection(env), "", http.StatusForbidden, "permission_denied")
		env.Call(t, user, http.MethodPost, collection(env), newToken, http.StatusForbidden, "permission_denied")
		env.Call(t, user, http.MethodDelete, item, "", http.StatusForbidden, "permission_denied")
	}

	env.Call(t, uuid.Nil, http.MethodGet, collection(env), "", http.StatusUnauthorized, "unauthenticated")
}

func TestTokensStayInTheirWorkspace(t *testing.T) {
	env := newEnv(t)
	id := create(t, env, newToken).ServiceToken.ID
	foreign := "/api/v1/workspaces/" + env.ForeignWorkspaceID.String() + "/service-tokens"

	env.Call(t, env.OutsiderID, http.MethodDelete, foreign+"/"+id, "", http.StatusNotFound, "service_token_not_found")

	listed := apitest.Decode[servicetokens.ListResponse](t,
		env.Call(t, env.OutsiderID, http.MethodGet, foreign, "", http.StatusOK, ""))
	if len(listed.ServiceTokens) != 0 {
		t.Fatalf("foreign list: %+v", listed)
	}
}

// A revocation answers with the token as it is stored.
func TestRevocationReturnsTheStoredToken(t *testing.T) {
	env := newEnv(t)
	created := create(t, env, newToken)

	revoked := apitest.Decode[servicetokens.Summary](t,
		env.Call(t, env.OwnerID, http.MethodDelete, collection(env)+"/"+created.ServiceToken.ID, "", http.StatusOK, ""))

	listed := apitest.Decode[servicetokens.ListResponse](t,
		env.Call(t, env.OwnerID, http.MethodGet, collection(env), "", http.StatusOK, ""))
	if len(listed.ServiceTokens) != 1 {
		t.Fatalf("listed %d tokens", len(listed.ServiceTokens))
	}

	stored := listed.ServiceTokens[0]
	if revoked.RevokedAt == nil || stored.RevokedAt == nil || !revoked.RevokedAt.Equal(*stored.RevokedAt) {
		t.Errorf("revoked at %v, stored %v", revoked.RevokedAt, stored.RevokedAt)
	}
}
