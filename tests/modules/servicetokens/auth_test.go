package servicetokens_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/modules/servicetokens"
	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/servicetoken"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/tests/apitest"
)

func newFullEnv(t *testing.T) *apitest.Env {
	t.Helper()

	return apitest.New(t, func(api huma.API, store *database.Store, events *apitest.Events) {
		members := workspaces.NewService(store.Session())
		workspaces.RegisterRoutes(api, members)
		projects.RegisterRoutes(api, projects.NewService(store, members), events)
		targets.RegisterRoutes(api, targets.NewService(store, members), events)
		environments.RegisterRoutes(api, environments.NewService(store, members), events)
		// Without encryption: roles are checked before it is needed.
		secrets.RegisterRoutes(api, secrets.NewService(store, nil), events)
		servicetokens.RegisterRoutes(api, servicetokens.NewService(store))
	})
}

func issue(t *testing.T, env *apitest.Env, role string) servicetokens.CreateResponse {
	t.Helper()

	return create(t, env, `{"name":"`+role+`","role":"`+role+`"}`)
}

func id(t *testing.T, data []byte) string {
	t.Helper()

	return apitest.Decode[struct{ ID string }](t, data).ID
}

const shop = `{"name":"Shop","slug":"shop"}`

func TestServiceRoles(t *testing.T) {
	env := newFullEnv(t)
	viewer, member, admin := issue(t, env, "viewer").Token, issue(t, env, "member").Token, issue(t, env, "admin").Token

	env.CallToken(t, viewer, http.MethodGet, env.Base()+"/projects", "", http.StatusOK, "")
	env.CallToken(t, viewer, http.MethodPost, env.Base()+"/projects", shop, http.StatusForbidden, "permission_denied")

	project := env.Base() + "/projects/" +
		id(t, env.CallToken(t, member, http.MethodPost, env.Base()+"/projects", shop, http.StatusCreated, ""))
	env.CallToken(t, member, http.MethodGet, env.Base()+"/secrets", "", http.StatusForbidden, "permission_denied")
	env.CallToken(t, admin, http.MethodGet, env.Base()+"/secrets", "", http.StatusOK, "")

	// Reserved for owners, which no token is.
	env.CallToken(t, admin, http.MethodPost, project+"/archive", "", http.StatusOK, "")
	env.CallToken(t, admin, http.MethodDelete, project+"?confirmationSlug=shop", "",
		http.StatusForbidden, "permission_denied")
}

func TestServiceCannotManageTokens(t *testing.T) {
	env := newFullEnv(t)
	created := issue(t, env, "admin")
	item := collection(env) + "/" + created.ServiceToken.ID

	env.CallToken(t, created.Token, http.MethodGet, collection(env), "", http.StatusForbidden, "permission_denied")
	env.CallToken(t, created.Token, http.MethodPost, collection(env), newToken,
		http.StatusForbidden, "permission_denied")
	env.CallToken(t, created.Token, http.MethodDelete, item, "", http.StatusForbidden, "permission_denied")
}

func TestServiceStaysInItsWorkspace(t *testing.T) {
	env := newFullEnv(t)
	token := issue(t, env, "admin").Token
	foreign := "/api/v1/workspaces/" + env.ForeignWorkspaceID.String()

	for _, path := range []string{"/projects", "/targets", "/secrets"} {
		env.CallToken(t, token, http.MethodGet, foreign+path, "", http.StatusForbidden, "permission_denied")
	}

	listed := apitest.Decode[struct{ Workspaces []workspaces.Summary }](t,
		env.CallToken(t, token, http.MethodGet, "/api/v1/workspaces", "", http.StatusOK, ""))
	if len(listed.Workspaces) != 1 || listed.Workspaces[0].ID != env.WorkspaceID.String() ||
		listed.Workspaces[0].Role != "admin" {
		t.Fatalf("workspaces: %+v", listed.Workspaces)
	}
}

func TestRejectedCredentials(t *testing.T) {
	env := newFullEnv(t)
	created := issue(t, env, "admin")
	path := env.Base() + "/projects"
	unknown, _ := security.GenerateServiceToken()

	// An owner's session next to a bad token must not help.
	cookie := "swellfin_session=" + env.OwnerID.String()
	for _, header := range []string{
		"Bearer " + unknown.Reveal(),
		"Bearer " + created.Token + "x",
		"Bearer " + strings.TrimPrefix(created.Token, security.ServiceTokenPrefix),
		"Bearer " + env.OwnerID.String(),
		"Bearer",
		"Basic " + created.Token,
	} {
		env.Send(t, http.Header{"Authorization": {header}, "Cookie": {cookie}}, http.MethodGet, path, "",
			http.StatusUnauthorized, "unauthenticated")
	}

	env.CallToken(t, created.Token, http.MethodGet, path, "", http.StatusOK, "")
	env.Call(t, env.OwnerID, http.MethodDelete, collection(env)+"/"+created.ServiceToken.ID, "", http.StatusOK, "")
	env.CallToken(t, created.Token, http.MethodGet, path, "", http.StatusUnauthorized, "unauthenticated")
}

func TestExpiredToken(t *testing.T) {
	env := newFullEnv(t)
	token, digest := security.GenerateServiceToken()
	now := time.Now()

	record, err := env.Client.ServiceToken.Create().
		SetWorkspaceID(env.WorkspaceID).
		SetName("expired").
		SetRole(model.RoleAdmin).
		SetTokenHash(digest[:]).
		SetCreatedBy(env.OwnerID).
		SetCreatedAt(now.Add(-2 * time.Hour)).
		SetExpiresAt(now.Add(-time.Hour)).
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	env.CallToken(t, token.Reveal(), http.MethodGet, env.Base()+"/projects", "",
		http.StatusUnauthorized, "unauthenticated")
	requireNoRole(t, env, record.ID)
}

// requireNoRole checks the lookup the services use, so that a request which
// authenticated before a revocation or expiry gets nothing either.
func requireNoRole(t *testing.T, env *apitest.Env, tokenID uuid.UUID) {
	t.Helper()

	_, err := workspaces.Role(t.Context(), env.Store.Session(), principal.Service(tokenID), env.WorkspaceID, workspaces.NoLock)
	if err != workspaces.ErrAccessDenied {
		t.Fatalf("role lookup: %v", err)
	}
}

func TestRevokedTokenHasNoRole(t *testing.T) {
	env := newFullEnv(t)
	created := issue(t, env, "admin")
	tokenID := uuid.MustParse(created.ServiceToken.ID)

	env.Call(t, env.OwnerID, http.MethodDelete, collection(env)+"/"+created.ServiceToken.ID, "", http.StatusOK, "")
	requireNoRole(t, env, tokenID)
}

// Archiving a target also revokes its open enrollment tokens, with an audit
// event of its own.
func TestServiceAudit(t *testing.T) {
	env := newFullEnv(t)
	created := issue(t, env, "admin")
	targetID := id(t, env.CallToken(t, created.Token, http.MethodPost, env.Base()+"/targets",
		`{"name":"Host","slug":"host","provider":"docker"}`, http.StatusCreated, ""))

	_, err := env.Client.AgentEnrollmentToken.Create().
		SetTargetID(uuid.MustParse(targetID)).
		SetCreatedBy(env.OwnerID).
		SetTokenHash(make([]byte, 32)).
		SetExpiresAt(time.Now().Add(10 * time.Minute)).
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	env.CallToken(t, created.Token, http.MethodPost, env.Base()+"/targets/"+targetID+"/archive", "",
		http.StatusOK, "")

	records, err := env.Client.AuditEvent.Query().
		Where(
			auditevent.WorkspaceIDEQ(env.WorkspaceID),
			auditevent.ActorTypeEQ(model.ActorTypeService),
		).All(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	var actions []string
	for _, record := range records {
		if record.ActorID == nil || record.ActorID.String() != created.ServiceToken.ID {
			t.Fatalf("actor: %v", record.ActorID)
		}

		actions = append(actions, record.Action)
	}

	slices.Sort(actions)
	want := []string{"agent.enrollment_token.revoked", "target.archived", "target.created"}
	if !slices.Equal(actions, want) {
		t.Fatalf("actions: %v", actions)
	}
}

func TestOwnerTokenFromTheCommandLine(t *testing.T) {
	env := newFullEnv(t)
	tokens := servicetokens.NewService(env.Store)

	workspace, err := env.Client.Workspace.Get(t.Context(), env.WorkspaceID)
	if err != nil {
		t.Fatal(err)
	}

	created, err := tokens.OperatorCreate(t.Context(), workspace.Slug,
		servicetokens.CreateInput{Name: "operator", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	owner := created.Token.Reveal()

	if stored, err := env.Client.ServiceToken.Query().Where(servicetoken.NameEQ("operator"), servicetoken.WorkspaceIDEQ(env.WorkspaceID)).
		Only(t.Context()); err != nil || stored.CreatedBy != nil {
		t.Fatalf("creator of an operator token: %v, %v", stored.CreatedBy, err)
	}

	// What is reserved for owners, apart from managing tokens.
	project := env.Base() + "/projects/" +
		id(t, env.CallToken(t, owner, http.MethodPost, env.Base()+"/projects", shop, http.StatusCreated, ""))
	env.CallToken(t, owner, http.MethodPost, project+"/archive", "", http.StatusOK, "")
	env.CallToken(t, owner, http.MethodDelete, project+"?confirmationSlug=shop", "", http.StatusOK, "")

	env.CallToken(t, owner, http.MethodPost, collection(env), newToken, http.StatusForbidden, "permission_denied")

	// Not even an owner of the workspace gets an owner token over the API.
	_, err = tokens.Create(t.Context(), principal.User(env.OwnerID), env.WorkspaceID,
		servicetokens.CreateInput{Name: "api", Role: "owner"})
	if err != servicetokens.ErrInvalidInput {
		t.Fatalf("owner token over the API: %v", err)
	}
}
