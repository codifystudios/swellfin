package targets_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/deploymenttarget"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/environment"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
	"github.com/codify-studios/swellfin/tests/apitest"
)

// probe keeps what was published, can look at the database at that moment and
// always fails: a committed change must not fail with it.
type probe struct {
	published []realtime.WorkspaceEventType
	observe   func()
}

func (p *probe) PublishWorkspaceEvent(_ uuid.UUID, event realtime.WorkspaceEventType) error {
	p.published = append(p.published, event)
	if p.observe != nil {
		p.observe()
	}

	return errors.New("publication failed")
}

func TestTargetChangesAreAtomicAndAnnouncedAfterCommit(t *testing.T) {
	events := &probe{}
	env := apitest.New(t, func(api huma.API, client *ent.Client, _ *apitest.Events) {
		members := workspaces.NewService(client)
		targets.RegisterRoutes(api, targets.NewService(client, members), events)
		projects.RegisterRoutes(api, projects.NewService(client, members), events)
		environments.RegisterRoutes(api, environments.NewService(client, members), events)
	})

	failAudit := false
	env.Client.AuditEvent.Use(func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(ctx context.Context, mutation ent.Mutation) (ent.Value, error) {
			if failAudit {
				return nil, errors.New("audit persistence failed")
			}

			return next.Mutate(ctx, mutation)
		})
	})

	create := func(path, body string) string {
		data := env.Call(t, env.OwnerID, http.MethodPost, path, body, http.StatusCreated, "")

		return apitest.Decode[struct{ ID string }](t, data).ID
	}

	projectID := create(env.Base()+"/projects", `{"name":"Shop","slug":"shop"}`)
	environments := env.Base() + "/projects/" + projectID + "/environments"
	environmentID := create(environments, `{"name":"Prod","slug":"prod"}`)
	binding := environments + "/" + environmentID + "/target"

	// state is what another connection sees: name, archived and bound.
	state := func(id uuid.UUID) (string, bool, bool) {
		target, err := env.Client.DeploymentTarget.Query().Where(deploymenttarget.IDEQ(id)).Only(t.Context())
		if ent.IsNotFound(err) {
			return "", false, false
		}

		if err != nil {
			t.Fatal(err)
		}

		bound, err := env.Client.Environment.Query().
			Where(environment.DeploymentTargetIDEQ(id)).Exist(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		return target.Name, target.ArchivedAt != nil, bound
	}

	var id uuid.UUID

	// change fails as a whole without its audit event, and is committed by the
	// time it is announced.
	change := func(method, path, body string, status int, event realtime.WorkspaceEventType, applied func() bool) []byte {
		t.Helper()

		published := len(events.published)

		failAudit = true
		env.Call(t, env.OwnerID, method, path, body, http.StatusInternalServerError, "internal_error")
		failAudit = false

		if len(events.published) != published || applied() {
			t.Fatalf("%s: a failed change was kept or announced", event)
		}

		visible := false
		events.observe = func() { visible = applied() }
		data := env.Call(t, env.OwnerID, method, path, body, status, "")
		events.observe = nil

		if len(events.published) != published+1 || events.published[published] != event || !visible {
			t.Fatalf("%s: announced %v, committed before: %t", event, events.published[published:], visible)
		}

		return data
	}

	collection := env.Base() + "/targets"
	exists := func() bool {
		count, err := env.Client.DeploymentTarget.Query().
			Where(deploymenttarget.WorkspaceIDEQ(env.WorkspaceID)).Count(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		return count == 1
	}
	data := change(http.MethodPost, collection, newTarget, http.StatusCreated, realtime.EventTargetCreated, exists)
	id = uuid.MustParse(apitest.Decode[targets.Summary](t, data).ID)
	item := collection + "/" + id.String()

	named := func() bool { name, _, _ := state(id); return name == "Node" }
	change(http.MethodPut, item, `{"name":"Node","slug":"host","description":""}`,
		http.StatusOK, realtime.EventTargetUpdated, named)

	bound := func() bool { _, _, bound := state(id); return bound }
	unbound := func() bool { return !bound() }
	body := `{"targetId":"` + id.String() + `"}`
	change(http.MethodPut, binding, body, http.StatusOK, realtime.EventEnvironmentTargetBound, bound)

	// Repeating it, or archiving a target in use, changes nothing.
	published := len(events.published)
	env.Call(t, env.OwnerID, http.MethodPut, binding, body, http.StatusOK, "")
	env.Call(t, env.OwnerID, http.MethodPost, item+"/archive", "", http.StatusConflict, "target_conflict")

	if len(events.published) != published {
		t.Fatalf("announced without a change: %v", events.published[published:])
	}

	change(http.MethodDelete, binding, "", http.StatusOK, realtime.EventEnvironmentTargetUnbound, unbound)

	archived := func() bool { _, archived, _ := state(id); return archived }
	restored := func() bool { return !archived() }
	change(http.MethodPost, item+"/archive", "", http.StatusOK, realtime.EventTargetArchived, archived)
	env.Call(t, env.OwnerID, http.MethodPut, binding, body, http.StatusConflict, "environment_conflict")
	change(http.MethodPost, item+"/restore", "", http.StatusOK, realtime.EventTargetRestored, restored)
}
