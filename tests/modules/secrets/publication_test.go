package secrets_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/secret"
	"github.com/codify-studios/swellfin/tests/apitest"
)

// failingPublisher sees what is committed when it is called and then fails.
type failingPublisher struct {
	t         *testing.T
	client    *ent.Client
	committed int
}

func (p *failingPublisher) PublishSecretChanged(workspaceID uuid.UUID) error {
	count, err := p.client.Secret.Query().Where(secret.WorkspaceIDEQ(workspaceID)).Count(p.t.Context())
	if err != nil {
		p.t.Error(err)
	}
	p.committed = count

	return errors.New("publication failed")
}

func TestSecretIsAnnouncedAfterCommitAndSurvivesFailure(t *testing.T) {
	publisher := &failingPublisher{t: t}
	service := newEncryption(t)
	env := apitest.New(t, func(api huma.API, store *database.Store, _ *apitest.Events) {
		publisher.client = store.Client
		secrets.RegisterRoutes(api, secrets.NewService(store, service), publisher)
	})

	env.Call(t, env.OwnerID, http.MethodPost, env.Base()+"/secrets", createBody("A", encodedMarker),
		http.StatusCreated, "")

	if publisher.committed != 1 {
		t.Fatalf("secrets visible at publication: %d", publisher.committed)
	}
}
