package secrets_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/apitest"
	"github.com/codify-studios/swellfin/tests/rowlock"
)

// ownKeyEncryption uses a key ID that no other test counts references of.
func ownKeyEncryption(t *testing.T) (*encryption.Service, string) {
	t.Helper()

	key := make([]byte, encryption.KeyBytes)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	keyID := "stored-test-" + uuid.NewString()

	data, err := json.Marshal(encryption.Keyring{
		FormatVersion: 1,
		KeyID:         keyID,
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

	return service, keyID
}

// A key may only be retired when nothing refers to it, so the counts must be
// right in every workspace.
func TestKeyUsageCountsEveryWorkspace(t *testing.T) {
	crypto, keyID := ownKeyEncryption(t)
	f := newFixture(t, crypto)

	f.create(t, "", "FIRST")
	f.create(t, "", "SECOND")
	f.Call(t, f.OutsiderID, http.MethodPost, "/api/v1/workspaces/"+f.ForeignWorkspaceID.String()+"/secrets",
		createBody("FOREIGN", encodedMarker), http.StatusCreated, "")

	maintenance := secrets.NewMaintenanceService(f.Store, crypto)

	for _, test := range []struct {
		name      string
		workspace uuid.UUID
		want      int64
	}{
		{"all workspaces", uuid.Nil, 3},
		{"one workspace", f.WorkspaceID, 2},
		{"another workspace", f.ForeignWorkspaceID, 1},
	} {
		usage, err := maintenance.KeyUsage(t.Context(), test.workspace)
		if err != nil {
			t.Fatal(err)
		}

		var found []secrets.KeyUsage

		for _, entry := range usage {
			if entry.KeyID == keyID {
				found = append(found, entry)
			}
		}

		if len(found) != 1 || found[0].Provider != "local" || found[0].KeyVersion != 1 || found[0].References != test.want {
			t.Errorf("%s: %+v", test.name, found)

			continue
		}

		count, err := maintenance.CountKeyReferences(t.Context(), secrets.KeySelection{
			WorkspaceID: test.workspace, Provider: "local", KeyID: keyID, KeyVersion: 1,
		})
		if err != nil || int64(count) != test.want {
			t.Errorf("%s: counted %d, %v", test.name, count, err)
		}
	}
}

// A change answers with the secret as it is stored.
func TestSecretChangesReturnTheStoredSecret(t *testing.T) {
	f := newFixture(t, newEncryption(t))
	item := f.collection() + "/" + f.create(t, "", "API_KEY").ID

	change := func(method, path, body string) secrets.Summary {
		t.Helper()

		answer := f.Call(t, f.OwnerID, method, path, body, http.StatusOK, "")
		stored := f.Call(t, f.OwnerID, http.MethodGet, item, "", http.StatusOK, "")

		if string(answer) != string(stored) {
			t.Fatalf("%s %s answered %s, stored is %s", method, path, answer, stored)
		}

		return apitest.Decode[secrets.Summary](t, answer)
	}

	if got := change(http.MethodPut, item+"/value", `{"valueBase64":"`+encodedMarker+`"}`); got.LatestVersion != 2 {
		t.Errorf("version %d", got.LatestVersion)
	}

	if got := change(http.MethodPost, item+"/disable", ""); got.DisabledAt == nil {
		t.Error("secret was not disabled")
	}

	if got := change(http.MethodPost, item+"/enable", ""); got.DisabledAt != nil {
		t.Error("secret was not enabled")
	}
}

// Writes lock project, environment and secret, reads share the project, and a
// rewrap locks the version.
func TestSecretOperationsLockTheirRows(t *testing.T) {
	crypto := newEncryption(t)
	f := newFixture(t, crypto)

	environmentID := apitest.Decode[struct{ ID string }](t, f.Call(t, f.OwnerID, http.MethodPost,
		f.Base()+"/projects/"+f.projectID+"/environments", `{"name":"Prod","slug":"prod"}`, http.StatusCreated, "")).ID

	scope := secrets.Scope{
		WorkspaceID:   f.WorkspaceID,
		ProjectID:     uuid.MustParse(f.projectID),
		EnvironmentID: uuid.MustParse(environmentID),
	}
	owner := principal.User(f.OwnerID)
	service := secrets.NewService(f.Store, crypto)

	created, err := service.Create(t.Context(), owner, scope, secrets.CreateInput{Name: "LOCKED", Value: []byte("one")})
	if err != nil {
		t.Fatal(err)
	}

	secretID := uuid.MustParse(created.ID)

	versions, err := service.ListVersions(t.Context(), owner, scope, secretID)
	if err != nil {
		t.Fatal(err)
	}

	versionID := uuid.MustParse(versions[0].ID)

	write := func() error {
		_, err := service.UpdateValue(t.Context(), owner, scope, secretID, secrets.UpdateValueInput{Value: []byte("two")})

		return err
	}

	for _, test := range []struct {
		name, table, hold, waiting string
		id                         uuid.UUID
		operation                  func() error
	}{
		{"write locks the project", "projects", "FOR KEY SHARE", "FOR UPDATE", scope.ProjectID, write},
		{"write locks the environment", "environments", "FOR KEY SHARE", "FOR UPDATE", scope.EnvironmentID, write},
		{"write locks the secret", "secrets", "FOR KEY SHARE", "FOR UPDATE", secretID, write},
		{"read shares the project", "projects", "FOR NO KEY UPDATE", "FOR SHARE", scope.ProjectID, func() error {
			_, err := service.List(t.Context(), owner, scope)

			return err
		}},
		{"rewrap locks the version", "secret_versions", "FOR KEY SHARE", "FOR UPDATE", versionID, func() error {
			_, err := secrets.NewMaintenanceService(f.Store, crypto).RewrapVersion(t.Context(), f.WorkspaceID, versionID)

			return err
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := rowlock.Run(t, f.Store.SQLDB(), rowlock.Contention{
				Hold:    "SELECT 1 FROM " + test.table + " WHERE id = $1 " + test.hold,
				Waiting: `SELECT % FROM "` + test.table + `"%` + test.waiting,
			}, test.id, test.operation)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
