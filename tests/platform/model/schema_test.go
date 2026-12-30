package model_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"gorm.io/gorm/schema"

	"github.com/codify-studios/swellfin/internal/platform/model"
)

var models = []any{
	&model.User{}, &model.Workspace{}, &model.WorkspaceMembership{}, &model.ServiceToken{},
	&model.Project{}, &model.Environment{}, &model.DeploymentTarget{}, &model.Agent{},
	&model.AgentCredential{}, &model.AgentEnrollmentToken{}, &model.AgentCommand{},
	&model.Secret{}, &model.SecretVersion{}, &model.AuditEvent{}, &model.Operation{},
}

// The models and the migrated tables must have the same columns, and a field
// must be able to hold NULL exactly when its column can.
func TestModelsMatchTheSchema(t *testing.T) {
	store := openStore(t)

	var tables []string

	if err := store.ORM(t.Context()).Raw(
		"SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()",
	).Scan(&tables).Error; err != nil {
		t.Fatal(err)
	}

	var modeled []string

	for _, value := range models {
		parsed, err := schema.Parse(value, &sync.Map{}, schema.NamingStrategy{})
		if err != nil {
			t.Fatal(err)
		}

		modeled = append(modeled, parsed.Table)

		var columns []struct {
			Name     string
			Nullable bool
		}

		if err := store.ORM(t.Context()).Raw(
			`SELECT column_name AS name, is_nullable = 'YES' AS nullable FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ?`, parsed.Table,
		).Scan(&columns).Error; err != nil {
			t.Fatal(err)
		}

		if len(columns) != len(parsed.DBNames) {
			t.Errorf("%s: %d columns, %d fields", parsed.Table, len(columns), len(parsed.DBNames))
		}

		for _, column := range columns {
			field := parsed.LookUpField(column.Name)
			if field == nil {
				t.Errorf("%s.%s has no field", parsed.Table, column.Name)
				continue
			}

			if pointer := field.FieldType.Kind() == reflect.Pointer; pointer != column.Nullable {
				t.Errorf("%s.%s: nullable %t, pointer field %t", parsed.Table, column.Name, column.Nullable, pointer)
			}
		}
	}

	for _, table := range tables {
		// Sessions are plain SQL; River and Atlas own their tables.
		other := table == "sessions" || table == "atlas_schema_revisions" || strings.HasPrefix(table, "river_")
		if !other && !slices.Contains(modeled, table) {
			t.Errorf("table %s has no model", table)
		}
	}
}

func TestModelsDoNotPrintSecrets(t *testing.T) {
	for _, value := range []fmt.Stringer{
		model.User{Email: "private", PasswordHash: "private"},
		model.ServiceToken{TokenHash: []byte("private")},
		model.SecretVersion{Ciphertext: []byte("private"), WrappedKey: []byte("private")},
		model.AgentCredential{CertificateDER: []byte("private")},
		model.AgentEnrollmentToken{TokenHash: []byte("private")},
		model.Operation{IdempotencyKey: "private"},
	} {
		printed := fmt.Sprintf("%v %+v %s", value, value, value)

		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}

		if strings.Contains(printed, "private") || strings.Contains(printed, "112 114 105") {
			t.Errorf("%T printed its secret: %s", value, printed)
		}

		// The address may appear in JSON; hashes and keys may not.
		if _, isUser := value.(model.User); !isUser && strings.Contains(string(data), "cHJpdmF0ZQ") {
			t.Errorf("%T encoded its secret: %s", value, data)
		}
	}
}
