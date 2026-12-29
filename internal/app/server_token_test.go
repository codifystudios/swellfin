package app

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// requireServiceToken issues a token over HTTP and calls the API with it, to
// check the wiring of the bearer authentication.
func requireServiceToken(t *testing.T, address, cookie string, workspaceID uuid.UUID) {
	t.Helper()

	send := func(method, path, body string, header http.Header, status int) []byte {
		t.Helper()

		request, err := http.NewRequestWithContext(t.Context(), method, "http://"+address+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header = header

		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()

		data, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != status {
			t.Fatalf("%s %s: HTTP %d %v", method, path, response.StatusCode, err)
		}

		return data
	}

	data := send(http.MethodPost, "/api/v1/workspaces/"+workspaceID.String()+"/service-tokens",
		`{"name":"server test","role":"viewer"}`,
		http.Header{"Cookie": {cookie}, "Content-Type": {"application/json"}}, http.StatusCreated)

	var created struct{ Token string }
	if err := json.Unmarshal(data, &created); err != nil {
		t.Fatal(err)
	}

	bearer := http.Header{"Authorization": {"Bearer " + created.Token}}
	listed := send(http.MethodGet, "/api/v1/workspaces", "", bearer, http.StatusOK)
	if !strings.Contains(string(listed), workspaceID.String()) {
		t.Fatalf("workspaces of the token: %s", listed)
	}
}
