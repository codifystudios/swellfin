package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

const (
	validToken = "valid-token"
	secret     = "s3cr3t-value"
)

type echoRequest struct {
	Name string `json:"name" maxLength:"3"`
}

type echoInput struct {
	Body echoRequest
}

type echoResponse struct {
	UserID string `json:"userId"`
}

type echoOutput struct {
	Body echoResponse
}

func newHandler(userID uuid.UUID) http.Handler {
	api, handler := httpapi.New(func(_ context.Context, credential httpapi.Credential) (principal.Principal, error) {
		switch credential.Token {
		case validToken:
			return principal.User(userID), nil
		case "broken":
			return principal.Principal{}, errors.New("store down")
		default:
			return principal.Principal{}, httpapi.ErrUnauthenticated
		}
	})

	huma.Register(api, huma.Operation{
		OperationID: "echo",
		Method:      http.MethodPost,
		Path:        httpapi.Prefix + "/echo",
	}, func(ctx context.Context, _ *echoInput) (*echoOutput, error) {
		output := &echoOutput{}
		output.Body.UserID = httpapi.Caller(ctx).ID.String()

		return output, nil
	})

	return handler
}

func TestOperations(t *testing.T) {
	userID := uuid.New()
	handler := newHandler(userID)

	tests := []struct {
		name   string
		token  string
		body   string
		header map[string]string
		status int
		code   string
	}{
		{name: "accepted", token: validToken, body: `{"name":"abc"}`, status: http.StatusOK},
		{name: "no session", body: `{"name":"abc"}`, status: http.StatusUnauthorized, code: "unauthenticated"},
		{name: "unknown session", token: "other", body: `{"name":"abc"}`, status: http.StatusUnauthorized, code: "unauthenticated"},
		{name: "no session, invalid body", body: `{"name":1}`, status: http.StatusUnauthorized, code: "unauthenticated"},
		{name: "session store failure", token: "broken", body: `{}`, status: http.StatusInternalServerError, code: "internal_error"},
		{name: "rejected value", token: validToken, body: `{"name":"` + secret + `"}`, status: http.StatusUnprocessableEntity, code: "invalid_request"},
		{name: "wrong type", token: validToken, body: `{"name":["` + secret + `"]}`, status: http.StatusUnprocessableEntity, code: "invalid_request"},
		{name: "broken JSON", token: validToken, body: `{"name":` + secret, status: http.StatusBadRequest, code: "invalid_request"},
		{name: "unknown field", token: validToken, body: `{"name":"a","x":"` + secret + `"}`, status: http.StatusUnprocessableEntity, code: "invalid_request"},
		{
			name:   "cross-origin",
			token:  validToken,
			body:   `{"name":"abc"}`,
			header: map[string]string{"Sec-Fetch-Site": "cross-site"},
			status: http.StatusForbidden,
			code:   "cross_origin_request",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(
				t.Context(), http.MethodPost, httpapi.Prefix+"/echo", strings.NewReader(tt.body),
			)
			request.Header.Set("Content-Type", "application/json")
			for key, value := range tt.header {
				request.Header.Set(key, value)
			}
			if tt.token != "" {
				request.AddCookie(&http.Cookie{Name: "swellfin_session", Value: tt.token})
			}

			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)

			body := response.Body.String()
			if response.Code != tt.status {
				t.Fatalf("status %d, want %d: %s", response.Code, tt.status, body)
			}
			if strings.Contains(body, secret) {
				t.Fatalf("response repeats the submitted value: %s", body)
			}

			if tt.code == "" {
				if !strings.Contains(body, userID.String()) {
					t.Fatalf("handler did not see the user: %s", body)
				}

				return
			}

			var problem httpapi.Problem
			if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
				t.Fatal(err)
			}
			if problem.Code != tt.code {
				t.Fatalf("code %q, want %q", problem.Code, tt.code)
			}
			if got := response.Header().Get("Content-Type"); got != "application/problem+json" {
				t.Fatalf("content type %q", got)
			}
		})
	}
}

func TestOpenAPIDocument(t *testing.T) {
	handler := newHandler(uuid.New())

	get := func(path string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))

		return response
	}

	response := get("/api/openapi.json")
	if response.Code != http.StatusOK {
		t.Fatalf("status %d", response.Code)
	}

	body := response.Body.String()
	for _, want := range []string{httpapi.Prefix + "/echo", `"swellfin_session"`, `"Problem"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("document lacks %s", want)
		}
	}

	if get("/docs").Code != http.StatusNotFound {
		t.Fatal("documentation page is served")
	}
}

type Item struct{ ID string }

func TestSchemaNamesCarryThePackage(t *testing.T) {
	api, _ := httpapi.New(nil)

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: httpapi.Prefix + "/item"},
		func(context.Context, *struct{}) (*struct{ Body Item }, error) { return nil, nil })

	if _, ok := api.OpenAPI().Components.Schemas.Map()["Httpapi_testItem"]; !ok {
		t.Fatal("schema name lacks the package")
	}
}

func TestUnnamedBodyIsRejected(t *testing.T) {
	api, _ := httpapi.New(nil)

	defer func() {
		if recover() == nil {
			t.Fatal("an unnamed body type was registered")
		}
	}()

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: httpapi.Prefix + "/unnamed"},
		func(context.Context, *struct{ Body struct{ Name string } }) (*struct{}, error) { return nil, nil })
}
