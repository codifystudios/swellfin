package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/auth"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/rollback"
)

const authTestPassword = "integration-test-password"

type testSessionStore struct {
	sessions  map[string][]byte
	commitErr error
	deleteErr error
}

func (s *testSessionStore) Delete(token string) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}

	delete(s.sessions, token)

	return nil
}

func (s *testSessionStore) Find(
	token string,
) ([]byte, bool, error) {
	data, found := s.sessions[token]

	return bytes.Clone(data), found, nil
}

func (s *testSessionStore) Commit(
	token string,
	data []byte,
	_ time.Time,
) error {
	// Persist before returning the error to simulate
	// an uncertain session commit result.
	s.sessions[token] = bytes.Clone(data)

	return s.commitErr
}

type auditRecorderFunc func(
	context.Context,
	audit.Event,
) error

func (f auditRecorderFunc) Record(
	ctx context.Context,
	event audit.Event,
) error {
	return f(ctx, event)
}

type authFixture struct {
	ctx          context.Context
	client       *gorm.DB
	account      *model.User
	service      *auth.Service
	auditService *audit.Service
	sessions     *scs.SessionManager
	sessionStore *testSessionStore
	handler      http.Handler
}

func newAuthFixture(
	t *testing.T,
	store *database.Store,
) *authFixture {
	t.Helper()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)
	t.Cleanup(cancel)

	session := rollback.Session(ctx, t, store)
	txClient := session.ORM

	hash, err := security.HashPassword(authTestPassword)
	if err != nil {
		t.Fatal(err)
	}

	account, err := dbq.Create(ctx, txClient, &model.User{
		Email:        uuid.NewString() + "@example.test",
		DisplayName:  "Integration Test",
		PasswordHash: hash,
		ID:           uuid.New(),
		IsActive:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	service, err := auth.NewService(session)
	if err != nil {
		t.Fatal(err)
	}

	sessionStore := &testSessionStore{
		sessions: make(map[string][]byte),
	}

	sessions := scs.New()
	sessions.Store = sessionStore
	sessions.Cookie.Name = "swellfin_test_session"
	sessions.Cookie.Secure = false

	fixture := &authFixture{
		ctx:          ctx,
		client:       txClient,
		account:      account,
		service:      service,
		auditService: audit.NewService(session),
		sessions:     sessions,
		sessionStore: sessionStore,
	}

	fixture.setAuditRecorder(fixture.auditService)

	return fixture
}

func (f *authFixture) setAuditRecorder(
	recorder eventRecorder,
) {
	f.handler = httpapi.NewRouter(
		func(context.Context) error {
			return nil
		},
		nil,
		auth.NewHandler(f.service, f.sessions, recorder), nil,
	)
}

func (f *authFixture) request(
	method string,
	path string,
	body []byte,
	cookie *http.Cookie,
) *httptest.ResponseRecorder {
	request := httptest.NewRequestWithContext(
		f.ctx,
		method,
		"http://example.test/api/auth"+path,
		bytes.NewReader(body),
	)

	if body != nil {
		request.Header.Set(
			"Content-Type",
			"application/json",
		)
	}

	if cookie != nil {
		request.AddCookie(cookie)
	}

	response := httptest.NewRecorder()

	f.handler.ServeHTTP(response, request)

	return response
}

func (f *authFixture) login(
	t *testing.T,
	email string,
	password string,
) *httptest.ResponseRecorder {
	t.Helper()

	body, err := json.Marshal(loginBody{
		Email:    email,
		Password: password,
	})
	if err != nil {
		t.Fatal(err)
	}

	return f.request(
		http.MethodPost,
		"/login",
		body,
		nil,
	)
}

func requireAuthStatus(
	t *testing.T,
	response *httptest.ResponseRecorder,
	expected int,
) {
	t.Helper()

	if response.Code != expected {
		t.Fatalf(
			"expected HTTP %d, got %d",
			expected,
			response.Code,
		)
	}
}

func requireSessionCookie(
	t *testing.T,
	response *httptest.ResponseRecorder,
	name string,
) *http.Cookie {
	t.Helper()

	result := response.Result()
	defer result.Body.Close()

	for _, cookie := range result.Cookies() {
		if cookie.Name == name && cookie.Value != "" {
			return cookie
		}
	}

	t.Fatal("session cookie is missing")

	return nil
}

func requireNoSessionCookie(
	t *testing.T,
	response *httptest.ResponseRecorder,
	name string,
) {
	t.Helper()

	result := response.Result()
	defer result.Body.Close()

	for _, cookie := range result.Cookies() {
		if cookie.Name == name && cookie.Value != "" {
			t.Fatal("unexpected session cookie")
		}
	}
}

func authRequestID(
	t *testing.T,
	response *httptest.ResponseRecorder,
) uuid.UUID {
	t.Helper()

	requestID, err := uuid.Parse(
		response.Header().Get("X-Request-ID"),
	)
	if err != nil {
		t.Fatal(err)
	}

	if requestID == uuid.Nil {
		t.Fatal("request ID is empty")
	}

	return requestID
}

func (f *authFixture) requireAuditEvent(
	t *testing.T,
	action audit.Action,
	response *httptest.ResponseRecorder,
) {
	t.Helper()

	requestID := authRequestID(t, response)

	record, err := dbq.Only[model.AuditEvent](f.client.WithContext(f.ctx).Where("request_id = ?", requestID))
	if err != nil {
		t.Fatal(err)
	}

	if record.ActorType != model.ActorTypeUser ||
		record.ActorID == nil ||
		*record.ActorID != f.account.ID ||
		record.Action != string(action) ||
		record.ResourceType != string(audit.ResourceUser) ||
		record.ResourceID == nil ||
		*record.ResourceID != f.account.ID ||
		record.WorkspaceID != nil ||
		record.Outcome != model.OutcomeSuccess ||
		record.RequestID == nil ||
		*record.RequestID != requestID ||
		record.CreatedAt.IsZero() {
		t.Fatal("unexpected authentication audit event")
	}
}

func (f *authFixture) requireNoAuditEvent(
	t *testing.T,
	response *httptest.ResponseRecorder,
) {
	t.Helper()

	requestID := authRequestID(t, response)

	exists, err := dbq.Exist[model.AuditEvent](f.client.WithContext(f.ctx).Where("request_id = ?", requestID))
	if err != nil {
		t.Fatal(err)
	}

	if exists {
		t.Fatal("unexpected audit event")
	}
}

func (f *authFixture) requireAuditCount(
	t *testing.T,
	expected int,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](f.client.WithContext(f.ctx).Where("actor_id = ?", f.account.ID))
	if err != nil {
		t.Fatal(err)
	}

	if count != expected {
		t.Fatalf(
			"expected %d audit events, got %d",
			expected,
			count,
		)
	}
}

type eventRecorder interface {
	Record(context.Context, audit.Event) error
}

type loginBody struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type currentUser struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
}
