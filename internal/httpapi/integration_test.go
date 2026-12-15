package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/0xksadev/go-secure-api/internal/config"
	"github.com/0xksadev/go-secure-api/internal/domain"
	"github.com/0xksadev/go-secure-api/internal/repository/memory"
	"github.com/0xksadev/go-secure-api/internal/security"
	"github.com/0xksadev/go-secure-api/internal/service"
)

const (
	testPassword  = "correct-horse-battery-staple"
	adminPassword = "admin-long-passphrase-2026"
	adminEmail    = "admin@example.test"
)

type testEnv struct {
	t      *testing.T
	server *httptest.Server
	client *http.Client
	repos  *memory.Repositories
	cfg    *config.Config
}

type apiResponse struct {
	Status  int
	Header  http.Header
	Body    []byte
	Decoded map[string]any
}

type tokens struct {
	Access  string
	Refresh string
}

type testLoggerCapture struct {
	buffer *bytes.Buffer
}

func newTestEnv(t *testing.T, mutate func(*config.Config)) *testEnv {
	t.Helper()
	env, _ := newTestEnvWithLogs(t, mutate)
	return env
}

func newTestEnvWithLogs(t *testing.T, mutate func(*config.Config)) (*testEnv, *testLoggerCapture) {
	t.Helper()
	cfg := &config.Config{
		Env:               config.EnvTest,
		HTTPAddr:          ":0",
		JWTSecret:         []byte(strings.Repeat("k", 32)),
		AccessTokenTTL:    15 * time.Minute,
		RefreshTokenTTL:   24 * time.Hour,
		RateLimitPerMin:   10000,
		LoginRatePerMin:   10000,
		ShutdownTimeout:   time.Second,
		ReadHeaderTimeout: time.Second,
		ReadTimeout:       time.Second,
		WriteTimeout:      time.Second,
		IdleTimeout:       time.Second,
		MaxBodyBytes:      1 << 20,
	}
	if mutate != nil {
		mutate(cfg)
	}
	capture := &testLoggerCapture{buffer: &bytes.Buffer{}}
	logger := slog.New(slog.NewJSONHandler(capture.buffer, &slog.HandlerOptions{Level: slog.LevelInfo}))

	repos := memory.New()
	tokenManager := security.NewTokenManager(cfg.JWTSecret, cfg.AccessTokenTTL)
	authService, err := service.NewAuthService(service.AuthDeps{
		Users:         repos.Users,
		RefreshTokens: repos.RefreshTokens,
		Audits:        repos.Audits,
		Tokens:        tokenManager,
		RefreshTTL:    cfg.RefreshTokenTTL,
	})
	if err != nil {
		t.Fatalf("NewAuthService: %v", err)
	}
	taskService := service.NewTaskService(repos.Tasks)
	adminService := service.NewAdminService(repos.Users, repos.Tasks, repos.Audits)
	handler := New(Deps{
		Config: cfg,
		Auth:   authService,
		Tasks:  taskService,
		Admin:  adminService,
		Logger: logger,
	}).Handler()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 5 * time.Second
	return &testEnv{t: t, server: server, client: client, repos: repos, cfg: cfg}, capture
}

func (e *testEnv) request(method, path, token string, body any, headers map[string]string) apiResponse {
	e.t.Helper()
	var reader io.Reader
	switch value := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(value)
	case []byte:
		reader = bytes.NewReader(value)
	default:
		raw, err := json.Marshal(value)
		if err != nil {
			e.t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.server.URL+path, reader)
	if err != nil {
		e.t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read body: %v", err)
	}
	out := apiResponse{Status: resp.StatusCode, Header: resp.Header, Body: raw}
	if strings.Contains(resp.Header.Get("Content-Type"), "application/json") && len(raw) > 0 {
		var decoded map[string]any
		if json.Unmarshal(raw, &decoded) == nil {
			out.Decoded = decoded
		}
	}
	return out
}

func (r apiResponse) str(key string) string {
	value, _ := r.Decoded[key].(string)
	return value
}

func (r apiResponse) arr(key string) []any {
	value, _ := r.Decoded[key].([]any)
	return value
}

func (r apiResponse) num(key string) int {
	value, _ := r.Decoded[key].(float64)
	return int(value)
}

func (e *testEnv) register(email, password string) apiResponse {
	return e.request(http.MethodPost, "/api/v1/auth/register", "", map[string]string{
		"email": email, "password": password,
	}, nil)
}

func (e *testEnv) login(email, password string) apiResponse {
	return e.request(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email": email, "password": password,
	}, nil)
}

func (e *testEnv) mustRegister(email string) {
	e.t.Helper()
	resp := e.register(email, testPassword)
	if resp.Status != http.StatusAccepted {
		e.t.Fatalf("register %s: status %d body %s", email, resp.Status, resp.Body)
	}
}

func (e *testEnv) mustLogin(email, password string) tokens {
	e.t.Helper()
	resp := e.login(email, password)
	if resp.Status != http.StatusOK {
		e.t.Fatalf("login %s: status %d body %s", email, resp.Status, resp.Body)
	}
	return tokens{Access: resp.str("access_token"), Refresh: resp.str("refresh_token")}
}

func (e *testEnv) newUser(email string) tokens {
	e.t.Helper()
	e.mustRegister(email)
	return e.mustLogin(email, testPassword)
}

func (e *testEnv) seedAdmin() tokens {
	e.t.Helper()
	hash, err := security.HashPassword(adminPassword)
	if err != nil {
		e.t.Fatalf("hash admin password: %v", err)
	}
	err = e.repos.Users.Create(context.Background(), domain.User{
		ID:           "admin-user-id",
		Email:        adminEmail,
		PasswordHash: hash,
		Role:         domain.RoleAdmin,
		CreatedAt:    time.Now().UTC(),
	})
	if err != nil {
		e.t.Fatalf("seed admin: %v", err)
	}
	return e.mustLogin(adminEmail, adminPassword)
}

func (e *testEnv) createTask(token, title string) apiResponse {
	e.t.Helper()
	return e.request(http.MethodPost, "/api/v1/tasks", token, map[string]any{
		"title": title, "description": "test description",
	}, nil)
}

func TestRegisterLoginAndMe(t *testing.T) {
	env := newTestEnv(t, nil)

	first := env.register("alice@example.test", testPassword)
	if first.Status != http.StatusAccepted {
		t.Fatalf("register status = %d body=%s", first.Status, first.Body)
	}
	if first.str("message") == "" {
		t.Fatal("expected generic registration message")
	}
	duplicate := env.register("alice@example.test", "another-long-passphrase-99")
	if duplicate.Status != http.StatusAccepted || duplicate.str("message") != first.str("message") {
		t.Fatalf("duplicate registration must be indistinguishable: %d %s", duplicate.Status, duplicate.Body)
	}
	if resp := env.login("alice@example.test", "another-long-passphrase-99"); resp.Status != http.StatusUnauthorized {
		t.Fatalf("duplicate register must not overwrite password, got status %d", resp.Status)
	}
	loginResp := env.login("alice@example.test", testPassword)
	if loginResp.Status != http.StatusOK {
		t.Fatalf("login status = %d body=%s", loginResp.Status, loginResp.Body)
	}
	if loginResp.str("token_type") != "Bearer" || loginResp.str("access_token") == "" || loginResp.str("refresh_token") == "" {
		t.Fatalf("unexpected token response: %s", loginResp.Body)
	}
	if strings.Contains(string(loginResp.Body), "$argon2id") || strings.Contains(string(loginResp.Body), "password_hash") {
		t.Fatalf("password hash leaked in login response: %s", loginResp.Body)
	}
	tokens := tokens{Access: loginResp.str("access_token"), Refresh: loginResp.str("refresh_token")}

	me := env.request(http.MethodGet, "/api/v1/me", tokens.Access, nil, nil)
	if me.Status != http.StatusOK || me.str("email") != "alice@example.test" || me.str("role") != "user" {
		t.Fatalf("unexpected /me response: %d %s", me.Status, me.Body)
	}
	if strings.Contains(string(me.Body), "$argon2id") || strings.Contains(string(me.Body), "password") {
		t.Fatalf("sensitive field leaked in /me: %s", me.Body)
	}

	unauth := env.request(http.MethodGet, "/api/v1/me", "", nil, nil)
	if unauth.Status != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauth.Status)
	}
	if !strings.Contains(unauth.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("missing WWW-Authenticate header: %q", unauth.Header.Get("WWW-Authenticate"))
	}
}

func TestRegisterValidationNormalizationAndMassAssignment(t *testing.T) {
	env := newTestEnv(t, nil)

	cases := []struct {
		name       string
		body       string
		wantStatus int
		wantError  string
		wantField  string
		headers    map[string]string
	}{
		{
			name:       "invalid email",
			body:       `{"email":"not-an-email","password":"` + testPassword + `"}`,
			wantStatus: http.StatusBadRequest, wantError: "validation_error", wantField: "email",
		},
		{
			name:       "weak password",
			body:       `{"email":"weak@example.test","password":"short"}`,
			wantStatus: http.StatusBadRequest, wantError: "validation_error", wantField: "password",
		},
		{
			name:       "mass assignment role",
			body:       `{"email":"mass@example.test","password":"` + testPassword + `","role":"admin"}`,
			wantStatus: http.StatusBadRequest, wantError: "invalid_json",
		},
		{
			name:       "invalid json",
			body:       `{"email":`,
			wantStatus: http.StatusBadRequest, wantError: "invalid_json",
		},
		{
			name:       "trailing data",
			body:       `{"email":"t@example.test","password":"` + testPassword + `"}{"extra":true}`,
			wantStatus: http.StatusBadRequest, wantError: "invalid_json",
		},
		{
			name:       "wrong content type",
			body:       `{"email":"ct@example.test","password":"` + testPassword + `"}`,
			wantStatus: http.StatusUnsupportedMediaType, wantError: "unsupported_media_type",
			headers: map[string]string{"Content-Type": "text/plain"},
		},
		{
			name:       "missing content type",
			body:       `{}`,
			wantStatus: http.StatusUnsupportedMediaType, wantError: "unsupported_media_type",
			headers: map[string]string{"Content-Type": ""},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := env.request(http.MethodPost, "/api/v1/auth/register", "", tc.body, tc.headers)
			if resp.Status != tc.wantStatus || resp.str("error") != tc.wantError {
				t.Fatalf("status=%d code=%q body=%s", resp.Status, resp.str("error"), resp.Body)
			}
			if tc.wantField != "" && resp.str("field") != tc.wantField {
				t.Fatalf("field=%q want %q", resp.str("field"), tc.wantField)
			}
		})
	}

	// Mixed-case email is normalised to lowercase.
	if resp := env.register("Mixed.Case@Example.TEST", testPassword); resp.Status != http.StatusAccepted {
		t.Fatalf("register normalised email: %d %s", resp.Status, resp.Body)
	}
	if resp := env.login("mixed.case@example.test", testPassword); resp.Status != http.StatusOK {
		t.Fatalf("login with lowercase email: %d %s", resp.Status, resp.Body)
	}
	me := env.request(http.MethodGet, "/api/v1/me", env.mustLogin("mixed.case@example.test", testPassword).Access, nil, nil)
	if me.str("email") != "mixed.case@example.test" {
		t.Fatalf("email was not normalised: %q", me.str("email"))
	}

	// JSON with charset parameter is accepted.
	charsetLogin := env.request(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email": "mixed.case@example.test", "password": testPassword,
	}, map[string]string{"Content-Type": "application/json; charset=utf-8"})
	if charsetLogin.Status != http.StatusOK {
		t.Fatalf("charset content-type rejected: %d %s", charsetLogin.Status, charsetLogin.Body)
	}
}

func TestLoginErrorsAreGeneric(t *testing.T) {
	env := newTestEnv(t, nil)
	env.mustRegister("alice@example.test")

	wrongPassword := env.login("alice@example.test", "some-wrong-password-value")
	unknownEmail := env.login("nobody@example.test", "some-wrong-password-value")
	for _, resp := range []apiResponse{wrongPassword, unknownEmail} {
		if resp.Status != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", resp.Status)
		}
		if resp.str("error") != "invalid_credentials" || resp.str("message") != "invalid email or password" {
			t.Fatalf("unexpected error body: %s", resp.Body)
		}
		if strings.Contains(string(resp.Body), "@example.test") {
			t.Fatalf("response must not echo the email: %s", resp.Body)
		}
	}
}

func TestAccessTokenTamperingAndAlgNoneRejected(t *testing.T) {
	env := newTestEnv(t, nil)
	userTokens := env.newUser("alice@example.test")

	// Tamper with the signature.
	tampered := userTokens.Access
	if tampered[len(tampered)-1] == 'A' {
		tampered = tampered[:len(tampered)-1] + "B"
	} else {
		tampered = tampered[:len(tampered)-1] + "A"
	}
	if resp := env.request(http.MethodGet, "/api/v1/me", tampered, nil, nil); resp.Status != http.StatusUnauthorized {
		t.Fatalf("tampered token status = %d", resp.Status)
	}
	if resp := env.request(http.MethodGet, "/api/v1/me", "not-a-jwt", nil, nil); resp.Status != http.StatusUnauthorized {
		t.Fatalf("malformed token status = %d", resp.Status)
	}

	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"sub": "user-id", "sid": "session-id", "jti": "jti-id", "role": "admin",
		"iss": "go-secure-api", "aud": "go-secure-api",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	noneToken, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("craft alg none token: %v", err)
	}
	if resp := env.request(http.MethodGet, "/api/v1/me", noneToken, nil, nil); resp.Status != http.StatusUnauthorized {
		t.Fatalf("alg=none token status = %d body=%s", resp.Status, resp.Body)
	}

	// HS256 with a different secret.
	wrongKeyToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatalf("craft wrong-key token: %v", err)
	}
	if resp := env.request(http.MethodGet, "/api/v1/me", wrongKeyToken, nil, nil); resp.Status != http.StatusUnauthorized {
		t.Fatalf("wrong-key token status = %d", resp.Status)
	}
}

func TestTaskLifecycleAndValidation(t *testing.T) {
	env := newTestEnv(t, nil)
	userTokens := env.newUser("alice@example.test")
	me := env.request(http.MethodGet, "/api/v1/me", userTokens.Access, nil, nil)

	create := env.createTask(userTokens.Access, "  First task  ")
	if create.Status != http.StatusCreated {
		t.Fatalf("create status = %d body=%s", create.Status, create.Body)
	}
	taskID := create.str("id")
	if taskID == "" || create.str("title") != "First task" || create.str("status") != "todo" || create.num("priority") != 3 {
		t.Fatalf("unexpected created task: %s", create.Body)
	}
	if create.str("owner_id") != me.str("id") {
		t.Fatalf("owner_id = %q, want %q", create.str("owner_id"), me.str("id"))
	}
	if create.Header.Get("Location") != "/api/v1/tasks/"+taskID {
		t.Fatalf("unexpected Location header: %q", create.Header.Get("Location"))
	}

	list := env.request(http.MethodGet, "/api/v1/tasks", userTokens.Access, nil, nil)
	if list.Status != http.StatusOK || list.num("count") != 1 || list.num("limit") != 20 || len(list.arr("items")) != 1 {
		t.Fatalf("unexpected list: %d %s", list.Status, list.Body)
	}

	get := env.request(http.MethodGet, "/api/v1/tasks/"+taskID, userTokens.Access, nil, nil)
	if get.Status != http.StatusOK || get.str("title") != "First task" {
		t.Fatalf("get status=%d body=%s", get.Status, get.Body)
	}

	patch := env.request(http.MethodPatch, "/api/v1/tasks/"+taskID, userTokens.Access, map[string]any{
		"status": "done", "priority": 5, "title": "Updated title",
	}, nil)
	if patch.Status != http.StatusOK || patch.str("status") != "done" || patch.num("priority") != 5 || patch.str("title") != "Updated title" {
		t.Fatalf("patch status=%d body=%s", patch.Status, patch.Body)
	}
	if patch.str("description") != "test description" {
		t.Fatalf("partial update changed description: %s", patch.Body)
	}

	// Validation and mass-assignment checks.
	badCases := []struct {
		name   string
		method string
		path   string
		body   any
		field  string
	}{
		{"empty patch", http.MethodPatch, "/api/v1/tasks/" + taskID, map[string]any{}, "body"},
		{"invalid status", http.MethodPatch, "/api/v1/tasks/" + taskID, map[string]any{"status": "nope"}, "status"},
		{"patch owner_id", http.MethodPatch, "/api/v1/tasks/" + taskID, map[string]any{"owner_id": "someone-else"}, ""},
		{"create missing title", http.MethodPost, "/api/v1/tasks", map[string]any{"title": " ", "description": "x"}, "title"},
		{"create bad priority", http.MethodPost, "/api/v1/tasks", map[string]any{"title": "ok", "priority": 9}, "priority"},
		{"create owner_id", http.MethodPost, "/api/v1/tasks", map[string]any{"title": "ok", "owner_id": "other"}, ""},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := env.request(tc.method, tc.path, userTokens.Access, tc.body, nil)
			if resp.Status != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d body=%s", resp.Status, resp.Body)
			}
			if tc.field != "" && (resp.str("error") != "validation_error" || resp.str("field") != tc.field) {
				t.Fatalf("expected validation field %q, got body %s", tc.field, resp.Body)
			}
		})
	}

	del := env.request(http.MethodDelete, "/api/v1/tasks/"+taskID, userTokens.Access, nil, nil)
	if del.Status != http.StatusNoContent || len(del.Body) != 0 {
		t.Fatalf("delete status=%d body=%q", del.Status, del.Body)
	}
	if resp := env.request(http.MethodGet, "/api/v1/tasks/"+taskID, userTokens.Access, nil, nil); resp.Status != http.StatusNotFound {
		t.Fatalf("deleted task status=%d", resp.Status)
	}
}

func TestIDORProtectionAcrossUsers(t *testing.T) {
	env := newTestEnv(t, nil)
	alice := env.newUser("alice@example.test")
	bob := env.newUser("bob@example.test")
	created := env.createTask(alice.Access, "Alice private task")
	taskID := created.str("id")

	if resp := env.request(http.MethodGet, "/api/v1/tasks/"+taskID, bob.Access, nil, nil); resp.Status != http.StatusNotFound {
		t.Fatalf("bob get status=%d", resp.Status)
	}
	if resp := env.request(http.MethodPatch, "/api/v1/tasks/"+taskID, bob.Access, map[string]any{"title": "pwned"}, nil); resp.Status != http.StatusNotFound {
		t.Fatalf("bob patch status=%d", resp.Status)
	}
	if resp := env.request(http.MethodDelete, "/api/v1/tasks/"+taskID, bob.Access, nil, nil); resp.Status != http.StatusNotFound {
		t.Fatalf("bob delete status=%d", resp.Status)
	}
	bobList := env.request(http.MethodGet, "/api/v1/tasks", bob.Access, nil, nil)
	if bobList.num("count") != 0 {
		t.Fatalf("bob saw alice's tasks: %s", bobList.Body)
	}
	aliceGet := env.request(http.MethodGet, "/api/v1/tasks/"+taskID, alice.Access, nil, nil)
	if aliceGet.Status != http.StatusOK || aliceGet.str("title") != "Alice private task" {
		t.Fatalf("alice task missing or modified: %d %s", aliceGet.Status, aliceGet.Body)
	}
	if resp := env.request(http.MethodGet, "/api/v1/tasks/does-not-exist", alice.Access, nil, nil); resp.Status != http.StatusNotFound {
		t.Fatalf("unknown task status=%d", resp.Status)
	}
}

func TestPaginationLimits(t *testing.T) {
	env := newTestEnv(t, nil)
	userTokens := env.newUser("alice@example.test")
	for i := 0; i < 3; i++ {
		if resp := env.createTask(userTokens.Access, fmt.Sprintf("task %d", i)); resp.Status != http.StatusCreated {
			t.Fatalf("create task: %d %s", resp.Status, resp.Body)
		}
	}
	limited := env.request(http.MethodGet, "/api/v1/tasks?limit=2", userTokens.Access, nil, nil)
	if limited.Status != http.StatusOK || limited.num("count") != 2 || limited.num("limit") != 2 || len(limited.arr("items")) != 2 {
		t.Fatalf("limit=2 response: %s", limited.Body)
	}
	clamped := env.request(http.MethodGet, "/api/v1/tasks?limit=99999", userTokens.Access, nil, nil)
	if clamped.num("limit") != 100 {
		t.Fatalf("limit should clamp to 100, got %d", clamped.num("limit"))
	}
	for _, raw := range []string{"abc", "-1"} {
		resp := env.request(http.MethodGet, "/api/v1/tasks?limit="+raw, userTokens.Access, nil, nil)
		if resp.Status != http.StatusBadRequest || resp.str("field") != "limit" {
			t.Fatalf("limit=%s status=%d body=%s", raw, resp.Status, resp.Body)
		}
	}
}

func TestAdminAuthorizationAndAudit(t *testing.T) {
	env := newTestEnv(t, nil)
	alice := env.newUser("alice@example.test")
	env.createTask(alice.Access, "Alice task")
	admin := env.seedAdmin()

	for _, path := range []string{"/api/v1/admin/users", "/api/v1/admin/tasks", "/api/v1/admin/audit"} {
		if resp := env.request(http.MethodGet, path, alice.Access, nil, nil); resp.Status != http.StatusForbidden {
			t.Fatalf("normal user %s status=%d", path, resp.Status)
		}
		if resp := env.request(http.MethodGet, path, "", nil, nil); resp.Status != http.StatusUnauthorized {
			t.Fatalf("anonymous %s status=%d", path, resp.Status)
		}
	}
	users := env.request(http.MethodGet, "/api/v1/admin/users", admin.Access, nil, nil)
	if users.Status != http.StatusOK || users.num("count") < 2 {
		t.Fatalf("admin users status=%d body=%s", users.Status, users.Body)
	}
	if strings.Contains(string(users.Body), "$argon2id") || strings.Contains(string(users.Body), "password_hash") {
		t.Fatalf("admin users leaked password hashes: %s", users.Body)
	}
	me := env.request(http.MethodGet, "/api/v1/me", alice.Access, nil, nil)
	tasks := env.request(http.MethodGet, "/api/v1/admin/tasks?owner_id="+me.str("id"), admin.Access, nil, nil)
	if tasks.Status != http.StatusOK || tasks.num("count") != 1 {
		t.Fatalf("admin tasks filter: %d %s", tasks.Status, tasks.Body)
	}
	audit := env.request(http.MethodGet, "/api/v1/admin/audit?limit=50", admin.Access, nil, nil)
	if audit.Status != http.StatusOK {
		t.Fatalf("admin audit status=%d body=%s", audit.Status, audit.Body)
	}
	actions := map[string]bool{}
	for _, raw := range audit.arr("items") {
		if item, ok := raw.(map[string]any); ok {
			if action, ok := item["action"].(string); ok {
				actions[action] = true
			}
		}
	}
	for _, expected := range []string{"auth.register", "auth.login.success"} {
		if !actions[expected] {
			t.Fatalf("audit log missing action %q: %v", expected, actions)
		}
	}
	if resp := env.request(http.MethodGet, "/api/v1/admin/users?limit=abc", admin.Access, nil, nil); resp.Status != http.StatusBadRequest {
		t.Fatalf("admin invalid limit status=%d", resp.Status)
	}
}

func TestRefreshRotationReuseDetectionAndLogout(t *testing.T) {
	env := newTestEnv(t, nil)
	alice := env.newUser("alice@example.test")
	bob := env.newUser("bob@example.test")

	// Refresh with garbage / empty token.
	if resp := env.request(http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{"refresh_token": "garbage"}, nil); resp.Status != http.StatusUnauthorized {
		t.Fatalf("garbage refresh status=%d", resp.Status)
	}
	if resp := env.request(http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{}, nil); resp.Status != http.StatusUnauthorized {
		t.Fatalf("empty refresh status=%d", resp.Status)
	}

	first := env.request(http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{"refresh_token": alice.Refresh}, nil)
	if first.Status != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", first.Status, first.Body)
	}
	rotated := tokens{Access: first.str("access_token"), Refresh: first.str("refresh_token")}
	if rotated.Refresh == alice.Refresh || rotated.Access == "" {
		t.Fatalf("expected rotated tokens, got %s", first.Body)
	}

	// Reusing the old refresh token must fail and revoke the whole family.
	reuse := env.request(http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{"refresh_token": alice.Refresh}, nil)
	if reuse.Status != http.StatusUnauthorized {
		t.Fatalf("reuse status=%d body=%s", reuse.Status, reuse.Body)
	}
	afterReuse := env.request(http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{"refresh_token": rotated.Refresh}, nil)
	if afterReuse.Status != http.StatusUnauthorized {
		t.Fatalf("family should be revoked after reuse, status=%d body=%s", afterReuse.Status, afterReuse.Body)
	}

	// Fresh session, then logout revokes the family.
	fresh := env.mustLogin("alice@example.test", testPassword)
	if resp := env.request(http.MethodPost, "/api/v1/auth/logout", "", map[string]string{"refresh_token": fresh.Refresh}, nil); resp.Status != http.StatusUnauthorized {
		t.Fatalf("logout without auth status=%d", resp.Status)
	}
	if resp := env.request(http.MethodPost, "/api/v1/auth/logout", bob.Access, map[string]string{"refresh_token": fresh.Refresh}, nil); resp.Status != http.StatusForbidden {
		t.Fatalf("logout with another user's token status=%d body=%s", resp.Status, resp.Body)
	}
	if resp := env.request(http.MethodPost, "/api/v1/auth/logout", fresh.Access, map[string]string{"refresh_token": fresh.Refresh}, nil); resp.Status != http.StatusNoContent {
		t.Fatalf("logout status=%d body=%s", resp.Status, resp.Body)
	}
	if resp := env.request(http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{"refresh_token": fresh.Refresh}, nil); resp.Status != http.StatusUnauthorized {
		t.Fatalf("refresh after logout status=%d", resp.Status)
	}
}

func TestLoginRateLimitPerAccountIgnoresSpoofedForwardedFor(t *testing.T) {
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.LoginRatePerMin = 3
		cfg.RateLimitPerMin = 1000
	})
	env.mustRegister("victim@example.test")

	for i := 0; i < 3; i++ {
		resp := env.request(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
			"email": "victim@example.test", "password": "wrong-password-value",
		}, map[string]string{"X-Forwarded-For": fmt.Sprintf("203.0.113.%d", i+1)})
		if resp.Status != http.StatusUnauthorized {
			t.Fatalf("attempt %d status=%d body=%s", i+1, resp.Status, resp.Body)
		}
	}
	blocked := env.request(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email": "victim@example.test", "password": "wrong-password-value",
	}, map[string]string{"X-Forwarded-For": "198.51.100.99"})
	if blocked.Status != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 4th attempt, got %d body=%s", blocked.Status, blocked.Body)
	}
	if blocked.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header")
	}
	if blocked.str("error") != "rate_limited" {
		t.Fatalf("unexpected error code: %s", blocked.Body)
	}
	// Per-account keying: a different email is not blocked by the victim's limiter.
	other := env.request(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email": "other@example.test", "password": "wrong-password-value",
	}, map[string]string{"X-Forwarded-For": "198.51.100.99"})
	if other.Status != http.StatusUnauthorized {
		t.Fatalf("different email should not be rate limited, got %d", other.Status)
	}
}

func TestLoginRateLimitUsesForwardedForOnlyWhenTrustedProxy(t *testing.T) {
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.LoginRatePerMin = 2
		cfg.RateLimitPerMin = 1000
		cfg.TrustProxy = true
	})
	env.mustRegister("victim@example.test")

	for i := 0; i < 2; i++ {
		resp := env.request(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
			"email": "victim@example.test", "password": "wrong-password-value",
		}, map[string]string{"X-Forwarded-For": "203.0.113.10"})
		if resp.Status != http.StatusUnauthorized {
			t.Fatalf("attempt %d status=%d", i+1, resp.Status)
		}
	}
	blocked := env.request(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email": "victim@example.test", "password": "wrong-password-value",
	}, map[string]string{"X-Forwarded-For": "203.0.113.10"})
	if blocked.Status != http.StatusTooManyRequests {
		t.Fatalf("expected 429 from same forwarded IP, got %d", blocked.Status)
	}
	otherIP := env.request(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email": "victim@example.test", "password": "wrong-password-value",
	}, map[string]string{"X-Forwarded-For": "203.0.113.11"})
	if otherIP.Status != http.StatusUnauthorized {
		t.Fatalf("different trusted IP should get its own bucket, got %d", otherIP.Status)
	}
}

func TestGlobalRateLimit(t *testing.T) {
	env := newTestEnv(t, func(cfg *config.Config) { cfg.RateLimitPerMin = 3 })
	for i := 0; i < 3; i++ {
		resp := env.request(http.MethodGet, "/healthz", "", nil, nil)
		if resp.Status != http.StatusOK {
			t.Fatalf("health check %d status=%d", i+1, resp.Status)
		}
	}
	blocked := env.request(http.MethodGet, "/healthz", "", nil, map[string]string{"X-Forwarded-For": "198.51.100.77"})
	if blocked.Status != http.StatusTooManyRequests || blocked.str("error") != "rate_limited" {
		t.Fatalf("expected 429, got %d body=%s", blocked.Status, blocked.Body)
	}
	if blocked.Header.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header")
	}
}

func TestBodyLimitAndContentType(t *testing.T) {
	env := newTestEnv(t, func(cfg *config.Config) { cfg.MaxBodyBytes = 1024 })
	userTokens := env.newUser("alice@example.test")

	oversized := env.request(http.MethodPost, "/api/v1/tasks", userTokens.Access, map[string]any{
		"title": "too big", "description": strings.Repeat("a", 3000),
	}, nil)
	if oversized.Status != http.StatusRequestEntityTooLarge || oversized.str("error") != "payload_too_large" {
		t.Fatalf("oversized body status=%d body=%s", oversized.Status, oversized.Body)
	}
	// Auth is checked before content type on protected endpoints.
	unauthWrongType := env.request(http.MethodPost, "/api/v1/tasks", "", map[string]any{"title": "x"},
		map[string]string{"Content-Type": "text/plain"})
	if unauthWrongType.Status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated request should get 401, got %d", unauthWrongType.Status)
	}
	wrongType := env.request(http.MethodPost, "/api/v1/tasks", userTokens.Access, map[string]any{"title": "x"},
		map[string]string{"Content-Type": "text/plain"})
	if wrongType.Status != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong content type status=%d", wrongType.Status)
	}
}

func TestSecurityHeadersRequestIDAndCORS(t *testing.T) {
	env := newTestEnv(t, nil)
	resp := env.request(http.MethodGet, "/healthz", "", nil, map[string]string{"X-Request-ID": "client-req-123"})
	if resp.Status != http.StatusOK {
		t.Fatalf("healthz status=%d", resp.Status)
	}
	expectedHeaders := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
	}
	for header, want := range expectedHeaders {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("unexpected CSP: %q", resp.Header.Get("Content-Security-Policy"))
	}
	if resp.Header.Get("Permissions-Policy") == "" || resp.Header.Get("X-Request-ID") != "client-req-123" {
		t.Errorf("missing Permissions-Policy or request ID echo: %v", resp.Header)
	}
	if resp.Header.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS must not be sent over plain HTTP in test server")
	}

	invalidID := env.request(http.MethodGet, "/healthz", "", nil, map[string]string{"X-Request-ID": "invalid id with spaces"})
	generated := invalidID.Header.Get("X-Request-ID")
	if generated == "" || generated == "invalid id with spaces" || !regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`).MatchString(generated) {
		t.Fatalf("invalid request ID was not replaced: %q", generated)
	}

	noCORS := env.request(http.MethodGet, "/healthz", "", nil, map[string]string{"Origin": "https://evil.example"})
	if noCORS.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("CORS headers must be absent by default: %v", noCORS.Header)
	}

	corsEnv := newTestEnv(t, func(cfg *config.Config) {
		cfg.CORSAllowedOrigins = []string{"https://app.example.test"}
	})
	allowed := corsEnv.request(http.MethodGet, "/healthz", "", nil, map[string]string{"Origin": "https://app.example.test"})
	if allowed.Header.Get("Access-Control-Allow-Origin") != "https://app.example.test" {
		t.Fatalf("allowed origin not echoed: %v", allowed.Header)
	}
	if !strings.Contains(allowed.Header.Get("Vary"), "Origin") {
		t.Fatalf("missing Vary: Origin: %v", allowed.Header)
	}
	disallowed := corsEnv.request(http.MethodGet, "/healthz", "", nil, map[string]string{"Origin": "https://evil.example"})
	if disallowed.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed origin must not receive CORS grant: %v", disallowed.Header)
	}
	preflight := corsEnv.request(http.MethodOptions, "/api/v1/tasks", "", nil, map[string]string{
		"Origin":                         "https://app.example.test",
		"Access-Control-Request-Method":  "POST",
		"Access-Control-Request-Headers": "Authorization, Content-Type",
	})
	if preflight.Status != http.StatusNoContent || preflight.Header.Get("Access-Control-Allow-Origin") != "https://app.example.test" {
		t.Fatalf("preflight failed: %d %v", preflight.Status, preflight.Header)
	}
	if !strings.Contains(preflight.Header.Get("Access-Control-Allow-Methods"), "POST") ||
		!strings.Contains(preflight.Header.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("preflight grant headers incomplete: %v", preflight.Header)
	}
}

func TestStoredInputIsReturnedAsJSONEscaped(t *testing.T) {
	env := newTestEnv(t, nil)
	userTokens := env.newUser("alice@example.test")
	payloadTitle := `<script>alert(1)</script>`
	payloadDesc := `"><img src=x onerror=alert(1)>`
	resp := env.request(http.MethodPost, "/api/v1/tasks", userTokens.Access, map[string]any{
		"title": payloadTitle, "description": payloadDesc,
	}, nil)
	if resp.Status != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", resp.Status, resp.Body)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("content type = %q", resp.Header.Get("Content-Type"))
	}
	if strings.Contains(string(resp.Body), "<script>") || strings.Contains(string(resp.Body), "<img") {
		t.Fatalf("HTML must be escaped in JSON output: %s", resp.Body)
	}
	if !strings.Contains(string(resp.Body), "u003cscript") {
		t.Fatalf("expected unicode-escaped JSON representation, got %s", resp.Body)
	}
	if resp.str("title") != payloadTitle || resp.str("description") != payloadDesc {
		t.Fatalf("stored text should round-trip unchanged: %s", resp.Body)
	}
}

func TestLoggingDoesNotLeakCredentials(t *testing.T) {
	env, capture := newTestEnvWithLogs(t, nil)
	env.mustRegister("alice@example.test")
	login := env.login("alice@example.test", testPassword)
	if login.Status != http.StatusOK {
		t.Fatalf("login status=%d", login.Status)
	}
	accessToken := login.str("access_token")
	refreshToken := login.str("refresh_token")
	if resp := env.createTask(accessToken, "logged task"); resp.Status != http.StatusCreated {
		t.Fatalf("create task status=%d", resp.Status)
	}
	if resp := env.login("alice@example.test", "wrong-password-value"); resp.Status != http.StatusUnauthorized {
		t.Fatalf("wrong login status=%d", resp.Status)
	}
	logs := capture.buffer.String()
	if !strings.Contains(logs, "http_request") || !strings.Contains(logs, "/api/v1/auth/login") {
		t.Fatalf("expected request logs, got %s", logs)
	}
	for _, secret := range []string{testPassword, accessToken, refreshToken, "wrong-password-value"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("sensitive value leaked into logs")
		}
	}
	if strings.Contains(logs, "Authorization") {
		t.Fatal("Authorization header must not be logged")
	}
}

func TestNotFoundAndMethodNotAllowed(t *testing.T) {
	env := newTestEnv(t, nil)
	userTokens := env.newUser("alice@example.test")
	if resp := env.request(http.MethodGet, "/api/v1/does-not-exist", userTokens.Access, nil, nil); resp.Status != http.StatusNotFound {
		t.Fatalf("unknown path status=%d", resp.Status)
	}
	if resp := env.request(http.MethodPost, "/api/v1/me", userTokens.Access, map[string]any{}, nil); resp.Status != http.StatusMethodNotAllowed {
		t.Fatalf("method mismatch status=%d body=%s", resp.Status, resp.Body)
	}
}
