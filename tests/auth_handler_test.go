package tests

import (
	"context"
	"kavunbet-tools/auth-service/internal/domain"
	"kavunbet-tools/auth-service/internal/handler"
	"kavunbet-tools/auth-service/internal/service"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

type authServiceSpy struct {
	registerCalled bool
	loginCalled    bool
}

var _ service.AuthService = (*authServiceSpy)(nil)

func (spy *authServiceSpy) Register(context.Context, int64, domain.RegisterRequest) (*domain.UserResponse, error) {
	spy.registerCalled = true
	return &domain.UserResponse{}, nil
}

func (spy *authServiceSpy) Login(context.Context, domain.LoginRequest) (*domain.AuthResponse, error) {
	spy.loginCalled = true
	return &domain.AuthResponse{}, nil
}

func (spy *authServiceSpy) ValidateToken(string) (*service.JWTClaims, error) {
	c := &service.JWTClaims{Role: "owner"}
	c.Subject = "1"
	return c, nil
}

func TestRegisterHandlerSuccess(t *testing.T) {
	spy := &authServiceSpy{}
	authHandler := handler.NewAuthHandler(spy, nil)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", strings.NewReader(`{"username":"alice","password":"secret"}`))
	recorder := httptest.NewRecorder()

	request.Header.Set("Authorization", "Bearer test")
	authHandler.Register(recorder, request)

	if recorder.Code != http.StatusCreated {
		t.Fatalf("expected status %d, got %d; body=%s", http.StatusCreated, recorder.Code, recorder.Body.String())
	}
	if !spy.registerCalled {
		t.Fatal("expected handler to call Register")
	}
}

func TestRegisterHandlerRejectsInvalidBodies(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "unknown field", body: `{"username":"alice","password":"secret","admin":true}`},
		{name: "multiple objects", body: `{"username":"alice","password":"secret"}{"username":"bob","password":"secret"}`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spy := &authServiceSpy{}
			authHandler := handler.NewAuthHandler(spy, nil)
			request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", strings.NewReader(test.body))
			recorder := httptest.NewRecorder()

			request.Header.Set("Authorization", "Bearer test")
			authHandler.Register(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("expected status %d, got %d; body=%s", http.StatusBadRequest, recorder.Code, recorder.Body.String())
			}
			if spy.registerCalled {
				t.Fatal("service must not be called for an invalid request body")
			}
		})
	}
}

func TestLoginHandlerRejectsUnknownFields(t *testing.T) {
	spy := &authServiceSpy{}
	authHandler := handler.NewAuthHandler(spy, nil)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"alice","password":"secret","remember_me":true}`))
	recorder := httptest.NewRecorder()

	authHandler.Login(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected status %d, got %d; body=%s", http.StatusBadRequest, recorder.Code, recorder.Body.String())
	}
	if spy.loginCalled {
		t.Fatal("service must not be called for an invalid request body")
	}
}

func TestAuthRequestBodyLimit(t *testing.T) {
	const payload = `{"username":"alice","password":"secret"}`
	for _, size := range []int{4096, 4097} {
		body := payload + strings.Repeat(" ", size-len(payload))
		for _, path := range []string{"login", "register"} {
			spy := &authServiceSpy{}
			h := handler.NewAuthHandler(spy, nil)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/"+path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer test")
			rec := httptest.NewRecorder()
			if path == "login" {
				h.Login(rec, req)
			} else {
				h.Register(rec, req)
			}
			if got, want := spy.loginCalled || spy.registerCalled, size <= 4096; got != want {
				t.Errorf("%s with %d bytes: service called = %t, want %t", path, size, got, want)
			}
		}
	}
}

func TestGatewayRequestID(t *testing.T) {
	router := chi.NewRouter()
	handler.NewAuthHandler(&authServiceSpy{}, nil).RegisterRoutes(router)
	router.Get("/test-id", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Observed-ID", middleware.GetReqID(r.Context()))
	})
	for _, id := range []string{"gateway-test-123", ""} {
		req := httptest.NewRequest(http.MethodGet, "/test-id", nil)
		if id != "" {
			req.Header.Set("X-Request-ID", id)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		got := rec.Header().Get("Observed-ID")
		if got == "" || (id != "" && got != id) {
			t.Fatalf("request ID %q produced %q", id, got)
		}
	}
}

func TestProfileBearerHeader(t *testing.T) {
	h := handler.NewAuthHandler(&authServiceSpy{}, nil)
	for _, tc := range []struct {
		headers []string
		want    int
	}{
		{nil, 401},
		{[]string{"Basic token"}, 401},
		{[]string{"Bearer "}, 401},
		{[]string{"Bearer one two"}, 401},
		{[]string{"Bearer one, Bearer two"}, 401},
		{[]string{"Bearer one", "Bearer two"}, 401},
		{[]string{"bearer   token"}, 200},
		{[]string{"Bearer token"}, 200},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		for _, value := range tc.headers {
			req.Header.Add("Authorization", value)
		}
		rec := httptest.NewRecorder()
		h.GetProfile(rec, req)
		if rec.Code != tc.want || rec.Header().Get("Cache-Control") != "no-store" || (rec.Header().Get("WWW-Authenticate") == "Bearer") != (tc.want == 401) {
			t.Errorf("headers %q returned %d %v", tc.headers, rec.Code, rec.Header())
		}
	}
}
