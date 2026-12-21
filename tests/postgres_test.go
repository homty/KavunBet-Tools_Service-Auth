package tests

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"kavunbet-tools/auth-service/internal/config"
	"kavunbet-tools/auth-service/internal/database"
	"kavunbet-tools/auth-service/internal/domain"
	"kavunbet-tools/auth-service/internal/handler"
	"kavunbet-tools/auth-service/internal/repository"
	"kavunbet-tools/auth-service/internal/service"
)

func TestPostgresAuth(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("requires a fresh migrated test database")
	}
	ctx := context.Background()
	pool, err := database.NewPostgresPool(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	h := handler.NewAuthHandler(service.NewAuthService(repository.NewUserRepository(pool), &config.Config{JWTPrivateKey: unitTestJWTPrivateKey, AccessJWTTTL: 15 * time.Minute}))
	router := chi.NewRouter()
	h.RegisterRoutes(router, false)
	request := func(method, path, token string, want int) []byte {
		r := httptest.NewRequest(method, "/api/v1/auth/"+path, strings.NewReader(`{"username":"Example","password":"example-test-password"}`))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s returned %d, want %d", path, w.Code, want)
		}
		return w.Body.Bytes()
	}
	request("POST", "register", "", 404)
	router = chi.NewRouter()
	h.RegisterRoutes(router, true)
	request("POST", "register", "", 201)
	request("POST", "register", "", 409)
	var login domain.AuthResponse
	if err := json.Unmarshal(request("POST", "login", "", 200), &login); err != nil {
		t.Fatal(err)
	}
	if login.User.Role != "developer" || login.User.CreatedAt.IsZero() {
		t.Fatal("incorrect user details")
	}
	request("GET", "me", "", 401)
	var me struct{ Role string }
	if err := json.Unmarshal(request("GET", "me", login.AccessToken, 200), &me); err != nil || me.Role != "developer" {
		t.Fatal("incorrect token role", err)
	}
	for _, role := range []string{"owner", "sys_admin"} {
		if _, err := pool.Exec(ctx, "UPDATE auth_service.users SET role=$1 WHERE id=$2", role, login.User.ID); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(request("POST", "login", "", 200), &login); err != nil || login.User.Role != role {
			t.Fatal("login role mismatch", err)
		}
		if err := json.Unmarshal(request("GET", "me", login.AccessToken, 200), &me); err != nil || me.Role != role {
			t.Fatal("JWT role mismatch", err)
		}
	}
	if _, err := pool.Exec(ctx, "UPDATE auth_service.users SET role='unknown' WHERE id=$1", login.User.ID); err == nil {
		t.Fatal("unexpected role accepted")
	}
}
