package tests

import (
	"context"
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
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
	h := handler.NewAuthHandler(service.NewAuthService(repository.NewUserRepository(pool), &config.Config{JWTPrivateKey: unitTestJWTPrivateKey, AccessJWTTTL: 15 * time.Minute}), nil)
	router := chi.NewRouter()
	h.RegisterRoutes(router)
	hash, err := bcrypt.GenerateFromPassword([]byte("password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO auth_service.teams(name) VALUES ('one'),('two')")
	exec("INSERT INTO auth_service.users(username,password_hash,status,role) VALUES ('admin',$1,'ACTIVE','sys_admin')", string(hash))
	call := func(path, token, body string, want int) string {
		t.Helper()
		method := "POST"
		if path == "me" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "/api/v1/auth/"+path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d want %d", path, w.Code, want)
		}
		return w.Body.String()
	}
	login := func(name, role string) string {
		var res domain.AuthResponse
		body := call("login", "", `{"username":"`+name+`","password":"password"}`, 200)
		if json.Unmarshal([]byte(body), &res) != nil || res.User.Role != role || res.AccessToken == "" {
			t.Fatal("login failed")
		}
		var me struct{ Role string }
		if json.Unmarshal([]byte(call("me", res.AccessToken, "", 200)), &me) != nil || me.Role != role {
			t.Fatal("wrong role")
		}
		return res.AccessToken
	}
	admin := login("admin", "sys_admin")
	ownerReq := `{"username":"owner","password":"password","role":"owner","team_id":1}`
	call("register", "", ownerReq, 401)
	call("register", "invalid", ownerReq, 401)
	call("register", admin, `{"username":"bad","password":"password","role":"sys_admin","team_id":1}`, 403)
	call("register", admin, `{"username":"bad","password":"password","role":"owner","team_id":99}`, 400)
	call("register", admin, ownerReq, 201)
	call("register", admin, ownerReq, 409)
	owner := login("owner", "owner")
	call("register", owner, ownerReq, 403)
	dev := `{"username":"dev","password":"password","role":"developer"}`
	call("register", owner, `{"username":"dev","password":"password","team_id":2}`, 403)
	body := call("register", owner, dev, 201)
	if strings.Contains(body, "access_token") || !strings.Contains(body, `"team_id":1`) {
		t.Fatal("unexpected registration response")
	}
	call("register", login("dev", "developer"), dev, 403)
	call("register", admin, `{"username":"other","password":"password","role":"developer","team_id":2}`, 201)
	exec("UPDATE auth_service.users SET role='developer' WHERE username='owner'")
	call("register", owner, dev, 403)
	exec("UPDATE auth_service.users SET status='DISABLED' WHERE username='admin'")
	call("register", admin, ownerReq, 403)
}

func TestLoginProtection(t *testing.T) {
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
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	const user = "lock-test"
	_, err = pool.Exec(ctx, "INSERT INTO auth_service.users(username,password_hash,status) VALUES ($1,$2,'ACTIVE')", user, string(hash))
	if err != nil {
		t.Fatal(err)
	}
	policy := domain.DefaultLoginPolicy()
	if policy.MaxAttempts != 5 || policy.Window != 15*time.Minute || policy.LockDuration != 5*time.Minute {
		t.Fatal("unexpected defaults")
	}
	svc := service.NewAuthService(repository.NewUserRepository(pool), &config.Config{JWTPrivateKey: unitTestJWTPrivateKey, AccessJWTTTL: 15 * time.Minute, LoginPolicy: policy})
	login := func(password string) error {
		_, err := svc.Login(ctx, domain.LoginRequest{Username: " LOCK-TEST ", Password: password})
		return err
	}
	check := func(password string, want error) {
		t.Helper()
		if got := login(password); got != want {
			t.Fatalf("login got %v want %v", got, want)
		}
	}
	state := func(want int, locked bool) time.Time {
		t.Helper()
		var n int
		var started, until *time.Time
		err := pool.QueryRow(ctx, "SELECT failed_login_attempts,failed_login_window_start,locked_until FROM auth_service.users WHERE username=$1", user).Scan(&n, &started, &until)
		if err != nil || n != want || (started == nil) != (want == 0) || (until != nil) != locked {
			t.Fatalf("count=%d window=%v lock=%v err=%v", n, started, until, err)
		}
		if until != nil {
			return *until
		}
		return time.Time{}
	}
	invalid := service.ErrInvalidCredentials
	check("wrong", invalid)
	check("correct-password", nil)
	state(0, false)
	check("wrong", invalid)
	if _, err := pool.Exec(ctx, "UPDATE auth_service.users SET failed_login_window_start=now()-interval '16 minutes' WHERE username=$1", user); err != nil {
		t.Fatal(err)
	}
	check("wrong", invalid)
	state(1, false)
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() { results <- login("wrong") }()
	}
	for i := 0; i < 8; i++ {
		if got := <-results; got != invalid {
			t.Fatal(got)
		}
	}
	until := state(5, true)
	if remaining := time.Until(until); remaining < 4*time.Minute || remaining > 6*time.Minute {
		t.Fatal("unexpected lock duration", remaining)
	}
	check("correct-password", invalid)
	check("wrong", invalid)
	if !state(5, true).Equal(until) {
		t.Fatal("attempt extended the lock")
	}
	if _, err := pool.Exec(ctx, "UPDATE auth_service.users SET locked_until=now()-interval '1 second' WHERE username=$1", user); err != nil {
		t.Fatal(err)
	}
	check("wrong", invalid)
	state(1, false)
	check("correct-password", nil)
	state(0, false)
}
