package tests

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"kavunbet-tools/auth-service/internal/handler"
)

func TestProbeIsolation(t *testing.T) {
	router := chi.NewRouter()
	calls := 0
	healthy := false
	handler.NewAuthHandler(&authServiceSpy{}, func(ctx context.Context) error {
		calls++
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > time.Second {
			t.Fatal("probe needs a bounded deadline")
		}
		if !healthy {
			return errors.New("private database detail")
		}
		return nil
	}).RegisterRoutes(router)
	for _, tc := range []struct {
		path        string
		want, calls int
	}{
		{"/health", 200, 0}, {"/ready", 503, 1}, {"/health", 200, 1}, {"/ready", 200, 2},
	} {
		healthy = tc.calls == 2
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if w.Code != tc.want || calls != tc.calls || strings.Contains(w.Body.String(), "private") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: status=%d calls=%d body=%s", tc.path, w.Code, calls, w.Body)
		}
	}
}
