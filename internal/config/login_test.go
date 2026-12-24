package config

import (
	"testing"
	"time"
)

func TestLoginPolicy(t *testing.T) {
	t.Setenv("LOGIN_MAX_ATTEMPTS", "3")
	t.Setenv("LOGIN_WINDOW", "2m")
	t.Setenv("LOGIN_LOCK_DURATION", "30s")
	p, err := loadLoginPolicy()
	if err != nil || p.MaxAttempts != 3 || p.Window != 2*time.Minute || p.LockDuration != 30*time.Second {
		t.Fatalf("policy: %+v %v", p, err)
	}
	for k, v := range map[string]string{"LOGIN_MAX_ATTEMPTS": "0", "LOGIN_WINDOW": "bad", "LOGIN_LOCK_DURATION": "-1s"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := loadLoginPolicy(); err == nil {
				t.Error("expected invalid configuration to fail")
			}
		})
	}
}
