package domain

import "time"

type LoginPolicy struct {
	MaxAttempts  int
	Window       time.Duration
	LockDuration time.Duration
}

func DefaultLoginPolicy() LoginPolicy {
	return LoginPolicy{MaxAttempts: 5, Window: 15 * time.Minute, LockDuration: 5 * time.Minute}
}
