package domain

import "time"

type AccountStatus string

const (
	AccountStatusPending  AccountStatus = "PENDING"
	AccountStatusActive   AccountStatus = "ACTIVE"
	AccountStatusDisabled AccountStatus = "DISABLED"
)

type User struct {
	FailedLoginAttempts    int           `json:"-"`
	FailedLoginWindowStart *time.Time    `json:"-"`
	LockedUntil            *time.Time    `json:"-"`
	TeamID                 *int64        `json:"team_id,omitempty"`
	Role                   string        `json:"role"`
	ID                     int64         `json:"id"`
	Username               string        `json:"username"`
	PasswordHash           string        `json:"-"` // Exclude from JSON output
	Status                 AccountStatus `json:"status"`
	CreatedAt              time.Time     `json:"created_at"`
	UpdatedAt              time.Time     `json:"updated_at"`
}
