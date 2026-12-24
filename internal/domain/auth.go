package domain

import "time"

// RegisterRequest is an authenticated account creation request.
type RegisterRequest struct {
	Role     string `json:"role"`
	TeamID   *int64 `json:"team_id,omitempty"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// UserResponse is the structure for API responses containing user information.
type UserResponse struct {
	TeamID    *int64    `json:"team_id,omitempty"`
	Role      string    `json:"role"`
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	CreatedAt time.Time `json:"created_at"`
}

type AuthResponse struct {
	AccessToken string       `json:"access_token"`
	TokenType   string       `json:"token_type"`
	ExpiresIn   int64        `json:"expires_in"`
	User        UserResponse `json:"user"`
}
