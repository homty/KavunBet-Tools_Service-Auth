package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"kavunbet-tools/auth-service/internal/config"
	"kavunbet-tools/auth-service/internal/domain"
	"kavunbet-tools/auth-service/internal/repository"
	"kavunbet-tools/auth-service/internal/service"

	"github.com/golang-jwt/jwt/v5"
)

var unitTestJWTPrivateKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))

// MockUserRepository simulates PostgreSQL in-memory for fast unit testing.
type MockUserRepository struct {
	users map[string]*domain.User
}

func NewMockUserRepository() *MockUserRepository {
	return &MockUserRepository{
		users: make(map[string]*domain.User),
	}
}

func (m *MockUserRepository) CreateUser(ctx context.Context, actorID int64, username, passwordHash, role string, teamID *int64) (*domain.User, error) {
	if _, exists := m.users[username]; exists {
		return nil, repository.ErrDuplicateUsername
	}
	user := &domain.User{
		ID:           int64(len(m.users) + 1),
		Username:     username,
		PasswordHash: passwordHash,
		Status:       domain.AccountStatusActive,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
	m.users[username] = user
	return user, nil
}

func (m *MockUserRepository) GetUserByUsername(ctx context.Context, username string) (*domain.User, error) {
	user, exists := m.users[username]
	if !exists {
		return nil, repository.ErrUserNotFound
	}
	return user, nil
}

func setupTestAuthService() service.AuthService {
	authSvc, _ := setupTestAuthServiceWithRepo()
	return authSvc
}

func setupTestAuthServiceWithRepo() (service.AuthService, *MockUserRepository) {
	mockRepo := NewMockUserRepository()
	cfg := &config.Config{
		JWTPrivateKey: unitTestJWTPrivateKey,
		AccessJWTTTL:  15 * time.Minute,
	}
	return service.NewAuthService(mockRepo, cfg), mockRepo
}

func TestRegister_ShortPassword(t *testing.T) {
	authSvc := setupTestAuthService()
	ctx := context.Background()

	req := domain.RegisterRequest{
		Username: "bob",
		Password: "123", // Too short
	}

	_, err := authSvc.Register(ctx, 1, req)
	if !errors.Is(err, service.ErrPasswordTooShort) {
		t.Errorf("Expected ErrPasswordTooShort, got %v", err)
	}
}

func TestRegister_NormalizesUsername(t *testing.T) {
	authSvc := setupTestAuthService()

	resp, err := authSvc.Register(context.Background(), 1, domain.RegisterRequest{
		Username: "  Alice  ",
		Password: "securepassword123",
	})
	if err != nil {
		t.Fatalf("Expected successful registration, got error: %v", err)
	}
	if resp.Username != "alice" {
		t.Fatalf("Expected normalized username %q, got %q", "alice", resp.Username)
	}
}

func TestRegister_UsernameLength(t *testing.T) {
	tests := []struct {
		name     string
		username string
		wantErr  error
	}{
		{name: "too short", username: "ab", wantErr: service.ErrUsernameTooShort},
		{name: "too long", username: strings.Repeat("a", 51), wantErr: service.ErrUsernameTooLong},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authSvc := setupTestAuthService()
			_, err := authSvc.Register(context.Background(), 1, domain.RegisterRequest{
				Username: test.username,
				Password: "securepassword123",
			})
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("Expected %v, got %v", test.wantErr, err)
			}
		})
	}
}

func TestLogin_NormalizesUsername(t *testing.T) {
	authSvc := setupTestAuthService()
	ctx := context.Background()

	_, err := authSvc.Register(ctx, 1, domain.RegisterRequest{
		Username: "alice",
		Password: "securepassword123",
	})
	if err != nil {
		t.Fatalf("Failed to register user: %v", err)
	}

	_, err = authSvc.Login(ctx, domain.LoginRequest{
		Username: "  ALICE  ",
		Password: "securepassword123",
	})
	if err != nil {
		t.Fatalf("Expected normalized login to succeed, got %v", err)
	}
}

func TestLogin_Success(t *testing.T) {
	authSvc := setupTestAuthService()
	ctx := context.Background()

	// 1. Register user
	regReq := domain.RegisterRequest{
		Username: "charlie",
		Password: "password123",
	}
	_, err := authSvc.Register(ctx, 1, regReq)
	if err != nil {
		t.Fatalf("Failed to register user for login test: %v", err)
	}

	// 2. Login with correct password
	loginReq := domain.LoginRequest{
		Username: "charlie",
		Password: "password123",
	}
	loginResp, err := authSvc.Login(ctx, loginReq)
	if err != nil {
		t.Fatalf("Expected successful login, got error: %v", err)
	}

	if loginResp.AccessToken == "" {
		t.Errorf("Expected valid AccessToken upon login")
	}
}

func TestLogin_WrongPassword(t *testing.T) {
	authSvc := setupTestAuthService()
	ctx := context.Background()

	// Register user
	_, err := authSvc.Register(ctx, 1, domain.RegisterRequest{
		Username: "dave",
		Password: "correctpassword",
	})
	if err != nil {
		t.Fatalf("Failed to register user: %v", err)
	}

	// Login with wrong password
	_, err = authSvc.Login(ctx, domain.LoginRequest{
		Username: "dave",
		Password: "wrongpassword",
	})
	if !errors.Is(err, service.ErrInvalidCredentials) {
		t.Errorf("Expected ErrInvalidCredentials on wrong password, got %v", err)
	}
}

func TestLogin_PendingAccountRejected(t *testing.T) {
	authSvc, mockRepo := setupTestAuthServiceWithRepo()
	ctx := context.Background()

	_, err := authSvc.Register(ctx, 1, domain.RegisterRequest{
		Username: "pending-user",
		Password: "correctpassword",
	})
	if err != nil {
		t.Fatalf("Failed to register user: %v", err)
	}
	mockRepo.users["pending-user"].Status = domain.AccountStatusPending

	_, err = authSvc.Login(ctx, domain.LoginRequest{
		Username: "pending-user",
		Password: "correctpassword",
	})
	if !errors.Is(err, service.ErrInvalidCredentials) {
		t.Fatalf("Expected pending account login to be rejected, got %v", err)
	}
}

func TestValidateToken_SuccessAndInvalid(t *testing.T) {
	authSvc := setupTestAuthService()
	ctx := context.Background()

	// 1. Register & get token
	_, err := authSvc.Register(ctx, 1, domain.RegisterRequest{
		Username: "eve",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Failed to register user: %v", err)
	}

	resp, err := authSvc.Login(ctx, domain.LoginRequest{Username: "eve", Password: "password123"})
	if err != nil {
		t.Fatal(err)
	}
	// 2. Validate token
	claims, err := authSvc.ValidateToken(resp.AccessToken)
	if err != nil {
		t.Fatalf("Expected token to be valid, got error: %v", err)
	}
	if claims.Subject == "" {
		t.Errorf("Expected valid claims.Subject, got empty string")
	}

	// 3. Test invalid token string
	_, err = authSvc.ValidateToken("invalid.jwt.string")
	if err == nil {
		t.Errorf("Expected error when validating invalid token, got nil")
	}
}

func TestValidateTokenRejectsHMAC(t *testing.T) {
	authSvc := setupTestAuthService()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "1",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iss": "kavunbet-tools-auth-service",
		"aud": "kavunbet-tools-api",
	})
	tokenString, err := token.SignedString([]byte("legacy-shared-secret"))
	if err != nil {
		t.Fatalf("sign HMAC token: %v", err)
	}

	if _, err := authSvc.ValidateToken(tokenString); err == nil {
		t.Fatal("expected HS256 token to be rejected")
	}
}

func (m *MockUserRepository) RecordLogin(_ context.Context, user *domain.User, matched bool, policy domain.LoginPolicy) (bool, error) {
	return matched && user.LockedUntil == nil, nil
}
