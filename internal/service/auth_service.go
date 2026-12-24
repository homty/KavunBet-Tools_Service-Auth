package service

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"kavunbet-tools/auth-service/internal/config"
	"kavunbet-tools/auth-service/internal/domain"
	"kavunbet-tools/auth-service/internal/repository"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidCredentials = errors.New("Invalid username or password")
	ErrPasswordTooShort   = errors.New("Password must be at least 6 characters long")
	ErrUsernameRequired   = errors.New("Username is required")
	ErrUsernameTooShort   = errors.New("Username must be at least 3 characters long")
	ErrUsernameTooLong    = errors.New("Username cannot exceed 50 characters")
)

const (
	minUsernameLength = 3
	maxUsernameLength = 50
)

type JWTClaims struct {
	Role string `json:"role"`
	jwt.RegisteredClaims
}

type AuthService interface {
	Register(context context.Context, actorID int64, request domain.RegisterRequest) (*domain.UserResponse, error)
	Login(context context.Context, request domain.LoginRequest) (*domain.AuthResponse, error)
	ValidateToken(tokenString string) (*JWTClaims, error)
}

type authService struct {
	userRepo repository.UserRepository
	config   *config.Config
}

func NewAuthService(userRepo repository.UserRepository, config *config.Config) AuthService {
	return &authService{
		userRepo: userRepo,
		config:   config,
	}
}

func (self *authService) Register(ctx context.Context, actorID int64, request domain.RegisterRequest) (*domain.UserResponse, error) {
	if request.Role == "" {
		request.Role = "developer"
	}
	if request.Role != "developer" && request.Role != "owner" {
		return nil, repository.ErrForbidden
	}
	request.Username = normalizeUsername(request.Username)
	if request.Username == "" {
		return nil, ErrUsernameRequired
	}
	usernameLength := utf8.RuneCountInString(request.Username)
	if usernameLength < minUsernameLength {
		return nil, ErrUsernameTooShort
	}
	if usernameLength > maxUsernameLength {
		return nil, ErrUsernameTooLong
	}
	if len(request.Password) < 6 {
		return nil, ErrPasswordTooShort
	}

	// Hashing password
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(request.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("Failed to hash password: %w", err)
	}

	// Save user into DB
	user, err := self.userRepo.CreateUser(ctx, actorID, request.Username, string(hashedPassword), request.Role, request.TeamID)
	if err != nil {
		return nil, err
	}

	return &domain.UserResponse{ID: user.ID, Username: user.Username, Role: user.Role, TeamID: user.TeamID, CreatedAt: user.CreatedAt.UTC()}, nil
}

// Keep the password comparison cost for unknown and inactive accounts.
var dummyHash = func() []byte {
	hash, err := bcrypt.GenerateFromPassword([]byte("unused login comparison"), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	return hash
}()

func (self *authService) Login(ctx context.Context, request domain.LoginRequest) (*domain.AuthResponse, error) {
	request.Username = normalizeUsername(request.Username)
	if request.Username == "" || request.Password == "" {
		return nil, ErrInvalidCredentials
	}

	user, err := self.userRepo.GetUserByUsername(ctx, request.Username)
	if err != nil && !errors.Is(err, repository.ErrUserNotFound) {
		return nil, fmt.Errorf("fetch login user: %w", err)
	}
	if err != nil || user.Status != domain.AccountStatusActive {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(request.Password))
		return nil, ErrInvalidCredentials
	}
	matched := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(request.Password)) == nil && len(request.Password) <= 72
	policy := self.config.LoginPolicy
	if policy == (domain.LoginPolicy{}) {
		policy = domain.DefaultLoginPolicy()
	}
	allowed, err := self.userRepo.RecordLogin(ctx, user, matched, policy)
	if err != nil {
		return nil, err
	}
	if !matched || !allowed {
		return nil, ErrInvalidCredentials
	}
	return self.issueToken(user)
}

func (self *authService) issueToken(user *domain.User) (*domain.AuthResponse, error) {
	token, expiresIn, err := self.generateJWT(user.ID, user.Role)
	if err != nil {
		return nil, fmt.Errorf("Failed to generate token: %w", err)
	}

	return &domain.AuthResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   expiresIn,
		User: domain.UserResponse{
			Role:      user.Role,
			TeamID:    user.TeamID,
			ID:        user.ID,
			Username:  user.Username,
			CreatedAt: user.CreatedAt.UTC(),
		},
	}, nil
}

func normalizeUsername(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

func (self *authService) generateJWT(userID int64, role string) (string, int64, error) {
	now := time.Now().UTC()
	expirationToken := now.Add(self.config.AccessJWTTTL)
	claims := &JWTClaims{
		Role: role,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   fmt.Sprintf("%d", userID),
			Issuer:    "kavunbet-tools-auth-service",
			Audience:  jwt.ClaimStrings{"kavunbet-tools-api"},
			ExpiresAt: jwt.NewNumericDate(expirationToken),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)

	tokenString, err := token.SignedString(self.config.JWTPrivateKey)
	if err != nil {
		return "", 0, fmt.Errorf("Failed to transform token into STRING: %w", err)
	}

	return tokenString, int64(self.config.AccessJWTTTL.Seconds()), nil
}

func (self *authService) ValidateToken(tokenString string) (*JWTClaims, error) {
	publicKey, ok := self.config.JWTPrivateKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("JWT private key does not contain an Ed25519 public key")
	}
	token, err := jwt.ParseWithClaims(
		tokenString,
		&JWTClaims{},
		func(*jwt.Token) (interface{}, error) { return publicKey, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer("kavunbet-tools-auth-service"),
		jwt.WithAudience("kavunbet-tools-api"),
	)

	if err != nil {
		return nil, fmt.Errorf("Invalid token: %w", err)
	}

	claims, ok := token.Claims.(*JWTClaims)
	if !ok || !token.Valid {
		return nil, errors.New("Invalid or expired token")
	}

	return claims, nil
}
