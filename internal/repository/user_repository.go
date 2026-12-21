package repository

import (
	"kavunbet-tools/auth-service/internal/domain"

	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrDuplicateUsername = errors.New("Username already exists")
	ErrUserNotFound      = errors.New("User not found")
)

type UserRepository interface {
	CreateUser(context context.Context, username, passwordHash string) (*domain.User, error)
	GetUserByUsername(context context.Context, username string) (*domain.User, error)
}

type postgresUserRepository struct {
	pool *pgxpool.Pool
}

func NewUserRepository(pool *pgxpool.Pool) UserRepository {
	return &postgresUserRepository{pool: pool}
}

func (r *postgresUserRepository) CreateUser(ctx context.Context, username, passwordHash string) (*domain.User, error) {
	createUserQuery := `
		INSERT INTO auth_service.users (username, password_hash, status)
		VALUES ($1, $2, 'ACTIVE')
		RETURNING id, username, password_hash, status, role, created_at, updated_at;
	`
	var user domain.User
	err := r.pool.QueryRow(ctx, createUserQuery, username, passwordHash).Scan(
		&user.ID,
		&user.Username,
		&user.PasswordHash,
		&user.Status,
		&user.Role,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrDuplicateUsername
		}
		return nil, fmt.Errorf("failed to insert user: %w", err)
	}

	return &user, nil
}

func (read *postgresUserRepository) GetUserByUsername(context context.Context, username string) (*domain.User, error) {
	query := `
		SELECT id, username, password_hash, status, role, created_at, updated_at
		FROM auth_service.users
		WHERE username = $1;
	`

	var user domain.User
	err := read.pool.QueryRow(context, query, username).Scan(
		&user.ID,
		&user.Username,
		&user.PasswordHash,
		&user.Status,
		&user.Role,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		} else {
			return nil, fmt.Errorf("Error querying user by username: %w", err)
		}
	}
	return &user, nil
}
