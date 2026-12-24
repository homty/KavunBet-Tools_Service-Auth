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
	ErrForbidden         = errors.New("registration forbidden")
	ErrTeam              = errors.New("valid team required")
	ErrDuplicateUsername = errors.New("Username already exists")
	ErrUserNotFound      = errors.New("User not found")
)

type UserRepository interface {
	RecordLogin(ctx context.Context, user *domain.User, matched bool, policy domain.LoginPolicy) (bool, error)
	CreateUser(context context.Context, actorID int64, username, passwordHash, role string, teamID *int64) (*domain.User, error)
	GetUserByUsername(context context.Context, username string) (*domain.User, error)
}

type postgresUserRepository struct {
	pool *pgxpool.Pool
}

func NewUserRepository(pool *pgxpool.Pool) UserRepository {
	return &postgresUserRepository{pool: pool}
}

func (r *postgresUserRepository) CreateUser(ctx context.Context, actorID int64, username, passwordHash, role string, teamID *int64) (*domain.User, error) {
	createUserQuery := `
		INSERT INTO auth_service.users (username, password_hash, status, role, team_id)
        SELECT $1, $2, 'ACTIVE', $3, CASE WHEN actor.role = 'owner' THEN actor.team_id ELSE $4::bigint END
        FROM auth_service.users AS actor
        WHERE actor.id = $5 AND actor.status = 'ACTIVE' AND (
            (actor.role = 'sys_admin' AND $3 IN ('owner','developer') AND $4 IS NOT NULL)
            OR (actor.role = 'owner' AND $3 = 'developer' AND actor.team_id IS NOT NULL
                AND ($4 IS NULL OR $4 = actor.team_id))
        )
		RETURNING id, username, password_hash, status, role, team_id, created_at, updated_at;
	`
	var user domain.User
	err := r.pool.QueryRow(ctx, createUserQuery, username, passwordHash, role, teamID, actorID).Scan(
		&user.ID,
		&user.Username,
		&user.PasswordHash,
		&user.Status,
		&user.Role,
		&user.TeamID,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrForbidden
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return nil, ErrTeam
		}
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrDuplicateUsername
		}
		return nil, fmt.Errorf("failed to insert user: %w", err)
	}

	return &user, nil
}

func (read *postgresUserRepository) GetUserByUsername(context context.Context, username string) (*domain.User, error) {
	query := `
		SELECT id, username, password_hash, status, role, team_id, created_at, updated_at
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
		&user.TeamID,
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

// RecordLogin serializes concurrent attempts using PostgreSQL's row update lock.
// Recheck the account and password hash after bcrypt. A stale verification must
// never clear a newer lock or produce a token after credentials have changed.
func (r *postgresUserRepository) RecordLogin(ctx context.Context, user *domain.User, matched bool, policy domain.LoginPolicy) (bool, error) {
	const query = `
 UPDATE auth_service.users AS u
 SET (failed_login_attempts, failed_login_window_start, locked_until) = (
   SELECT CASE WHEN $3 THEN 0 ELSE failures END,
          CASE WHEN $3 THEN NULL WHEN reset_window THEN statement_timestamp()
               ELSE u.failed_login_window_start END,
          CASE WHEN NOT $3 AND failures >= $4 THEN statement_timestamp() + $6::float8 * interval '1 second' END
   FROM (
     SELECT reset_window, CASE WHEN reset_window THEN 1 ELSE u.failed_login_attempts + 1 END AS failures
     FROM (
       SELECT u.locked_until IS NOT NULL OR u.failed_login_window_start IS NULL
           OR u.failed_login_window_start <= statement_timestamp() - $5::float8 * interval '1 second'
           AS reset_window
     ) AS window_state
   ) AS attempt
 )
 WHERE id=$1 AND password_hash=$2 AND status='ACTIVE'
   AND (locked_until IS NULL OR locked_until <= statement_timestamp())
 RETURNING role, team_id, failed_login_attempts, failed_login_window_start, locked_until`
	err := r.pool.QueryRow(ctx, query, user.ID, user.PasswordHash, matched, policy.MaxAttempts, policy.Window.Seconds(), policy.LockDuration.Seconds()).Scan(
		&user.Role, &user.TeamID, &user.FailedLoginAttempts, &user.FailedLoginWindowStart, &user.LockedUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("record login: %w", err)
	}
	return matched, nil
}
