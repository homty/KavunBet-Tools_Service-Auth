# KavunBet Tools Auth

Standalone Go service adapted from B2C Auth. Requires a dedicated PostgreSQL database and a Tools-specific Ed25519 key. No wallet, profile service or gateway is required.

## Local setup

Use an empty database owned by your development user. Set DATABASE_URL to its PostgreSQL connection URI, then run

```sh
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/001_users.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/002_teams.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/003_login_protection.sql
mkdir -p secrets
openssl genpkey -algorithm ED25519 -out secrets/auth.pem
openssl pkey -in secrets/auth.pem -pubout -out secrets/public.pem
export JWT_PRIVATE_KEY_FILE="$PWD/secrets/auth.pem"
go run ./cmd/api
```

Generate the keys once. For containers mount the private key read-only and readable by UID 10001. DATABASE_URL_FILE can replace DATABASE_URL. HTTP_PORT defaults to 3001.

GET /health reports liveness. POST /api/v1/auth/login accepts JSON username and password. GET /api/v1/auth/me requires a Bearer access token. Tokens expire after 15 minutes and use issuer kavunbet-tools-auth-service and audience kavunbet-tools-api.

## Team registration

For an existing installation apply migration 002 once. Existing owners need a team
assignment before they can create developers. Each account has at most one team.

A database administrator provisions the first system admin and teams outside HTTP.
For example, in psql with a lowercase username and a precomputed bcrypt hash
(the prompt takes the hash, never the plaintext password)

```sql
\prompt 'Admin bcrypt hash: ' admin_hash
INSERT INTO auth_service.users(username,password_hash,status,role)
VALUES ('tools-admin', :'admin_hash', 'ACTIVE', 'sys_admin');
INSERT INTO auth_service.teams(name) VALUES ('Studio') RETURNING id;
```

POST /api/v1/auth/register requires Authorization: Bearer <access_token>.
There is no public signup switch. Use the actual team ID returned by PostgreSQL.

- A sys_admin provides username, password, team_id and role (owner or developer).
- An owner provides username and password. The new developer inherits the owner's
  current team. A different team or an elevated role is forbidden.
- The default role is developer. Developers cannot register users.
- Registration returns the created user with HTTP 201. Only login issues tokens.

The database checks the actor's current role, team and active status in the insert.
Claims in previously issued tokens can remain stale until expiry. Sign in again
after promotion. Project permissions belong to the consuming API.

Run go test ./... and go vet ./... locally. To include PostgreSQL tests, set
TEST_DATABASE_URL to a fresh disposable database with all three migrations applied.
Tests create accounts and teams and modify account permissions.

## Login protection

Apply migration 003 before running this version. All Auth replicas sharing
the database should use the same environment settings.

| Setting | Default | Meaning |
| --- | --- | --- |
| LOGIN_MAX_ATTEMPTS | 5 | Failures before a temporary lock |
| LOGIN_WINDOW | 15m | Fixed window starting at the first failed login |
| LOGIN_LOCK_DURATION | 5m | Time before another login is allowed |

Use positive integer counts and Go durations of at least one second.
An active lock rejects even a correct password. Attempts during a lock
do not extend it. A successful login clears the state. After expiry the
next failure starts a new window. PostgreSQL rechecks the account status,
password hash and lock in the same update before Auth can issue a token.

Unknown, disabled, locked and incorrect credentials all return the same
401 response. The restriction affects new logins only. It does not revoke
existing tokens. The gateway independently limits requests by IP.

Run the database tests only against a fresh disposable database. They
create test users with known passwords and change their permissions.

## Health and access logs

GET or HEAD /health checks the running HTTP process. GET or HEAD /ready
runs a one-second, zero-row query against the login schema. Expect 200
when ready or 503 with NOT_READY when PostgreSQL or required columns are
unavailable. The probe does not test write permissions. Initial startup
still requires a working database connection.

Access logs on stdout use JSON with request_id, method, route pattern,
status and duration_ms. Correlate with the gateway by request_id. Keep
the service private so requests arrive through the trusted gateway.
