# KavunBet Tools Auth

Standalone Go service adapted from B2C Auth. Requires a dedicated PostgreSQL database and a Tools-specific Ed25519 key. No wallet, profile service or gateway is required.

## Local setup

Use an empty database owned by your development user. Set DATABASE_URL to its PostgreSQL connection URI, then run

```sh
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/001_users.sql
mkdir -p secrets
openssl genpkey -algorithm ED25519 -out secrets/auth.pem
openssl pkey -in secrets/auth.pem -pubout -out secrets/public.pem
export JWT_PRIVATE_KEY_FILE="$PWD/secrets/auth.pem"
go run ./cmd/api
```

Generate the keys once. For containers mount the private key read-only and readable by UID 10001. DATABASE_URL_FILE can replace DATABASE_URL. HTTP_PORT defaults to 8081.

GET /health reports liveness. POST /api/v1/auth/login accepts JSON username and password. GET /api/v1/auth/me requires a Bearer access token. Tokens expire after 15 minutes and use issuer kavunbet-tools-auth-service and audience kavunbet-tools-api.

POST /api/v1/auth/register is disabled by default. For local setup only, start with ALLOW_REGISTRATION=true on an isolated network. Registration uses the same input as login and creates active developers. Restart without this flag after setup.

Each user has one company role. A trusted database administrator can assign owner, developer or sys_admin. For example, to promote an existing user

```sql
UPDATE auth_service.users SET role = 'owner', updated_at = now() WHERE username = 'alice';
```

Role changes appear on the next login. Previously issued tokens keep their claims until expiry. Project permissions belong to the consuming API.

Run go test ./... and go vet ./... locally. To include PostgreSQL tests, set TEST_DATABASE_URL to a fresh disposable database with migration 001 applied. The test creates a user and changes its role.
