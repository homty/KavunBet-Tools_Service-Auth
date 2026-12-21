BEGIN;
CREATE SCHEMA auth_service;
CREATE TABLE auth_service.users (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username varchar(50) UNIQUE NOT NULL,
    password_hash text NOT NULL,
    status text NOT NULL CHECK (status IN ('ACTIVE','PENDING','DISABLED')),
    role text NOT NULL DEFAULT 'developer' CHECK (role IN ('developer','owner','sys_admin')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
COMMIT;
