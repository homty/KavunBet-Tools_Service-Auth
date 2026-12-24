BEGIN;

ALTER TABLE auth_service.users
    ADD COLUMN failed_login_attempts integer NOT NULL DEFAULT 0
        CHECK (failed_login_attempts >= 0),
    ADD COLUMN failed_login_window_start timestamptz,
    ADD COLUMN locked_until timestamptz;

COMMIT;
