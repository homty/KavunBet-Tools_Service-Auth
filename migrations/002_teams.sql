BEGIN;
CREATE TABLE auth_service.teams (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text UNIQUE NOT NULL CHECK (btrim(name) <> '')
);
-- Legacy users remain unassigned until an administrator maps them.
ALTER TABLE auth_service.users ADD COLUMN team_id bigint REFERENCES auth_service.teams(id);
COMMIT;
