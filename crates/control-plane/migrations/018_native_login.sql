ALTER TABLE howl_control.web_logins
    ADD COLUMN IF NOT EXISTS native_challenge bytea CHECK (octet_length(native_challenge) = 32);

ALTER TABLE howl_control.web_sessions
    ADD COLUMN IF NOT EXISTS native boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS howl_control.native_login_grants (
    code_digest bytea PRIMARY KEY CHECK (octet_length(code_digest) = 32),
    challenge bytea NOT NULL CHECK (octet_length(challenge) = 32),
    github_id bigint NOT NULL CHECK (github_id > 0),
    github_login text,
    expires_at timestamptz NOT NULL
);

GRANT SELECT, INSERT, DELETE ON howl_control.native_login_grants TO howl_control_runtime;
