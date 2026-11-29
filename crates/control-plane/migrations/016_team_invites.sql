ALTER TABLE howl_control.web_sessions
    ADD COLUMN IF NOT EXISTS github_login text;
ALTER TABLE howl_control.pending_sessions
    ADD COLUMN IF NOT EXISTS team_owner bigint REFERENCES howl_control.networks(github_id);
ALTER TABLE howl_control.device_links
    ADD COLUMN IF NOT EXISTS member_github_id bigint CHECK (member_github_id > 0);
ALTER TABLE howl_control.device_link_requests
    ADD COLUMN IF NOT EXISTS member_github_id bigint CHECK (member_github_id > 0);

CREATE TABLE IF NOT EXISTS howl_control.team_invites (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    owner_github_id bigint NOT NULL REFERENCES howl_control.networks(github_id),
    github_login text NOT NULL CHECK (char_length(github_login) BETWEEN 1 AND 39),
    expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS howl_control_team_invite_owner_expiry ON howl_control.team_invites(owner_github_id, expires_at);

CREATE TABLE IF NOT EXISTS howl_control.team_devices (
    owner_github_id bigint NOT NULL REFERENCES howl_control.networks(github_id),
    device_id bytea NOT NULL CHECK (octet_length(device_id) = 32),
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    member_github_id bigint NOT NULL CHECK (member_github_id > 0 AND member_github_id <> owner_github_id),
    github_login text NOT NULL CHECK (char_length(github_login) BETWEEN 1 AND 39),
    PRIMARY KEY (owner_github_id, device_id)
);

GRANT SELECT, INSERT, DELETE ON howl_control.team_invites TO howl_control_runtime;
GRANT SELECT, INSERT ON howl_control.team_devices TO howl_control_runtime;
GRANT UPDATE (github_login) ON howl_control.team_devices TO howl_control_runtime;
GRANT UPDATE (member_github_id) ON howl_control.device_links TO howl_control_runtime;
