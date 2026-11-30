CREATE TABLE IF NOT EXISTS howl_control.webhook_relay_routes (
    route bytea PRIMARY KEY CHECK (octet_length(route) = 32),
    account_id bytea NOT NULL,
    device_id bytea NOT NULL,
    upload_digest bytea NOT NULL UNIQUE CHECK (octet_length(upload_digest) = 32),
    FOREIGN KEY (account_id, device_id)
        REFERENCES howl_control.enrolled_devices(account_id, device_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS howl_webhook_relay_device
    ON howl_control.webhook_relay_routes (account_id, device_id);

CREATE TABLE IF NOT EXISTS howl_control.webhook_relay_deliveries (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    route bytea NOT NULL REFERENCES howl_control.webhook_relay_routes(route) ON DELETE CASCADE,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 53 AND 20480),
    expires_at timestamptz NOT NULL DEFAULT (clock_timestamp() + interval '24 hours'),
    UNIQUE (route, digest)
);
CREATE INDEX IF NOT EXISTS howl_webhook_relay_pending
    ON howl_control.webhook_relay_deliveries (route, id);
CREATE INDEX IF NOT EXISTS howl_webhook_relay_expiry
    ON howl_control.webhook_relay_deliveries (expires_at);

GRANT SELECT, INSERT, DELETE ON howl_control.webhook_relay_routes TO howl_control_runtime;
GRANT UPDATE (upload_digest) ON howl_control.webhook_relay_routes TO howl_control_runtime;
GRANT SELECT, INSERT, DELETE ON howl_control.webhook_relay_deliveries TO howl_control_runtime;
GRANT USAGE ON SEQUENCE howl_control.webhook_relay_deliveries_id_seq TO howl_control_runtime;
