CREATE TABLE IF NOT EXISTS howl_control.enabled_mailboxes (
    account_id bytea PRIMARY KEY REFERENCES howl_control.enrollment_pins(account_id)
);

GRANT SELECT, INSERT, DELETE ON howl_control.enabled_mailboxes TO howl_control_runtime;
