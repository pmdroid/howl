CREATE FUNCTION unixepoch() RETURNS BIGINT
LANGUAGE SQL STABLE AS $$
  SELECT floor(extract(epoch FROM statement_timestamp()))::bigint
$$;

CREATE FUNCTION hex(bytes BYTEA) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
  SELECT encode(bytes, 'hex')
$$;

CREATE TABLE owners (
  account TEXT PRIMARY KEY NOT NULL,
  token_digest TEXT NOT NULL UNIQUE,
  github_id BIGINT UNIQUE,
  github_login TEXT
);

CREATE TABLE device_links (
  id TEXT PRIMARY KEY NOT NULL,
  secret_digest TEXT NOT NULL UNIQUE,
  device TEXT NOT NULL,
  public_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  name TEXT NOT NULL,
  account TEXT REFERENCES owners(account),
  state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'denied')),
  expires_at BIGINT NOT NULL,
  peer TEXT,
  native_nonce TEXT,
  native_account TEXT REFERENCES owners(account),
  native_credentials TEXT,
  requested_at BIGINT,
  approved_at BIGINT,
  UNIQUE (account, device)
);

CREATE INDEX device_link_expiry ON device_links (state, expires_at);

CREATE TABLE web_logins (
  state_digest TEXT PRIMARY KEY NOT NULL,
  verifier_digest TEXT NOT NULL,
  expires_at BIGINT NOT NULL
);

CREATE TABLE web_sessions (
  token_digest TEXT PRIMARY KEY NOT NULL,
  account TEXT NOT NULL REFERENCES owners(account),
  expires_at BIGINT NOT NULL
);

CREATE INDEX web_login_expiry ON web_logins (expires_at);
CREATE INDEX web_session_expiry ON web_sessions (expires_at);

CREATE TABLE control_networks (
  github_id BIGINT PRIMARY KEY NOT NULL,
  channel TEXT NOT NULL UNIQUE,
  founder TEXT NOT NULL,
  snapshot TEXT,
  signer TEXT,
  recovery TEXT,
  revision BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE control_members (
  github_id BIGINT NOT NULL REFERENCES control_networks(github_id),
  device TEXT NOT NULL,
  peer TEXT NOT NULL,
  name TEXT,
  requested_at BIGINT,
  approved_at BIGINT,
  PRIMARY KEY (github_id, device)
);

CREATE TABLE control_sessions (
  id TEXT PRIMARY KEY NOT NULL,
  github_id BIGINT NOT NULL,
  device_id TEXT NOT NULL,
  signing_key TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  revoked BIGINT NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
);

CREATE TABLE control_tokens (
  digest TEXT PRIMARY KEY NOT NULL,
  session_id TEXT NOT NULL REFERENCES control_sessions(id) ON DELETE CASCADE,
  refresh BIGINT NOT NULL CHECK (refresh IN (0, 1)),
  expires_at BIGINT NOT NULL,
  rotation TEXT
);

CREATE INDEX control_token_session ON control_tokens (session_id);

CREATE TABLE control_challenges (
  nonce TEXT PRIMARY KEY NOT NULL,
  session_id TEXT NOT NULL REFERENCES control_sessions(id) ON DELETE CASCADE,
  operation TEXT NOT NULL,
  token_digest TEXT NOT NULL REFERENCES control_tokens(digest) ON DELETE CASCADE,
  expires_at BIGINT NOT NULL
);

CREATE TABLE control_route_hints (
  github_id BIGINT NOT NULL,
  device TEXT NOT NULL,
  payload BYTEA NOT NULL,
  issued_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  PRIMARY KEY (github_id, device),
  FOREIGN KEY (github_id, device) REFERENCES control_members(github_id, device)
);

CREATE TABLE control_policy (
  github_id BIGINT PRIMARY KEY NOT NULL REFERENCES control_networks(github_id),
  offline_mailbox BIGINT NOT NULL DEFAULT 0 CHECK (offline_mailbox IN (0, 1))
);

CREATE TABLE control_mesh_status (
  github_id BIGINT NOT NULL,
  device TEXT NOT NULL,
  seen_at BIGINT NOT NULL,
  paths TEXT NOT NULL,
  home_relay TEXT,
  PRIMARY KEY (github_id, device),
  FOREIGN KEY (github_id, device) REFERENCES control_members(github_id, device)
);

CREATE TABLE control_mailbox_inboxes (
  github_id BIGINT NOT NULL,
  recipient TEXT NOT NULL,
  cursor BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (github_id, recipient),
  FOREIGN KEY (github_id, recipient) REFERENCES control_members(github_id, device)
);

CREATE TABLE control_mailbox_envelopes (
  github_id BIGINT NOT NULL,
  recipient TEXT NOT NULL,
  cursor BIGINT NOT NULL,
  channel TEXT NOT NULL,
  epoch TEXT NOT NULL,
  sender_account TEXT NOT NULL,
  sender_device TEXT NOT NULL,
  sequence TEXT COLLATE "C" NOT NULL,
  message TEXT NOT NULL,
  sent_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  digest TEXT NOT NULL,
  ciphertext BYTEA,
  PRIMARY KEY (github_id, recipient, cursor),
  UNIQUE (github_id, recipient, message),
  UNIQUE (github_id, recipient, channel, epoch, sender_account, sender_device, sequence),
  FOREIGN KEY (github_id, recipient) REFERENCES control_mailbox_inboxes(github_id, recipient)
);

CREATE INDEX control_mailbox_expiry ON control_mailbox_envelopes (expires_at);

CREATE TABLE control_route_sets (
  github_id BIGINT NOT NULL,
  device TEXT NOT NULL,
  payload BYTEA NOT NULL,
  issued_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  PRIMARY KEY (github_id, device),
  FOREIGN KEY (github_id, device) REFERENCES control_members(github_id, device)
);

CREATE TABLE control_revocations (
  github_id BIGINT NOT NULL REFERENCES control_networks(github_id),
  device TEXT NOT NULL,
  peer TEXT NOT NULL,
  name TEXT,
  requested_at BIGINT,
  approved_at BIGINT,
  revoked_at BIGINT NOT NULL,
  PRIMARY KEY (github_id, device)
);
