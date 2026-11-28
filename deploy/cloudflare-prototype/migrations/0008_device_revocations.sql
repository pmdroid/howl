CREATE TABLE control_revocations (
  github_id INTEGER NOT NULL REFERENCES control_networks(github_id),
  device TEXT NOT NULL,
  peer TEXT NOT NULL,
  name TEXT,
  requested_at INTEGER,
  approved_at INTEGER,
  revoked_at INTEGER NOT NULL,
  PRIMARY KEY (github_id, device)
) STRICT;
