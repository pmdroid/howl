# Howl's Rust control plane

Run `bash deploy/control-plane/test-postgres.sh` from the repository root to verify the service with a disposable PostgreSQL database and the current Howl CLI. Use `cargo build --locked --release -p howl-control-plane` to build the server.

Create an empty PostgreSQL database and a login role named `howl_control_runtime` without administrative privileges. Grant the runtime role permission to connect to the database. Use a separate database owner to run `howl-control-plane --migrate`. The migrations grant the runtime role access to the tables and functions it uses. Run the service as `howl_control_runtime` after migrations finish.

| Environment variable | Value |
| --- | --- |
| `HOWL_CONTROL_DATABASE_URL` | PostgreSQL connection string for the role running the command |
| `HOWL_CONTROL_DATABASE_CA` | Path to the PEM CA certificate for remote PostgreSQL. For Aiven, use the project CA and the service hostname. |
| `HOWL_CONTROL_BIND` | Local HTTP listener. Defaults to `127.0.0.1:8080`. |
| `HOWL_CONTROL_WEB_ORIGIN` | HTTPS origin served by the reverse proxy |
| `HOWL_GITHUB_CLIENT_ID` | GitHub OAuth client ID |
| `HOWL_GITHUB_CLIENT_SECRET` | GitHub OAuth client secret |
| `HOWL_CONTROL_AUDIENCE` | Stable 32-byte identifier encoded as hex |
| `HOWL_CONTROL_STATE_KEY` | Stable random 32-byte encryption key encoded as hex |

Point an HTTPS reverse proxy at the local HTTP listener. Add `/login/github/callback` on `HOWL_CONTROL_WEB_ORIGIN` to the GitHub OAuth app's callback URLs. Run `HOWL_CONTROL_URL=https://your-howl-host.example howl control login --name NAME STATE_DIR` to link a fresh device. The device opens a browser link and the owner can approve it from the dashboard.

To open a device link directly on the team invite form, add `team.` immediately after `#` in the link. The teammate enters the invite code after signing in.

Howl exchanges messages over iroh. Owners can enable the encrypted offline mailbox from the Devices page. The [Cloudflare D1 trial configuration](../cloudflare-prototype/README.md) uses its own endpoint and database.
