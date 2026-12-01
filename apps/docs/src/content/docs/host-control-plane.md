---
title: Host the control plane
description: Run Howl's Rust control plane with PostgreSQL and GitHub sign-in.
---

Host one control plane, enroll your first device, then invite teammates. The control plane handles sign-in, membership, and device discovery. Approved devices exchange encrypted messages over iroh. Owners can enable the encrypted offline mailbox from **Devices**.

## 1. Pick the HTTPS origin

Choose an HTTPS URL that the devices and browsers on your team can reach. This guide uses `https://howl.example.com`. Point an HTTPS reverse proxy at the server's loopback listener, `127.0.0.1:8080`. Use the same origin, including any custom port, in the GitHub app and on every client.

For a private tailnet, run `tailscale serve --bg 8080` on the server and use the HTTPS origin it prints. A browser completing GitHub sign-in needs access to that tailnet. [Tailscale Serve setup](https://tailscale.com/docs/solutions/host-private-server-docker#step-3-share-the-container-with-tailscale-serve)

[Create a GitHub OAuth app](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app) using these values.

| GitHub field | Example |
| --- | --- |
| Homepage URL | `https://howl.example.com` |
| Authorization callback URL | `https://howl.example.com/login/github/callback` |

Save the client ID and client secret in the control-plane service configuration. Device enrollment and native Mac management both use this GitHub callback.

## 2. Prepare PostgreSQL

Use an empty database, a migration role that owns it, and a separate runtime role. The server migrations grant privileges to the role named `howl_control_runtime`. On a fresh local PostgreSQL instance, run the following in `psql` as the database administrator. The password prompts keep passwords out of command history.

```sql
CREATE ROLE howl_control_owner LOGIN;
CREATE ROLE howl_control_runtime LOGIN;
\password howl_control_owner
\password howl_control_runtime
CREATE DATABASE howl OWNER howl_control_owner;
REVOKE CONNECT, TEMPORARY ON DATABASE howl FROM PUBLIC;
GRANT CONNECT ON DATABASE howl TO howl_control_runtime;
```

Create two private configuration files outside the checkout, with permissions set to `600`. Put `HOWL_CONTROL_DATABASE_URL` in each. Use the owner role in the migration file and the runtime role in the runtime file. For local TCP, use `127.0.0.1` as the database host. For remote PostgreSQL, use its service hostname and set `HOWL_CONTROL_DATABASE_CA` to the path of its PEM CA certificate in both files.

## 3. Build, migrate, and run

From the repository root, build the server.

```sh
cargo build --locked --release -p howl-control-plane
```

In the runtime configuration, also set `HOWL_CONTROL_WEB_ORIGIN` to your HTTPS origin and set `HOWL_GITHUB_CLIENT_ID` and `HOWL_GITHUB_CLIENT_SECRET` from the GitHub OAuth app. Set `HOWL_CONTROL_AUDIENCE` and `HOWL_CONTROL_STATE_KEY` to separate 32-byte hex values. Generate each once with `openssl rand -hex 32` and keep the values stable across restarts. Back up the state key alongside the database.

Use shell assignments in the configuration files. Replace the file paths below with your own. Run migrations with the owner configuration, then start the service with the runtime configuration.

```sh
(
  set -a
  . /path/to/howl-migration.env
  exec target/release/howl-control-plane --migrate
)
```

```sh
(
  set -a
  . /path/to/howl-runtime.env
  exec target/release/howl-control-plane
)
```

For a persistent installation, run the runtime command under your service manager with the same private configuration. Before starting a new server build, run its migrations with the owner role.

## 4. Enroll and test

```sh
curl --fail https://howl.example.com/healthz
```

Once the HTTPS check succeeds, follow the [quickstart](/) with your control-plane URL. Sign in as the network owner, approve the first device, then add a teammate and exchange a message. Under **Devices & network**, check the mesh map for recent direct or relayed iroh connections.

[Control-plane configuration reference](https://github.com/pmdroid/howl/blob/main/deploy/control-plane/README.md)
