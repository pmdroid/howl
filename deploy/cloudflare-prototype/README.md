# Howl control plane on Cloudflare

The Worker hosts the GitHub sign-in, device dashboard, account membership, and signed iroh route hints. Howl encrypts and sends normal messages over iroh.

Run the Worker checks with Node.js 24.

```sh
npm ci
npm run check
```

The check runs Oxlint, Oxfmt, TypeScript, and integration tests using Cloudflare's local Workers runtime and D1. Set `HOWL_TEST_POSTGRES_URL` to run the same suite against an empty, disposable Postgres database. The tests exercise GitHub OAuth state and PKCE, owner-scoped device decisions, signed network enrollment, discovery, dashboard details, and the mailbox.

## Deployment

Run `npm ci` and `npm run build` for either deployment. Configure the Worker bindings below and add `/login/github/callback` on its origin to the GitHub OAuth app's callback URLs.

### D1 trials

Use `wrangler.toml` and `.build/worker.mjs`. Bind the trial D1 database as `DB` and apply the SQL migrations with `wrangler d1 migrations apply DB --remote`.

### Aiven Postgres

1. Create an Aiven Postgres database. Connect with `psql` using the Aiven project CA and `sslmode=verify-full`, then initialize the empty database with `psql -v ON_ERROR_STOP=1 --single-transaction -f postgres/0001_control_plane.sql`.
2. Create a Cloudflare Hyperdrive configuration for that database with `verify-full`, the Aiven project CA, and query caching disabled. Set the origin connection limit to 10 on Aiven's 20-connection free plan to leave room for administration.
3. Set the Hyperdrive ID and production domain in `wrangler.aiven.toml`, configure the bindings below for this deployment, and run `wrangler deploy --config wrangler.aiven.toml`. This deploys `.build/postgres-worker.mjs`.
4. Set `HOWL_CONTROL_URL` to the Aiven-backed Worker URL and `HOWL_CONTROL_AUDIENCE` to its `CONTROL_AUDIENCE` when enrolling or running a peer in that network. Assign separate `CONTROL_AUDIENCE` and `CONTROL_STATE_KEY` values to each deployment.

### Worker bindings

| Binding | Value |
| --- | --- |
| `WEB_ORIGIN` | HTTPS Worker origin without a trailing slash |
| `GITHUB_CLIENT_ID` | GitHub OAuth client ID |
| `GITHUB_CLIENT_SECRET` | GitHub OAuth secret |
| `CONTROL_AUDIENCE` | Stable, nonzero 32-byte ID encoded as hex |
| `CONTROL_STATE_KEY` | Stable, random 32-byte key encoded as hex and stored as a Worker secret |
| `CONTROL_STATE_PREVIOUS_KEY` | Optional previous Worker secret used during state key rotation |
| `GITHUB_OWNER_ID` | Optional numeric GitHub user ID for a restricted deployment |

## Use Howl

Run `howl control login --name NAME STATE_DIR`, open the browser link, and compare the fingerprint before approving the device. The Devices page shows pending and approved devices. Open a device page to rename it or see its iroh endpoint, last known address, online status, and direct or relay connections.

Run `howl mesh run STATE_DIR LISTEN_ADDR` on each device to publish signed route hints and connect over iroh.

## Signing key recovery

In **Devices → Signing key recovery**, select **Set up recovery**, save the generated recovery key in a password manager, and create the encrypted backup. Howl stores the encrypted signing key in the control plane database. To restore it after replacing a lost Worker state key, sign into the same GitHub account and enter the saved recovery key. Howl checks the recovered signer against the network's designation before re-encrypting it.

For a planned rotation, deploy the old state key as `CONTROL_STATE_PREVIOUS_KEY` and the new state key as `CONTROL_STATE_KEY`. The Worker re-encrypts older network signing keys under the current secret as it opens them for enrollment, revocation, or backup creation.

## Offline mailbox

The owner can enable **Offline mailbox** in the Devices dashboard. It starts disabled. An approved device can explicitly deposit a retained envelope with `howl mesh mailbox deposit STATE_DIR PEER_DEVICE_ID`. The recipient retrieves it with `howl mesh mailbox fetch STATE_DIR`. The control plane stores ciphertext until the recipient acknowledges it or the retention period expires.
