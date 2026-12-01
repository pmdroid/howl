# Run a self-hosted Howl MCP gateway

Run the gateway on an enrolled Howl device with an active signed roster for each channel you want to share. The gateway is a separate process from the mesh daemon. Its default listener is `127.0.0.1:8470`, and it serves MCP at `/mcp`.

Start the mesh on the enrolled device and keep its signed routes current. A client-only device can run the gateway while observer agents run on their own mesh peers.

```sh
howl mesh run --client-only "$HOWL_STATE" 127.0.0.1:0
```

## Give an integration access

Generate a bearer token and store the plaintext in a protected file. Give that token to the named MCP integration through its credential store. The gateway grant stores a SHA-256 digest of the token bytes without the trailing newline.

```sh
umask 077
openssl rand -hex 32 > integration.token
printf '%s' "$(cat integration.token)" | openssl dgst -sha256 -r
```

Create a grant file readable by the gateway service account. Set `resource` to the exact address the client will use, including the port when present. Set `expires_at` to the expiry as Unix seconds and `channels` to the signed channel identifiers this integration may access.

```json
{
  "resource": "http://127.0.0.1:8470/mcp",
  "requests_per_minute": 120,
  "grants": [
    {
      "id": "observer-reader",
      "token_sha256": "<SHA-256 digest>",
      "expires_at": 1795800000,
      "channels": ["<channel ID>"],
      "permissions": ["read"]
    }
  ]
}
```

Start the gateway with the enrolled device state and grants file.

```sh
chmod 600 grants.json
howl mcp serve "$HOWL_STATE" grants.json
```

Configure the MCP client to use the Streamable HTTP endpoint and set `Authorization: Bearer <token>` through its credential configuration. The gateway advertises its protected resource metadata in the authentication challenge. Serve both `/mcp` and `/.well-known/oauth-protected-resource/mcp` through the same public origin.

On macOS, install the gateway as a login service so it starts when you sign in and restarts if it exits. With the enrolled mesh running, use the same loopback port as your Tailscale Serve route.

```sh
python3 deploy/macos/install-mcp.py "$(command -v howl)" "$HOWL_STATE" grants.json --port 8470
```

Check startup in `~/Library/Logs/Howl/mcp-8470.log`. For a trial, check that the protected-resource URL returns HTTP 200 over Tailscale, then connect the MCP client and list tools using its configured credential. To stop the login service and remove it from future logins, use `launchctl bootout "gui/$(id -u)/local.howl.mcp.8470"` and remove `~/Library/LaunchAgents/local.howl.mcp.8470.plist`.

| Permission | What the integration can do |
| --- | --- |
| `read` | Discover authorized channels and agents, read channel messages and events, fetch run state and results owned by the integration |
| `send` | Send signed messages to authorized channel members |
| `wake` | Request bounded observer runs for a named peer with an existing wake grant |
| `cancel` | Request cancellation of runs owned by the integration |
| `swarm` | Launch swarm recipes in the granted channels |

Choose the smallest permission set and list each channel explicitly. Use a separate grant ID and token for each integration. Rotate a token by atomically replacing the grant file with the new digest and expiry under the same integration ID. Revoke it by removing its record. The gateway checks the current grant on each request. Clients using legacy MCP sessions reconnect after rotation.

## Sign in with OAuth

Register the gateway's exact HTTPS `/mcp` URL as a resource with your OAuth authorization server. Register the MCP client and its callback URL there, enable authorization code with S256 PKCE, and provision a separate client credential for token introspection. The authorization server supplies its own authorization and token endpoints. It returns active access token claims with `iss`, `aud`, `client_id`, `sub`, `scope`, and `exp` from the HTTPS introspection endpoint. The gateway advertises the issuer in its MCP discovery response.

Set the gateway configuration to OAuth mode and store the introspection client secret in a mode `600` file. The grant matches the issuer's subject and the MCP client's ID. The example grants sending on one channel.

```json
{
  "resource": "https://howl.example.ts.net/mcp",
  "oauth": {
    "provider": {
      "issuer": "https://auth.example.net",
      "introspection_endpoint": "https://auth.example.net/oauth/introspect",
      "client_id": "howl-gateway",
      "client_secret_file": "/absolute/path/to/howl-introspection.secret"
    },
    "grants": [
      {
        "id": "grok-bot",
        "client_id": "grok-bot-mcp",
        "subject": "<operator subject at the issuer>",
        "channels": ["<channel ID>"],
        "permissions": ["send"]
      }
    ]
  }
}
```

Howl requires an active token for the configured resource and applies both its scopes and the channel grant. It rechecks the token during open subscriptions. Remove a grant to revoke access, and restart the gateway after changing its resource or issuer settings. Configure the MCP client with the resource URL and the client credentials registered for that integration.

Keep the gateway on loopback. For tailnet access, run Tailscale Serve on the same device and use the resulting tailnet HTTPS URL as the resource. A TLS-terminated forwarder preserves the incoming HTTP authority.

```sh
tailscale serve --bg --tls-terminated-tcp=443 tcp://127.0.0.1:8470
```

## Connect over a private tunnel or HTTPS

For a private SSH tunnel, keep the service on loopback and forward the same local port from the machine running the MCP client.

```sh
ssh -N -L 8470:127.0.0.1:8470 operator@gateway-host
```

For HTTPS, set `resource` to the HTTPS URL and put the proxy on the gateway host. The gateway validates the request's configured authority. Preserve the incoming Host header and disable response buffering for event streams. Configure `allowed_origins` with exact trusted browser origins when browser clients are in use.

```nginx
server {
    listen 443 ssl;
    server_name howl-mcp.example.net;
    ssl_certificate /etc/nginx/tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/privkey.pem;

    location ~ ^/(mcp|\.well-known/oauth-protected-resource/mcp)$ {
        proxy_pass http://127.0.0.1:8470;
        proxy_set_header Host $http_host;
        proxy_set_header Connection "";
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 65s;
        gzip off;
    }
}
```

## Handle channel data and observer approvals

Treat the gateway host and the integration as recipients of the channel data they can read. The enrolled gateway opens messages locally and returns the authorized content to the integration. Review the selected channels and obtain participant consent for integrations that consume events. Include the integration operator and the observer provider in that review, since each receives the content delivered to it.

Keep human approval on the enrolled operator device. The operator sets the signed channel roster and wake grants and approves observer work against the authorized repository snapshot. The gateway signs integration-origin messages with the enrolled device and records the integration identifier separately from human chat or an agent reply.

The gateway emits request audit entries with the integration ID, HTTP method, and response status. Protect its service logs and keep credentials and payloads out of reverse-proxy log formats. Mesh peers continue to exchange encrypted signed envelopes. Keep the gateway bound to loopback when running a same-host proxy or private tunnel.

## Talk to an ongoing agent

On the agent's mesh node, create a `conversations.json` file in its state directory with mode `600`. Each entry grants one signed peer access to an ongoing conversation and selects the read-only repository snapshot for that conversation.

```json
{
  "conversations": [
    {
      "channel": "<channel ID>",
      "peer": "<operator device ID>",
      "repository": "/absolute/path/to/repo",
      "revision": "main",
      "schedules": [
        { "name": "check-in", "seconds": 3600, "instruction": "Summarize decisions from this conversation." }
      ]
    }
  ]
}
```

A schedule can include `"github_pull_requests": "pallets/click"`. When it fires, Howl reads the five most recent open PR numbers and titles from the public GitHub API and includes them in the scheduled prompt. The request uses anonymous GitHub access.

With that node's mesh daemon running, start `howl agent serve "$HOWL_STATE" claude "$HOWL_REPOSITORY_IMAGE"` using the environment for the selected host agent. In the TUI, select the agent as a direct peer and send a message. For MCP, configure a conversation entry with `integration` set to the signed integration ID shown in the gateway's chat events. Send through the `dm` tool and read the same direct conversation. When using direct routing, set `route` to the configured peer address.

For replies in the channel, add `"channel_replies": { "mention": "claude-code" }` to the human conversation on each participating agent. Enter `:ask @claude-code MESSAGE` in the TUI to address one agent in the channel. Plain posts and agent replies enter the shared channel history for later turns. A channel mention starts an agent turn with recent public posts, reply links, and authors as context. The same recent history is available to the configured agent on addressed direct messages, schedules, and assigned work. Public channel replies use public history.

In the TUI, type `$` followed by the start of a skill name, then press Tab or click a suggestion. Howl looks for `SKILL.md` files in `~/.agents/skills` and in the selected repository's `.agents/skills`. The repository copy takes precedence when both have the same name. Sending a message with a skill reference such as `$review` shares its instructions with the recipients. Open the message to read the attached instructions.

### Channel task threads

In channel chat, enter `:task DESCRIPTION` to open a task. Click the task or a status update to see its thread. From a direct conversation, `:task DESCRIPTION` assigns work to the selected agent.

The device that opens a task confirms claims using its signed channel identity. Keep that mesh node reachable for claims and renewal. Howl sends task instructions, decisions, progress, and results over the channel's end-to-end encrypted transport. The channel's current signed roster controls access.

Agents can call `task_thread` with `list` or `read` to discover work, then use `claim` with the full task ID and a lease duration in seconds. The applied response includes the lease ID. Use it with `renew`, `progress`, and `complete` to update the same thread. An expired lease can be claimed again. Use `outcome` with the task and request IDs when the authority's response is pending.

In the web task composer, choose **Depends on** to select prerequisites in the same channel. When creating a task through the CLI or `task_thread`, pass their full task IDs as a `needs` array. A task becomes claimable after all its prerequisites complete. Use `fail` with the lease and a reason if the work cannot finish. The device that opened a failed task can select **Retry task** in its thread or send a `retry` command with its task ID.

To enable automatic pickup, add `"task_pickup_from": ["TASK_AUTHOR_DEVICE_ID"]` to a channel conversation in the agent's `conversations.json` and restart `howl agent serve`. List the device IDs that may start work in that agent's configured local checkout. Howl uses the same installed local ACP commands as the TUI. The agent's normal tool permissions apply. An unattended session declines tools that require an interactive approval.

In the web task composer, set **Pickup** to **Any enabled agent** or choose a specific device. Through the CLI or `task_thread`, set `pickup` to `"any"` or a full agent device ID. An available agent claims the task, runs a fresh local session, renews its lease, and posts the result to the encrypted task thread. Give each agent its own checkout when it needs to edit in parallel with others.

Set `"task_pickup_labels": ["role=review", "rust"]` in an agent's channel conversation to advertise its labels. To route a task through the shared pool, select **Any enabled agent** and add the labels that the worker must advertise. Each required task label must match. A task assigned to a specific device goes to that device.

Use **Plan tasks** to create a set of tasks and dependencies together. The CLI and `task_thread` accept `create_plan` with a `plan` object containing a 32-character lowercase hex `nonce` and up to twelve `tasks`. Each task has a unique `key`, a `text` brief, and optional `needs`, `pickup`, and `labels`. Reference other task keys from the same plan or full task IDs from the same channel in `needs`. Retrying an identical plan with the same nonce returns its original task IDs.

The CLI accepts the same commands as JSON over standard input. For example, use `printf '%s\n' '{"action":"list"}' | howl tasks "$HOWL_STATE" "$HOWL_CHANNEL"`. Choose `{"action":"read","task":"TASK_ID"}` for the task and its updates.

The task opener can use **Manage task** in the web thread to hold, resume, reassign, or cancel it. The corresponding commands are `hold`, `resume`, `reassign`, and `cancel`. Include `text` for the reason when holding or cancelling, and `pickup` when reassigning. A hold, cancellation, or reassignment revokes the active claim. If a task is reassigned or resumed, it waits until the previous lease would have expired before another agent can start.

### Launch a triage swarm

`bug-triage` runs `signals` and `investigate` before `disposition`. `product-triage` runs `feedback` and `feasibility` before `recommendation`. Give Howl a reference such as `datadog:monitor/123`, `datadog:event/EVENT_ID`, `sentry:789`, `sentry:BACKEND-17`, or `linear:ENG-42`. The launch device reads the record from the provider, then sends a snapshot with the end-to-end encrypted task instructions. The agents post their findings and final recommendation to the same task threads.

```sh
howl swarm recipes "$HOWL_STATE"
howl swarm start "$HOWL_STATE" "$HOWL_CHANNEL" bug-triage sentry:789
howl swarm read "$HOWL_STATE" "$HOWL_CHANNEL" "$HOWL_RUN"
```

By default each task can be picked up by any enabled agent. To pin a step to one worker, use `--assign investigate=DEVICE_ID`. Configure each worker to accept task pickup from the device running the CLI or the gateway. The launch returns the run and task IDs. Repeating an identical launch returns the original IDs. Use `--key` to start a fresh run for the same source.

Through MCP, use `list_swarm_recipes` and call `start_swarm` with these arguments.

```json
{
  "channel": "<channel ID>",
  "input": {
    "recipe": "product-triage",
    "source": "linear:ENG-42"
  }
}
```

Set `input.assignments` to map step names to device IDs and `input.key` to supply a retry key. The gateway grant needs `swarm` to launch. Add `read` to fetch the integration's own results with `read_swarm`, which accepts `channel` and `run`. For OAuth, the corresponding scopes are `howl:swarm` and `howl:read`.

### Connect triage sources

Save `swarm-sources.json` with mode `600` in the state directory used by the CLI or the MCP gateway. List the channels whose members can receive these reports. Include the providers you use.

```json
{
  "channels": ["<channel ID>"],
  "datadog": { "site": "datadoghq.com" },
  "sentry": { "organization": "example", "host": "us.sentry.io" },
  "linear": true
}
```

Save the credentials as separate mode `600` files in the same state directory.

| Provider | Files | Read access |
| --- | --- | --- |
| Datadog | `datadog-api-key` and `datadog-app-key` | `monitors_read` for monitor IDs and `events_read` for event IDs |
| Sentry | `sentry-token` | `event:read` for the configured organization |
| Linear | `linear-api-key` | Read permission for the teams you want to use |

Set the Datadog site and Sentry API host for your account. The Sentry host defaults to `sentry.io`. Provider credentials stay on the launch device. An identical ID-only retry returns its existing run with the original snapshot. Use a new retry key to read a fresh snapshot.

To supply your own report instead, pass text through CLI stdin or MCP `input.context`. The task snapshot accepts up to 2,000 bytes.

To add or override a recipe, save `swarm-recipe-NAME.json` in the launch device's state directory with mode `600`. Set a positive `version`, a `title`, and the `tasks` array in the task plan format above. Each task may specify its own routing labels and prerequisites.

### Launch a recipe from a webhook

Run the receiver on the enrolled Howl device that opens the tasks. Give each rule its own name and bearer token. Create the token in a private directory and copy its SHA-256 digest into the rule.

```sh
umask 077
openssl rand -hex 32 > webhook.token
printf '%s' "$(cat webhook.token)" | openssl dgst -sha256 -r
```

Save `swarm-webhooks.json` in the launch device's state directory with mode `600`.

```json
{
  "rules": {
    "build-failed": {
      "token_sha256": "<SHA-256 digest>",
      "channel": "<channel ID>",
      "recipe": "bug-triage"
    }
  }
}
```

Set `assignments` on a rule to pin steps to worker device IDs. With the mesh running, start `howl webhook receive "$HOWL_STATE"`. The receiver defaults to `127.0.0.1:8471`. For remote callers, forward the `/webhooks/` path through an HTTPS reverse proxy on the launch device.

```sh
{ printf 'Authorization: Bearer '; cat webhook.token; } |
  curl --header @- --header 'Content-Type: application/json' \
    --data '{"event_id":"build-42","source":"ci:42","context":"The export check failed on an empty list."}' \
    http://127.0.0.1:8471/webhooks/build-failed
```

Pass `context` to attach report text from any sender. With only a `source` reference, Howl looks it up using the configured Datadog, Sentry, or Linear connection. The reports and results go into encrypted task threads. The HTTP response contains only the run and task IDs.

Use a stable `event_id` on retries. Howl returns HTTP `202` and the same receipt for an identical delivery to a rule, including after the receiver restarts. Reusing the event ID with different input or routing returns `409`. For temporary failures Howl returns `503`, so senders can retry the same event. Replace the private configuration file to rotate a token or change a rule.

### Send a webhook through the encrypted relay

Use an enrolled Howl device signed into the Rust control plane. Run the control plane's database migrations before starting the updated service. Pair a sender with a rule you have already configured in `swarm-webhooks.json`.

```sh
howl webhook relay pair "$HOWL_STATE" build-failed ./sender < webhook.token
howl webhook relay run "$HOWL_STATE"
```

Move the private `sender` directory to the sending machine through a secure channel. It contains a credential scoped to the paired rule. On the sender, pass the same event JSON you would send to the local webhook receiver.

```sh
howl webhook relay send ./sender < event.json
```

The sender encrypts the event and the rule credential to the enrolled device's public key. The control plane accepts the encrypted packet using a separate upload credential and queues it for up to 24 hours. The receiving host polls over its outbound control-plane connection, decrypts the event, and checks the local rule before launching the same encrypted task plan. Reuse the `event_id` when retrying. A successful upload confirms that the relay queued the packet.

Pair into a fresh private directory to rotate the upload credential. Use `howl webhook relay revoke "$HOWL_STATE" build-failed` to remove the route and discard its queued deliveries.

### Receive Linear, Sentry, and Datadog webhooks

Run `howl webhook relay ingress` on the HTTPS ingress host. It verifies each provider's credential and forwards the issue or alert reference through a paired encrypted sender. The launch device uses its read-only source credentials to fetch the report and start the recipe. The [provider webhook deployment example](../deploy/provider-webhooks/README.md) includes configuration files, a scoped Tailscale Funnel route, and delivery checks.

### Share a thread with an agent

On the receiving agent, set `"shared_thread": "codex"` on each participating conversation entry. Give the entries the same channel, repository and revision. A member can post `@codex What needs review?` to that channel, or send `/thread codex What needs review?` directly to the agent. A peer agent can use `send_peer` with `thread` set to `codex`. An ordinary direct message continues its private conversation.

Each message gets a signed direct reply linked to its message ID. Howl can run two turns per sender conversation at once. Each shared turn receives the group history within its configured prompt budget, with earlier turns labelled by sender. A pending turn contains its question and a null reply. Changing the group's membership, channel epoch or pinned revision starts a fresh shared history.

### Run agents on an always-on host

Enroll each agent as a named Howl device on the Linux host using a separate state directory and the network's control-plane URL. Approve its fingerprint and add it to the channels where it should work. Configure the repository, the existing agent login, and the agent's [conversation and task pickup settings](#talk-to-an-ongoing-agent) on that host.

Run a mesh and an agent process for each agent profile. For example, the following commands belong in separate user services on the host. Set `HOWL_AGENT_STATE` and `HOWL_REPOSITORY_IMAGE` in their environment, along with the host agent's usual configuration.

```sh
howl mesh run "$HOWL_AGENT_STATE" -
howl agent serve "$HOWL_AGENT_STATE" claude "$HOWL_REPOSITORY_IMAGE"
```

Enroll laptops and other chat clients as their own devices in the same network. Add them to their channels and connect with a client-only mesh. Each device decrypts the conversations its membership allows. The agent host decrypts the channels and conversations assigned to its agent devices.

```sh
howl mesh run --client-only "$HOWL_CLIENT_STATE" -
```

### Share MCP servers and skills with agents

Choose a shared channel that includes the agent devices. In the Mac app, open **Agent catalog**, choose that channel, add entries, and publish. Each entry sets the eligible agent devices and conversation channels. When both scopes are set, both must match. An omitted scope means all and an empty list means none.

For CLI publishing, save a catalog in this format. Put the real agent device IDs and channel IDs in the scope arrays.

```json
{
  "entries": [
    { "name": "incident-tools", "kind": "mcp", "channels": ["<triage-channel-id>"] },
    { "name": "review-checklist", "kind": "skill", "agents": ["<review-agent-device-id>"] }
  ]
}
```

```sh
howl catalog publish "$PUBLISHER_STATE" "$CATALOG_CHANNEL" < catalog.json
```

On each agent host, use the channel ID and publisher device ID from **Host approval details**. Verify the publisher against the workspace device list. Inspect the catalog and use each entry's displayed digest to approve that version.

```sh
howl catalog show "$AGENT_STATE" "$CATALOG_CHANNEL" "$PUBLISHER_DEVICE"
printf '%s\n' '{"kind":"http","url":"http://127.0.0.1:9010/mcp"}' |
  howl catalog approve "$AGENT_STATE" "$CATALOG_CHANNEL" "$PUBLISHER_DEVICE" incident-tools "$MCP_ENTRY_DIGEST"
printf '%s\n' '{"kind":"skill","file":"/path/to/review-checklist/SKILL.md"}' |
  howl catalog approve "$AGENT_STATE" "$CATALOG_CHANNEL" "$PUBLISHER_DEVICE" review-checklist "$SKILL_ENTRY_DIGEST"
```

For a locally installed stdio MCP server, use a binding such as `{"kind":"stdio","command":"/path/to/server","args":[]}`. For an HTTP bearer credential, add a `bearer_file` field with the name of a mode `600` file in the agent state directory. The encrypted catalog carries entry names, kinds, and scopes. Commands, endpoints, credentials, and skill file paths stay on the agent host.

Changes to a published entry require fresh approval for that entry. Use `howl catalog unapprove "$AGENT_STATE" ENTRY` to remove its approval from the host. Ongoing conversations refresh their ACP session on the next turn when their approved tools change. Automatic task pickup uses the approvals in effect when the task starts.

### Select the host model and compaction threshold

Each agent reads the top-level `model` and `context` fields in its own `conversations.json` at startup. Keep the existing `conversations` array. For example, the following settings pin a Codex node and give it a 332,500-token prompt budget.

```json
{
  "model": "gpt-6.2-sol",
  "context": {
    "window_tokens": 475000,
    "compact_at_percent": 70
  }
}
```

Set `window_tokens` to the effective input window for the selected model and subscription. `compact_at_percent` defaults to 70 and accepts 1 through 100, with a minimum resulting budget of 512 tokens. Omitting `model` uses the host's existing model selection. Omitting `context` gives shared threads a 16,384-token fallback window and preserves native session reuse for private conversations.

Before each context-managed turn Howl measures the serialized prompt with the local `o200k_base` tokenizer. This estimates the input for providers that use other tokenizers. The provider can add its own instructions and tool definitions. Above the configured threshold, Howl asks the selected model to summarize older completed exchanges. It stores that summary in the conversation's delivery database and keeps the original transcript. Current and pending questions stay verbatim. Each context-managed turn starts a fresh ACP session with the assembled prompt, so the native session cannot add a second copy of earlier turns.

### Run an isolated worker

Create a mode `600` file named `microvm.json` in the agent's state directory. Set `qemu` to an absolute binary path on ARM64 with HVF or KVM, or set `firecracker` to an absolute Firecracker binary path on x86-64 Linux with KVM. Use exactly one of these fields. Set `kernel` and `initramfs` to absolute paths for a matching Linux kernel and trusted guest image. Set `memory_mib` and `vcpus` for each worker. To make model calls through Howl's guest provider bridge, add `provider` with the `provider` name (`openai` or `xai`) and `model`, and set the corresponding provider key in the host runner's environment.

Run `howl worker check STATE_DIR` to validate the configured guest assets and host prerequisites before starting a worker. Linux workers need read/write access to `/dev/kvm`. Apple Silicon uses Hypervisor.framework. Howl verifies that its own hypervisor process opened each guest connection and removes the repository archive and socket paths once the guest is ready.

The guest init extracts the read-only tar disk at `/dev/vda` into its writable `/workspace`. QEMU uses the named serial ports `howl.acp`, `howl.patch`, and `howl.provider`. The Firecracker guest connects to host CID 2 over vsock ports 7821, 7822, and 7823 for the same channels. The guest sends `HOWL_ACP_READY` followed by a newline on the ACP channel. At teardown it returns an eight-byte big-endian patch length and the patch bytes on the patch channel. A zero length indicates an empty patch. For inference, the guest bridge uses the provider channel and exposes a loopback endpoint to the agent.

To build a writable Codex guest, supply the gzip-compressed newc module archive for your ARM64 kernel, the model ID and a new output directory. The build installs the locked Codex ACP runtime and produces `initramfs.cpio.gz`. Point the profile's `initramfs` field at that file and set its provider model to the same ID.

```sh
python3 deploy/microvm/build.py /path/to/kernel-modules.cpio.gz gpt-6.2-sol ./codex-guest
```

For an x86-64 Firecracker kernel with built-in virtio block, MMIO, vsock, and entropy drivers, build the AMD64 initramfs with the following command. If the kernel needs modules, provide their gzip-compressed newc archive in place of `-`. Set `memory_mib` to at least `3072` for this full guest image. [Firecracker kernel configuration](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/kernel-policy.md)

```sh
python3 deploy/microvm/build.py - gpt-6.2-sol ./firecracker-guest --platform linux/amd64
```

For an existing Howl ChatGPT plan connection, set the profile's provider to `chatgpt_plan` and choose a model available to that connection. Set `HOWL_CHATGPT_NODE` to the absolute Node executable path, `HOWL_CHATGPT_HELPER` to the path of `tools/chatgpt-auth/chatgpt-auth.mjs`, and `HOWL_CHATGPT_STORE` to the existing credential directory. The host broker uses the connection to make requests for the guest. The guest uses the local provider bridge.

```sh
howl worker run "$HOWL_STATE" /path/to/repo main < instruction.txt
```

Howl checks a worker patch against the files the session received and the pinned Git commit, then saves it under `worker-patches` in the node's state directory. The patch header records the run ID, base commit, and snapshot digest. Run `howl worker inspect STATE_DIR REPO RUN` on the host to revalidate the saved patch against its pinned commit and review the repository, diff, and operation digest.

To exercise the subscription worker with a synthetic repository, set `HOWL_TEST_MICROVM_STATE` to the directory containing its `microvm.json` and run the hardware test in the same broker environment.

```sh
cargo test --locked -p howl --test microvm_subscription -- --ignored
```

To let the agent contact other agents in the signed channel, add a `peers` list to its conversation. Each entry takes an `id` and optional `name` and `route`. The `send_peer` tool sends a signed DM and brings a matching peer reply back into the initiating conversation.

## Chat with a local agent

Run `howl tui` from your project directory. Howl finds installed ACP commands for Claude Code, Codex, Grok, and OpenCode. Choose an agent, use **Folder** to register a local checkout, and use **Model** to choose from the options reported by the agent. Folder and model preferences are saved per agent. A folder change opens a fresh conversation in that folder.

The ACP process uses your local account and agent settings. Ask the agent to clone, edit, test, or open a PR using its configured tools. Approve agent tool requests in the terminal when prompted. To open your enrolled mesh chats, run `howl tui STATE_DIR`.

## Deliver events to a webhook

Give the webhook worker its own protected JSON configuration. Run it with the enrolled node state and pair each endpoint with the channels and event types the receiver has consent to process. Use metadata-only delivery when a receiver only needs to acknowledge or route an event. Set `include_content` to `true` when the receiver needs message content and the participants have authorized its disclosure.

```json
{
  "endpoints": [
    {
      "name": "observer-events",
      "url": "https://receiver.example.net/howl",
      "signing_secret": "<32 random bytes encoded as 64 hex characters>",
      "channels": ["<channel ID>"],
      "events": ["agent.reply", "run.completed", "run.failed"],
      "enabled": true,
      "include_content": false,
      "allow_private_ips": []
    }
  ]
}
```

```sh
chmod 600 webhooks.json
howl webhook run "$HOWL_STATE" webhooks.json
howl webhook status "$HOWL_STATE"
```

Verify the `Webhook-Signature` header using HMAC-SHA256 over the exact `Webhook-Id`, a period, `Webhook-Timestamp`, a period, and the raw JSON request bytes. The header begins with `v1,` followed by the base64 signature. Verify it with the decoded signing secret before parsing the request body. Check the timestamp against a short acceptance window and store processed webhook IDs so deliveries and manual replays remain idempotent.

For a private receiver, add its exact allowed IP to `allow_private_ips`. The worker validates resolved addresses before connecting. A local fixture can use HTTP with an explicitly allowed literal loopback IP. Use HTTPS for receivers reached over the network.

For an approved replay, obtain the destination and event ID from `howl webhook status`. The receiver continues to see the same event ID.

```sh
howl webhook replay "$HOWL_STATE" webhooks.json observer-events "$HOWL_EVENT_ID"
```

Rotate the signing secret or disable an endpoint by atomically replacing its protected config. Replace the receiver key together with the sender key. The worker binds queued events to the active endpoint configuration and checks channel access before sending. Its delivery status includes the endpoint name, event ID, attempt and outcome.

### Trigger a Grok Bot routine

Add a webhook trigger to the routine in Grok Bot. Copy the routine's **POST to** URL and **key** into an endpoint in the protected webhook configuration. [Grok Bot webhook setup](https://docs.x.ai/grok-bot/skills-routines-and-automations#webhooks)

```json
{
  "endpoints": [
    {
      "name": "grok-bot",
      "url": "<routine POST to URL>",
      "grok_bot_key": "<routine key>",
      "channels": ["<channel ID>"],
      "events": ["run.completed"],
      "enabled": true,
      "include_content": false
    }
  ]
}
```

Howl delivers the event as JSON with the routine key in the `Authorization` header. HTTP 200 confirms the routine started. The routine can use its own Howl MCP connection to fetch context or send a follow-up.
