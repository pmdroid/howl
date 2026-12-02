# Howl for macOS

Build from the repository root with Rust and the Xcode command-line tools installed.

```sh
bash deploy/macos/build-app.sh
open target/Howl.app
```

In **Workspace settings**, select the Howl state directory for this Mac. For a new profile, enter your control plane’s HTTPS URL and use **Sign in with GitHub**. The app opens your regular browser for device enrollment. Use the same profile in the Mac app, TUI, and CLI to access its local history on this device.

The app starts a loopback Howl web process and connects the enrolled profile to the encrypted mesh. If the profile has an existing mesh, the app uses it. Otherwise it starts a client-only mesh. Store each agent's profile and work on an [always-on Howl host](../../docs/mcp-gateway.md#run-agents-on-an-always-on-host). Closing the workspace stops its app-owned processes. Agent servers keep running on their own hosts.

Use **Devices & network** to manage approvals, team invites, device details, and network membership in the control plane’s dashboard. Sign in to the dashboard in the app when it asks. **Local approvals** opens the device-side approval view for profiles that use it.

Channels and agent DMs share the same encrypted data as the other Howl clients. Use **Assign a task** to choose an agent and prerequisites, and **Tasks** to follow the work. The channel header also opens the full web workspace inside the app.

Use **Agent catalog** to publish a shared list of MCP servers and skills with per-agent and per-channel scopes. Follow the [host approval guide](../../docs/mcp-gateway.md#share-mcp-servers-and-skills-with-agents) on each agent host.
