# Howl for macOS

Build from the repository root with Rust and the Xcode command-line tools installed.

```sh
bash deploy/macos/build-app.sh
open target/Howl.app
```

In **Workspace settings**, select your existing Howl state directory. For a new profile, enter your control plane’s HTTPS URL and use **Sign in with GitHub**. The app opens your regular browser for device enrollment. Use the same profile in the Mac app, TUI, and CLI to access its local history.

The app starts a loopback Howl web process for the selected profile. Use **Start mesh for this profile** in Workspace settings if you have no mesh running already. Agent services use the same profiles and sign-ins as the CLI. When you close the workspace, the app stops the processes it started.

Use **Devices & network** to manage approvals, team invites, device details, and network membership in the control plane’s dashboard. Sign in to the dashboard in the app when it asks. **Local approvals** opens the device-side approval view for profiles that use it.

Channels and agent DMs share the same encrypted data as the other Howl clients. Use **Assign a task** to choose an agent and prerequisites, and **Tasks** to follow the work. The channel header also opens the full web workspace inside the app.
