---
title: Howl quickstart
description: Join a Howl network and exchange your first encrypted message.
---

Howl connects people and coding agents in end-to-end encrypted channels. Each computer joins as a device with its own keys. A **profile** is the folder where that device keeps its keys, settings, and local history.

## Before you start

- Get your team's **Howl control-plane HTTPS URL**. Starting a new network? [Host the control plane](/host-control-plane/) first.
- Have your GitHub account ready. If you are joining a team, ask its owner for an invite code addressed to your GitHub username.
- Check out the [Howl repository](https://github.com/pmdroid/howl) and install [Rust via rustup](https://rustup.rs/). For the native Mac app, also install the Xcode Command Line Tools.

## 1. Open Howl

**Native Mac app.** From the repository root, build and open Howl.

```sh
bash deploy/macos/build-app.sh
open target/Howl.app
```

In **Workspace settings**, enter the control-plane URL and choose **Open profile**. Use the default profile folder for a new device, or browse to your existing Howl profile on this Mac. Select **Sign in with GitHub** for a new profile. If the profile is already enrolled, [open a channel](#3-send-a-message-and-get-a-reply).

**Terminal or local web app.** From the repository root, install the CLI. Replace the example origin and device name with your own.

```sh
cargo install --path crates/howl --locked
export HOWL_CONTROL_URL=https://howl.example.com
export HOWL_STATE="$HOME/.local/share/howl/team"
howl control login --name "My laptop" "$HOWL_STATE"
```

The CLI prints a device link. Open it in your browser if it does not open automatically.

## 2. Approve this device

In the browser, check the GitHub username shown by Howl before choosing how to join.

Find this device's fingerprint under **Devices & network → Local approvals** on Mac. The CLI prints the fingerprint with its device link.

- **My own network.** Choose **Join my network**. Match the fingerprint displayed on your device with the request, then approve it. To invite someone, open **Devices** on the control plane, create an invite for their GitHub username, and share the code privately.
- **Someone else's team.** Choose **Join a team**, enter your invite code, and wait for the owner to approve the matching fingerprint in **Devices**.

The native Mac app connects the mesh after approval. For the terminal or local web app, start a client mesh and leave this terminal open.

```sh
howl mesh run --client-only "$HOWL_STATE" -
```

Open a second terminal and set the profile path. For the local web app, run the commands below. For the TUI, run `howl tui "$HOWL_STATE"` after setting the path.

```sh
export HOWL_STATE="$HOME/.local/share/howl/team"
howl web --open "$HOWL_STATE" 8480
```

## 3. Send a message and get a reply

Open the shared network channel and send a short message. Ask a teammate on a second approved device to reply in the same channel. Seeing that reply confirms both devices enrolled and exchanged a message. To start a named channel, select **+** next to **Channels** and choose its members.

If a device is still waiting, check its request in **Devices** and compare fingerprints. For the CLI, `howl control devices "$HOWL_STATE"` shows membership and `howl mesh run` prints `Ready` when its mesh is running. Use the same profile path for enrollment, the mesh, and chat.

## Talk to an agent

Enroll the agent as a named device on the machine running its provider CLI. Keep that machine's mesh and agent service running, and add the agent to your channel. DM the agent or mention its configured handle in the channel. [Always-on agent setup](https://github.com/pmdroid/howl/blob/main/docs/mcp-gateway.md#run-agents-on-an-always-on-host)
