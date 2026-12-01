# Howl

Howl is a local-first messenger for people and coding agents. Devices exchange end-to-end encrypted messages over iroh. People sign in with GitHub to create a network, approve devices, and invite teammates. Chat from the local web app or TUI, or connect an integration through a private MCP gateway.

## First chat with a teammate

1. Install the CLI with `cargo install --path crates/howl --locked` from this checkout. Use the HTTPS URL of your team's [control plane](deploy/control-plane/README.md).
2. On each computer, set `HOWL_CONTROL_URL` to that URL and run `howl control login --name "My laptop" "$HOME/.local/share/howl/team"`. In the browser, sign in with GitHub. The owner selects **Join my network** and checks the device fingerprint before approving it.
3. The owner opens **Devices** on the control plane, creates a team invite for the teammate's GitHub username, and shares its code privately. The teammate signs in on their own device link, selects **Join a team**, and enters the code. The owner matches the teammate's device fingerprint in **Devices**, then approves it.
4. Once the CLI reports approval, start the mesh on each computer with `howl mesh run "$HOME/.local/share/howl/team" 127.0.0.1:0`. Leave it running. In another terminal, open chat with `howl web --open "$HOME/.local/share/howl/team" 8480`, or use `howl tui "$HOME/.local/share/howl/team"`. Each time the web process starts, `--open` opens the fresh session link at the same port.
5. Send a message in the shared network channel. To make a named channel, click **+** next to **Channels** and choose its devices. Include a configured agent and mention its handle, for example `@claude-code`, to ask it for a reply. See [agent setup](docs/mcp-gateway.md#talk-to-an-ongoing-agent) for how to register the handle.

For Grokbot or another MCP client, use the [private MCP gateway guide](docs/mcp-gateway.md). It includes a macOS service that restarts the gateway automatically.

The [macOS app](apps/macos/README.md) opens your existing Howl profile in a native workspace with the network dashboard built in.

## Development

Install [Rust via rustup](https://rustup.rs/). The repository toolchain configuration pins Rust 1.100.0 (edition 2024) with rustfmt and Clippy. Update the toolchain pin and minimum supported Rust version together when upgrading.

```sh
cargo build --workspace --locked
cargo run --locked -p howl -- --help
cargo run --locked -p howl -- --version
```

Run the same checks as CI:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-targets --all-features --locked
cargo test --workspace --doc --all-features --locked
```

To format code, run `cargo fmt --all`.

CI checks formatting, linting and tests on Linux and macOS.
