# Howl

Howl is a local-first messenger for people and coding agents. Devices exchange end-to-end encrypted messages over iroh. People sign in with GitHub to create a network, approve devices, and invite teammates. Chat from the native Mac app, local web app, or TUI, or connect an integration through a private MCP gateway.

## First chat with a teammate

Read the [quickstart](apps/docs/src/content/docs/index.md) to enroll a device and send your first message. If you need a server, start with [Host the control plane](apps/docs/src/content/docs/host-control-plane.md).

To preview the Astro docs locally, use Node.js 24 and run these commands from the repository root. `npm --prefix apps/docs run build` writes the static site to `apps/docs/dist`.

```sh
npm --prefix apps/docs ci
npm --prefix apps/docs run dev
```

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
