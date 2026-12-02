use std::{
    env, fs, io, os::unix::fs::PermissionsExt, path::PathBuf, process::Stdio, sync::Arc,
    time::Duration,
};

use rustix::process::{Pid, Signal, kill_process_group};
use tokio::{
    process::{Child, Command},
    sync::{mpsc, watch},
    time::timeout,
};

use super::{Approval, LocalControls, ManagedSession, Models};
use agent_client_protocol::v1::schema::McpServer;

#[derive(Clone, Copy)]
pub(crate) struct Driver {
    pub(crate) name: &'static str,
    pub(crate) key: &'static str,
    command: &'static str,
    configured: &'static str,
    arguments: &'static [&'static str],
}

pub(crate) const DRIVERS: [Driver; 4] = [
    Driver {
        name: "Claude",
        key: "claude",
        command: "claude-agent-acp",
        configured: "HOWL_HOST_CLAUDE_ADAPTER",
        arguments: &[],
    },
    Driver {
        name: "Codex",
        key: "codex",
        command: "codex-acp",
        configured: "HOWL_HOST_CODEX_ADAPTER",
        arguments: &[],
    },
    Driver {
        name: "Grok",
        key: "grok",
        command: "grok",
        configured: "HOWL_HOST_GROK",
        arguments: &["--no-auto-update", "agent", "stdio"],
    },
    Driver {
        name: "OpenCode",
        key: "opencode",
        command: "opencode",
        configured: "HOWL_HOST_OPENCODE",
        arguments: &["acp"],
    },
];

pub(crate) struct LocalAgentSession {
    pub(crate) acp: Arc<ManagedSession>,
    pub(crate) models: watch::Receiver<Option<Models>>,
    pub(crate) approvals: mpsc::Receiver<Approval>,
    _process: AgentProcess,
}

struct AgentProcess(Child);

impl Drop for AgentProcess {
    fn drop(&mut self) {
        if let Some(group) = self
            .0
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw)
        {
            let _ = kill_process_group(group, Signal::KILL);
        }
    }
}

impl LocalAgentSession {
    pub(crate) async fn start(
        state: PathBuf,
        driver: Driver,
        executable: PathBuf,
        folder: PathBuf,
        model: Option<String>,
        servers: Vec<McpServer>,
    ) -> io::Result<Self> {
        let (selected, models) = watch::channel(None);
        let (permissions, approvals) = mpsc::channel(1);
        let mut command = Command::new(executable);
        if let Some(node) = env::var_os("HOWL_HOST_NODE").map(PathBuf::from)
            && node.is_absolute()
            && let Some(directory) = node.parent()
        {
            let path = env::var_os("PATH").unwrap_or_default();
            let path = env::join_paths(
                std::iter::once(directory.to_owned()).chain(env::split_paths(&path)),
            )
            .map_err(io::Error::other)?;
            command.env("PATH", path);
        }
        if driver.key == "claude" {
            command.env("CLAUDE_AGENT_ACP_PROTOCOL", "v1");
            if let Some(path) = env::var_os("HOWL_HOST_CLAUDE") {
                command.env("CLAUDE_CODE_EXECUTABLE", path);
            }
        }
        let mut process = AgentProcess(
            command
                .args(driver.arguments)
                .current_dir(&folder)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .process_group(0)
                .kill_on_drop(true)
                .spawn()?,
        );
        let pipes = (
            process.0.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?,
            process.0.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?,
        );
        let result = timeout(
            Duration::from_secs(40),
            ManagedSession::local_chat(
                &state,
                folder,
                pipes,
                LocalControls {
                    models: selected,
                    permissions,
                    preferred_model: model,
                },
                servers,
            ),
        )
        .await
        .map_err(io::Error::other)
        .and_then(|result| result.map_err(io::Error::other));
        Ok(Self {
            acp: Arc::new(result?),
            models,
            approvals,
            _process: process,
        })
    }
}

pub(crate) fn find(driver: Driver) -> Option<PathBuf> {
    let explicit = env::var_os(driver.configured).map(PathBuf::from);
    let search = env::var_os("PATH").unwrap_or_default();
    let home = env::var_os("HOME").map(PathBuf::from);
    explicit
        .into_iter()
        .chain(env::split_paths(&search).map(|dir| dir.join(driver.command)))
        .chain(home.into_iter().flat_map(|home| {
            [
                home.join(".local/bin").join(driver.command),
                home.join(format!(".{}/bin/{}", driver.command, driver.command)),
            ]
        }))
        .find(|path| {
            path.is_absolute()
                && fs::metadata(path)
                    .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}
