use std::{
    io,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use rustix::process::{Pid, Signal, kill_process_group};
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
    time::timeout,
};

use crate::{managed_acp::ManagedSession, microvm::PATCH_LIMIT, observer::Snapshot};

pub(super) struct Worker {
    process: Process,
    pub(super) session: ManagedSession,
    snapshot: Snapshot,
    cwd: PathBuf,
    base: String,
    _directory: tempfile::TempDir,
}

impl Worker {
    pub(super) async fn start(
        state: &Path,
        snapshot: Snapshot,
        command: &[String],
    ) -> io::Result<Self> {
        let (program, arguments) = command.split_first().ok_or(io::ErrorKind::InvalidInput)?;
        let directory = tempfile::Builder::new()
            .prefix("howl-host-work-")
            .tempdir()?;
        let cwd = snapshot.copy_worktree(directory.path())?;
        git_output(&cwd, &["init", "--quiet", "--template="]).await?;
        git_output(&cwd, &["add", "--all", "--force"]).await?;
        git_output(
            &cwd,
            &[
                "-c",
                "user.name=Howl Worker",
                "-c",
                "user.email=worker@howl.invalid",
                "commit",
                "--quiet",
                "-m",
                "Base snapshot",
            ],
        )
        .await?;
        let base = String::from_utf8(git_output(&cwd, &["rev-parse", "HEAD"]).await?)
            .map_err(io::Error::other)?;
        let child = Command::new(program)
            .args(arguments)
            .current_dir(&cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()?;
        let process_group = child
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .and_then(Pid::from_raw);
        let mut process = Process {
            child,
            process_group,
        };
        let pipes = (
            process
                .child
                .stdout
                .take()
                .ok_or(io::ErrorKind::BrokenPipe)?,
            process
                .child
                .stdin
                .take()
                .ok_or(io::ErrorKind::BrokenPipe)?,
        );
        let session =
            ManagedSession::host_work(&state.join("host-work-acp"), &snapshot, cwd.clone(), pipes)
                .await
                .map_err(io::Error::other)?;
        Ok(Self {
            snapshot,
            _directory: directory,
            cwd,
            base,
            process,
            session,
        })
    }

    pub(super) async fn finish(mut self, run: &str) -> io::Result<Vec<u8>> {
        timeout(Duration::from_secs(5), self.session.close())
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        self.process.kill_group();
        self.process.child.wait().await?;
        git_output(&self.cwd, &["add", "--all"]).await?;
        let mut child = git(&self.cwd)
            .args([
                "diff",
                "--cached",
                "--no-ext-diff",
                "--no-textconv",
                "--binary",
                self.base.trim(),
            ])
            .stdout(Stdio::piped())
            .spawn()?;
        let mut patch = Vec::new();
        child
            .stdout
            .take()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .take(PATCH_LIMIT as u64 + 1)
            .read_to_end(&mut patch)
            .await?;
        if patch.len() > PATCH_LIMIT || !child.wait().await?.success() {
            return Err(io::Error::other("could not collect the host worker patch"));
        }
        self.snapshot
            .verify_worker_patch(run, &patch)
            .map_err(io::Error::other)
    }
}

struct Process {
    child: Child,
    process_group: Option<Pid>,
}

impl Process {
    fn kill_group(&mut self) {
        if let Some(pid) = self.process_group.take() {
            let _ = kill_process_group(pid, Signal::KILL);
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.kill_group();
    }
}

fn git(cwd: &Path) -> Command {
    let mut git = Command::new("/usr/bin/git");
    git.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
        ])
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    git
}

async fn git_output(cwd: &Path, args: &[&str]) -> io::Result<Vec<u8>> {
    let output = git(cwd).args(args).output().await?;
    if !output.status.success() {
        return Err(io::Error::other("host worker Git command failed"));
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[tokio::test]
    async fn host_agent_edits_the_pinned_worktree_and_returns_a_verified_patch() {
        let repository = tempfile::tempdir().unwrap();
        let repo = repository.path();
        git_output(repo, &["init", "--quiet", "--template="])
            .await
            .unwrap();
        fs::write(repo.join("tracked.txt"), "pinned\n").unwrap();
        git_output(repo, &["add", "tracked.txt"]).await.unwrap();
        git_output(
            repo,
            &[
                "-c",
                "user.name=Howl",
                "-c",
                "user.email=worker@howl.invalid",
                "commit",
                "--quiet",
                "-m",
                "Base",
            ],
        )
        .await
        .unwrap();
        let snapshot = Snapshot::from_repository(repo, "HEAD").unwrap();
        fs::write(repo.join("tracked.txt"), "user edit\n").unwrap();
        let state = tempfile::tempdir().unwrap();
        let adapter = r#"
while IFS= read -r message; do
    id=$(printf '%s\n' "$message" | sed -n 's/.*"id":\([^,}]*\).*/\1/p')
    case "$message" in
        *'"method":"initialize"'*)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1}}\n' "$id"
            ;;
        *'"method":"session/new"'*)
            [ "$(cat tracked.txt)" = pinned ] || exit 1
            printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"host-test"}}\n' "$id"
            ;;
        *'"method":"session/prompt"'*)
            printf 'worker edit\n' >tracked.txt
            printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"host-test","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Edited on the host"}}}}\n'
            printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
            ;;
    esac
done
"#;
        let worker = Worker::start(
            state.path(),
            snapshot,
            &["/bin/sh".into(), "-c".into(), adapter.into()],
        )
        .await
        .unwrap();
        let workspace = worker.cwd.clone();
        let reply = worker
            .session
            .prompt_text("edit".into(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(reply, "Edited on the host");
        let patch = worker.finish("host-test").await.unwrap();
        let patch = String::from_utf8(patch).unwrap();
        assert!(patch.contains("Howl-Run: host-test\n"));
        assert!(patch.contains("-pinned\n+worker edit\n"));
        assert_eq!(
            fs::read_to_string(repo.join("tracked.txt")).unwrap(),
            "user edit\n"
        );
        assert!(!workspace.exists());
    }
}
