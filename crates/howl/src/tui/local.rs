use std::{env, fs, os::unix::fs::PermissionsExt, sync::Arc};

use crossterm::event::KeyCode;
use ratatui::layout::Alignment;
use rustix::process::{Pid, Signal, kill_process_group};
use serde::Serialize;
use tokio::{sync::watch, task::JoinSet};

use super::*;
use crate::{
    identity::StateDirectory,
    managed_acp::{Approval, LocalControls, ManagedSession, Models},
};

#[derive(Clone, Copy)]
struct Driver {
    name: &'static str,
    command: &'static str,
    configured: &'static str,
    arguments: &'static [&'static str],
}

const DRIVERS: [Driver; 4] = [
    Driver {
        name: "Claude",
        command: "claude-agent-acp",
        configured: "HOWL_HOST_CLAUDE_ADAPTER",
        arguments: &[],
    },
    Driver {
        name: "Codex",
        command: "codex-acp",
        configured: "HOWL_HOST_CODEX_ADAPTER",
        arguments: &[],
    },
    Driver {
        name: "Grok",
        command: "grok",
        configured: "HOWL_HOST_GROK",
        arguments: &["--no-auto-update", "agent", "stdio"],
    },
    Driver {
        name: "OpenCode",
        command: "opencode",
        configured: "HOWL_HOST_OPENCODE",
        arguments: &["acp"],
    },
];

#[derive(Clone, Default, Deserialize, Serialize)]
struct Preferences {
    folder: Option<PathBuf>,
    model: Option<String>,
}

struct Agent {
    driver: Driver,
    executable: PathBuf,
    preferences: Preferences,
    session: Option<Session>,
    messages: VecDeque<(bool, String)>,
    operation: Option<&'static str>,
    notice: String,
}

impl Agent {
    fn add_message(&mut self, own: bool, text: String) {
        if self.messages.len() == MAX_EVENTS {
            self.messages.pop_front();
        }
        self.messages.push_back((own, text));
    }
}

struct Session {
    acp: Arc<ManagedSession>,
    models: watch::Receiver<Option<Models>>,
    approvals: mpsc::Receiver<Approval>,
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

impl Session {
    async fn start(
        state: PathBuf,
        driver: Driver,
        executable: PathBuf,
        folder: PathBuf,
        model: Option<String>,
    ) -> io::Result<Self> {
        let (selected, models) = watch::channel(None);
        let (permissions, approvals) = mpsc::channel(1);
        let mut command = Command::new(executable);
        if driver.command == "claude-agent-acp"
            && let Some(path) = env::var_os("HOWL_HOST_CLAUDE")
        {
            command.env("CLAUDE_CODE_EXECUTABLE", path);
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

#[derive(Clone, Copy)]
enum InputMode {
    Message,
    Repository,
    Models,
}

#[derive(Clone, Copy)]
enum Item {
    Agent(usize),
    Repository,
    Models,
    Model(usize),
    Approval(bool),
    Send,
    Stop,
}

enum Outcome {
    Open(io::Result<Box<Session>>, Option<String>),
    Reply(io::Result<String>),
    Model(String, Result<(), crate::managed_acp::Error>),
}

struct Chat {
    agents: Vec<Agent>,
    selected: usize,
    mode: InputMode,
    draft: String,
    scroll: u16,
    model: usize,
    approval: Option<(usize, Approval)>,
    hit: Vec<(Rect, Item)>,
    settings: StateDirectory,
    journals: PathBuf,
    cwd: PathBuf,
    jobs: JoinSet<(usize, Outcome)>,
}

pub(super) async fn run(state: &Path) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(invalid(
            "Howl’s terminal client requires interactive input and output.",
        ));
    }
    let settings = StateDirectory::open(state)?;
    let preferences: BTreeMap<String, Preferences> =
        match settings.read_bounded("agents.json", 65_536) {
            Ok(saved) => serde_json::from_slice(&saved).map_err(io::Error::other)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error),
        };
    let journals = tempfile::tempdir()?;
    let mut chat = Chat {
        agents: DRIVERS
            .into_iter()
            .filter_map(|driver| {
                let executable = find(driver)?;
                Some(Agent {
                    driver,
                    executable,
                    preferences: preferences.get(driver.name).cloned().unwrap_or_default(),
                    session: None,
                    messages: VecDeque::new(),
                    operation: None,
                    notice: String::new(),
                })
            })
            .collect(),
        selected: 0,
        mode: InputMode::Message,
        draft: String::new(),
        scroll: 0,
        model: 0,
        approval: None,
        hit: Vec::new(),
        settings,
        journals: journals.path().join("sessions"),
        cwd: env::current_dir()?,
        jobs: JoinSet::new(),
    };
    let cleanup = TerminalCleanup;
    let mut terminal = ratatui::try_init()?;
    execute!(io::stdout(), EnableBracketedPaste, EnableMouseCapture)?;
    let mut inputs = EventStream::new();
    let mut redraw = interval(Duration::from_millis(100));
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    loop {
        terminal.draw(|frame| chat.draw(frame))?;
        tokio::select! {
            _ = terminate.recv() => break,
            _ = hangup.recv() => break,
            _ = redraw.tick() => chat.poll_approval(),
            Some(result) = chat.jobs.join_next() => {
                let (agent, result) = result.map_err(io::Error::other)?;
                chat.completed(agent, result);
            }
            input = inputs.next() => match input.transpose()? {
                None => break,
                Some(Input::Key(key)) if key.kind != KeyEventKind::Release => {
                    if !chat.key(key) { break; }
                }
                Some(Input::Paste(text)) if chat.approval.is_none() => chat.insert(&text),
                Some(Input::Mouse(mouse)) => chat.mouse(mouse),
                _ => {}
            }
        }
    }
    drop(terminal);
    drop(cleanup);
    Ok(())
}

fn find(driver: Driver) -> Option<PathBuf> {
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

impl Chat {
    fn save(&self, index: usize) -> io::Result<()> {
        let _lock = self.settings.lock("agents.lock")?;
        let mut preferences: BTreeMap<String, Preferences> =
            match self.settings.read_bounded("agents.json", 65_536) {
                Ok(saved) => serde_json::from_slice(&saved)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
                Err(error) => return Err(error),
            };
        let agent = &self.agents[index];
        preferences.insert(agent.driver.name.to_owned(), agent.preferences.clone());
        self.settings
            .replace("agents.json", &serde_json::to_vec(&preferences)?)
    }

    fn key(&mut self, key: KeyEvent) -> bool {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'q'))
        {
            return false;
        }
        if self.approval.is_some() {
            match key.code {
                KeyCode::Char('y') => self.click(Item::Approval(true)),
                KeyCode::Char('n') | KeyCode::Esc => self.click(Item::Approval(false)),
                _ => {}
            }
            return true;
        }
        if self.agents.is_empty() {
            return true;
        }
        match key.code {
            KeyCode::Tab if matches!(self.mode, InputMode::Message) && self.draft.is_empty() => {
                self.click(Item::Agent((self.selected + 1) % self.agents.len()))
            }
            KeyCode::Char('o') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.click(Item::Models)
            }
            KeyCode::Char('r') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.click(Item::Repository)
            }
            KeyCode::Up if matches!(self.mode, InputMode::Models) => {
                self.model = self.model.saturating_sub(1)
            }
            KeyCode::Down if matches!(self.mode, InputMode::Models) => {
                if let Some(models) = self.models() {
                    self.model = (self.model + 1).min(models.choices.len().saturating_sub(1));
                }
            }
            KeyCode::Up | KeyCode::PageUp => self.scroll = self.scroll.saturating_add(5),
            KeyCode::Down | KeyCode::PageDown => self.scroll = self.scroll.saturating_sub(5),
            KeyCode::Esc if !matches!(self.mode, InputMode::Message) => {
                self.mode = InputMode::Message;
                self.draft.clear();
            }
            KeyCode::Esc => self.click(Item::Stop),
            KeyCode::Enter if matches!(self.mode, InputMode::Models) => {
                self.click(Item::Model(self.model))
            }
            KeyCode::Enter => self.submit(),
            KeyCode::Backspace => {
                self.draft.pop();
            }
            KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.insert(&ch.to_string())
            }
            _ => {}
        }
        true
    }

    fn insert(&mut self, text: &str) {
        if !matches!(self.mode, InputMode::Models) {
            for ch in text
                .chars()
                .filter(|ch| matches!(ch, '\n' | '\t') || !ch.is_control())
            {
                if self.draft.len() + ch.len_utf8() > node::CHAT_LIMIT {
                    break;
                }
                self.draft.push(ch);
            }
        }
    }

    fn mouse(&mut self, event: MouseEvent) {
        match event.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some((_, item)) = self
                    .hit
                    .iter()
                    .rev()
                    .find(|(area, _)| area.contains(Position::new(event.column, event.row)))
                {
                    self.click(*item);
                }
            }
            MouseEventKind::ScrollUp if matches!(self.mode, InputMode::Models) => {
                self.model = self.model.saturating_sub(4)
            }
            MouseEventKind::ScrollDown if matches!(self.mode, InputMode::Models) => {
                if let Some(models) = self.models() {
                    self.model = (self.model + 4).min(models.choices.len().saturating_sub(1));
                }
            }
            MouseEventKind::ScrollUp => self.scroll = self.scroll.saturating_add(3),
            MouseEventKind::ScrollDown => self.scroll = self.scroll.saturating_sub(3),
            _ => {}
        }
    }

    fn click(&mut self, item: Item) {
        if let Item::Approval(allowed) = item {
            if let Some((_, approval)) = self.approval.take() {
                let _ = approval.decision.send(allowed);
            }
            return;
        }
        if self.approval.is_some() || self.agents.is_empty() {
            return;
        }
        match item {
            Item::Agent(agent) if agent != self.selected => {
                self.selected = agent;
                self.mode = InputMode::Message;
                self.draft.clear();
                self.scroll = 0;
            }
            Item::Repository if self.agents[self.selected].operation.is_none() => {
                self.mode = InputMode::Repository;
                self.draft.clear();
            }
            Item::Models => {
                self.mode = InputMode::Models;
                self.model = 0;
                if self.agents[self.selected].session.is_none() {
                    self.open(None);
                }
            }
            Item::Model(index) => self.select_model(index),
            Item::Send => self.submit(),
            Item::Stop => {
                let agent = &self.agents[self.selected];
                if agent.operation == Some("Replying…")
                    && let Some(session) = &agent.session
                {
                    let acp = session.acp.clone();
                    tokio::spawn(async move {
                        let _ = acp.cancel().await;
                    });
                }
            }
            _ => {}
        }
    }

    fn submit(&mut self) {
        if self.agents[self.selected].operation.is_some() || self.draft.trim().is_empty() {
            return;
        }
        if matches!(self.mode, InputMode::Message) {
            let command = self.draft.trim();
            if command == ":model" {
                self.draft.clear();
                self.click(Item::Models);
                return;
            }
            if command == ":repo" {
                self.click(Item::Repository);
                return;
            }
            if let Some(path) = command.strip_prefix(":repo ") {
                self.mode = InputMode::Repository;
                self.draft = path.to_owned();
            }
        }
        if matches!(self.mode, InputMode::Repository) {
            let result = repo_path(self.draft.trim())
                .and_then(fs::canonicalize)
                .and_then(|folder| {
                    if folder.is_dir() {
                        Ok(folder)
                    } else {
                        Err(invalid("Choose a local folder."))
                    }
                });
            let agent = &mut self.agents[self.selected];
            match result {
                Ok(folder) => {
                    if agent.preferences.folder.as_ref() != Some(&folder) {
                        agent.session = None;
                        agent.messages.clear();
                        agent.preferences.folder = Some(folder);
                    }
                    agent.notice.clear();
                    self.mode = InputMode::Message;
                    self.scroll = 0;
                    self.draft.clear();
                    if let Err(error) = self.save(self.selected) {
                        self.agents[self.selected].notice = error.to_string();
                    }
                }
                Err(error) => agent.notice = error.to_string(),
            }
            return;
        }
        if matches!(self.mode, InputMode::Models) {
            return;
        }
        let text = std::mem::take(&mut self.draft);
        let agent = &mut self.agents[self.selected];
        agent.add_message(true, text.clone());
        agent.notice.clear();
        self.scroll = 0;
        if agent.session.is_some() {
            self.prompt(self.selected, text);
        } else {
            self.open(Some(text));
        }
    }

    fn models(&self) -> Option<Models> {
        self.agents
            .get(self.selected)?
            .session
            .as_ref()?
            .models
            .borrow()
            .clone()
    }

    fn open(&mut self, text: Option<String>) {
        let index = self.selected;
        let agent = &mut self.agents[index];
        if agent.operation.is_some() {
            return;
        }
        agent.notice.clear();
        agent.operation = Some("Connecting…");
        let driver = agent.driver;
        let executable = agent.executable.clone();
        let folder = agent
            .preferences
            .folder
            .clone()
            .unwrap_or_else(|| self.cwd.clone());
        let model = agent.preferences.model.clone();
        let state = self.journals.clone();
        self.jobs.spawn(async move {
            (
                index,
                Outcome::Open(
                    Session::start(state, driver, executable, folder, model)
                        .await
                        .map(Box::new),
                    text,
                ),
            )
        });
    }

    fn prompt(&mut self, index: usize, text: String) {
        let agent = &mut self.agents[index];
        let Some(session) = &agent.session else {
            return;
        };
        agent.operation = Some("Replying…");
        let acp = session.acp.clone();
        self.jobs.spawn(async move {
            (
                index,
                Outcome::Reply(acp.prompt_text(text, Duration::from_secs(900)).await),
            )
        });
    }

    fn select_model(&mut self, index: usize) {
        let Some((id, _)) = self
            .models()
            .and_then(|model| model.choices.into_iter().nth(index))
        else {
            return;
        };
        let agent = &mut self.agents[self.selected];
        if agent.operation.is_some() {
            return;
        }
        let Some(session) = &agent.session else {
            return;
        };
        let acp = session.acp.clone();
        let index = self.selected;
        agent.operation = Some("Changing model…");
        self.jobs.spawn(async move {
            let result = acp.select_model(id.clone()).await;
            (index, Outcome::Model(id, result))
        });
    }

    fn completed(&mut self, index: usize, outcome: Outcome) {
        let agent = &mut self.agents[index];
        agent.operation = None;
        match outcome {
            Outcome::Open(Ok(session), text) => {
                agent.session = Some(*session);
                if let Some(text) = text {
                    self.prompt(index, text);
                }
            }
            Outcome::Open(Err(error), _) => agent.notice = error.to_string(),
            Outcome::Reply(Ok(text)) if !text.trim().is_empty() => agent.add_message(false, text),
            Outcome::Reply(Ok(_)) => agent.notice = "No reply".into(),
            Outcome::Reply(Err(error)) => {
                if agent.session.as_ref().is_some_and(|session| {
                    matches!(
                        session.acp.status().phase,
                        crate::managed_acp::Phase::Interrupted | crate::managed_acp::Phase::Closed,
                    )
                }) {
                    agent.session = None;
                }
                agent.notice = error.to_string();
            }
            Outcome::Model(id, Ok(())) => {
                agent.preferences.model = Some(id);
                if self.selected == index {
                    self.mode = InputMode::Message;
                }
                if let Err(error) = self.save(index) {
                    self.agents[index].notice = error.to_string();
                }
            }
            Outcome::Model(_, Err(error)) => agent.notice = error.to_string(),
        }
    }

    fn poll_approval(&mut self) {
        if self
            .approval
            .as_ref()
            .is_some_and(|(_, approval)| approval.decision.is_closed())
        {
            self.approval = None;
        }
        if self.approval.is_none() {
            self.approval = self
                .agents
                .iter_mut()
                .enumerate()
                .find_map(|(index, agent)| {
                    agent
                        .session
                        .as_mut()?
                        .approvals
                        .try_recv()
                        .ok()
                        .map(|approval| (index, approval))
                });
        }
    }
}

impl Chat {
    fn draw(&mut self, frame: &mut Frame<'_>) {
        self.hit.clear();
        let area = frame.area();
        frame.render_widget(
            Block::new().style(Style::new().bg(BACKGROUND).fg(INK)),
            area,
        );
        let [
            mut tabs,
            mut settings,
            body,
            mut status,
            mut controls,
            compose,
        ] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(3),
        ])
        .areas(area);
        Self::button(frame, &mut self.hit, &mut tabs, "Howl", None, true);
        for (index, agent) in self.agents.iter().enumerate() {
            Self::button(
                frame,
                &mut self.hit,
                &mut tabs,
                agent.driver.name,
                Some(Item::Agent(index)),
                index == self.selected,
            );
        }
        let Some(agent) = self.agents.get(self.selected) else {
            frame.render_widget(
                Paragraph::new("No local ACP agents found. Put your configured adapter on PATH.")
                    .wrap(Wrap { trim: true }),
                body,
            );
            return;
        };
        let folder = agent.preferences.folder.as_ref().unwrap_or(&self.cwd);
        let name = visible(
            &folder
                .file_name()
                .unwrap_or(folder.as_os_str())
                .to_string_lossy(),
        );
        let folder_button = format!("Folder  {name}");
        let current_model = self
            .models()
            .map(|models| visible(&models.current))
            .or_else(|| agent.preferences.model.as_deref().map(visible))
            .unwrap_or_else(|| "Default".into());
        Self::button(
            frame,
            &mut self.hit,
            &mut settings,
            &folder_button,
            Some(Item::Repository),
            false,
        );
        Self::button(
            frame,
            &mut self.hit,
            &mut settings,
            &format!("Model  {current_model}"),
            Some(Item::Models),
            matches!(self.mode, InputMode::Models),
        );
        if !matches!(self.mode, InputMode::Models) {
            self.draw_history(frame, body, agent);
        }
        if let Some((index, approval)) = &self.approval {
            frame.render_widget(
                Paragraph::new(format!(
                    "{} requests permission to {}",
                    self.agents[*index].driver.name,
                    visible(&approval.title)
                ))
                .style(Style::new().fg(ACCENT)),
                status,
            );
            Self::button(
                frame,
                &mut self.hit,
                &mut controls,
                "Allow once (y)",
                Some(Item::Approval(true)),
                true,
            );
            Self::button(
                frame,
                &mut self.hit,
                &mut controls,
                "Deny (n)",
                Some(Item::Approval(false)),
                false,
            );
        } else {
            if let Some(operation) = agent.operation {
                Self::button(frame, &mut self.hit, &mut status, operation, None, false);
                if operation == "Replying…" {
                    Self::button(
                        frame,
                        &mut self.hit,
                        &mut status,
                        "Stop",
                        Some(Item::Stop),
                        false,
                    );
                }
            } else if !agent.notice.is_empty() {
                frame.render_widget(
                    Paragraph::new(visible(&agent.notice)).style(Style::new().fg(MUTED)),
                    status,
                );
            }
            if !matches!(self.mode, InputMode::Models) {
                let label = if matches!(self.mode, InputMode::Repository) {
                    "Save folder"
                } else {
                    "Send"
                };
                Self::button(
                    frame,
                    &mut self.hit,
                    &mut controls,
                    label,
                    Some(Item::Send),
                    !self.draft.trim().is_empty(),
                );
                Self::button(
                    frame,
                    &mut self.hit,
                    &mut controls,
                    "Tab to switch agents",
                    None,
                    false,
                );
            }
        }
        if matches!(self.mode, InputMode::Models) {
            self.draw_models(frame, body);
        }
        let title = match self.mode {
            InputMode::Repository => "Local folder",
            InputMode::Models => "↑ ↓ Choose a model · Enter to apply · Esc to close",
            InputMode::Message => "Message",
        };
        let input = panel(
            title,
            self.approval.is_none() && !matches!(self.mode, InputMode::Models),
        );
        let inner = input.inner(compose);
        let draft = visible(&self.draft.replace('\n', " ↵ "));
        let clipped = rightmost(&draft, inner.width.saturating_sub(1).into());
        let (text, foreground) = if clipped.is_empty() {
            (
                if matches!(self.mode, InputMode::Repository) {
                    "Enter a folder path"
                } else {
                    ""
                },
                MUTED,
            )
        } else {
            (clipped, INK)
        };
        frame.render_widget(
            Paragraph::new(text)
                .style(Style::new().fg(foreground))
                .block(input),
            compose,
        );
        if self.approval.is_none()
            && !matches!(self.mode, InputMode::Models)
            && inner.width > 0
            && inner.height > 0
        {
            let column = Line::from(clipped)
                .width()
                .min(usize::from(inner.width - 1));
            frame.set_cursor_position((inner.x + column as u16, inner.y));
        }
    }

    fn draw_models(&mut self, frame: &mut Frame<'_>, area: Rect) {
        let Some(models) = self.models() else {
            let message = if self.agents[self.selected].operation.is_some() {
                "Reading available models…"
            } else {
                "This agent did not list model choices."
            };
            frame.render_widget(Paragraph::new(message), area);
            return;
        };
        let mut state = ListState::default().with_selected(Some(self.model));
        frame.render_stateful_widget(
            List::new(models.choices.iter().map(|(id, name)| {
                let marker = if *id == models.current {
                    "Current  "
                } else {
                    "         "
                };
                ListItem::new(format!("{marker}{}", visible(name)))
            }))
            .highlight_style(Style::new().bg(SELECTED)),
            area,
            &mut state,
        );
        for (row, index) in (state.offset()..models.choices.len())
            .take(area.height.into())
            .enumerate()
        {
            self.hit.push((
                Rect::new(area.x, area.y + row as u16, area.width, 1),
                Item::Model(index),
            ));
        }
    }

    fn draw_history(&self, frame: &mut Frame<'_>, area: Rect, agent: &Agent) {
        if area.is_empty() {
            return;
        }
        if agent.messages.is_empty() {
            frame.render_widget(
                Paragraph::new(format!("Send a message to {}.", agent.driver.name))
                    .style(Style::new().fg(MUTED)),
                area,
            );
            return;
        }
        let width = bubble_width(area.width.into());
        let lines = agent
            .messages
            .iter()
            .flat_map(|(own, text)| {
                let name = if *own { "You" } else { agent.driver.name };
                let color = if *own { MUTED } else { ACCENT };
                let alignment = if *own {
                    Alignment::Right
                } else {
                    Alignment::Left
                };
                std::iter::once(Line::styled(
                    name,
                    Style::new().fg(color).add_modifier(Modifier::BOLD),
                ))
                .chain(chat_text(text, width, 1024).lines)
                .map(move |line| line.alignment(alignment))
                .chain(std::iter::once(Line::default()))
            })
            .collect::<Vec<_>>();
        let top = lines
            .len()
            .saturating_sub(area.height.into())
            .saturating_sub(self.scroll.into());
        frame.render_widget(
            Paragraph::new(Text::from(
                lines
                    .into_iter()
                    .skip(top)
                    .take(area.height.into())
                    .collect::<Vec<_>>(),
            )),
            area,
        );
    }

    fn button(
        frame: &mut Frame<'_>,
        hit: &mut Vec<(Rect, Item)>,
        row: &mut Rect,
        label: &str,
        item: Option<Item>,
        active: bool,
    ) {
        let width = Line::from(label).width() as u16;
        if row.height == 0 || width > row.width {
            return;
        }
        let area = Rect::new(row.x, row.y, width, 1);
        let style = if active {
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)
        } else if item.is_some() {
            Style::new().fg(INK).add_modifier(Modifier::UNDERLINED)
        } else {
            Style::new().fg(MUTED)
        };
        frame.render_widget(Paragraph::new(label).style(style), area);
        if let Some(item) = item {
            hit.push((area, item));
        }
        let used = (width + 3).min(row.width);
        row.x += used;
        row.width -= used;
    }
}

fn rightmost(text: &str, width: usize) -> &str {
    let mut used = 0;
    let start = text
        .char_indices()
        .rev()
        .take_while(|(_, ch)| {
            used += Span::raw(ch.to_string()).width();
            used <= width
        })
        .last()
        .map(|(index, _)| index)
        .unwrap_or(text.len());
    &text[start..]
}
