use ratatui::{Terminal, backend::TestBackend};

use super::*;
use crate::interaction::Message;

const CHANNEL: Id = [1; 32];
const PEER: Id = [2; 32];

fn event(cursor: u64, text: &str) -> Event {
    Event {
        cursor,
        recipient: None,
        message: Message {
            message: hex::encode([3u8; 32]),
            sender: hex::encode(PEER),
            time: 4,
            text: text.into(),
            role: Some("agent"),
            integration: None,
            agent: Some(hex::encode([5u8; 32])),
            target: None,
            in_reply_to: Some(hex::encode([6u8; 32])),
            context_digest: None,
            responder: None,
            attachment: None,
        },
    }
}

fn app() -> App {
    let mut app = App::new();
    app.channels.push(ChannelSummary {
        id: CHANNEL,
        peers: vec![PEER],
    });
    app.channel = Some(CHANNEL);
    app
}

#[test]
fn channel_tasks_open_a_thread_in_the_message_pane() {
    let mut app = app();
    app.draft = ":task Verify the fixture".into();
    assert!(
        matches!(app.submit().unwrap(), Some(Action::CreateTask { channel: CHANNEL, text }) if text == "Verify the fixture")
    );
    let mut root = event(1, "Verify the fixture");
    root.message.role = Some("task");
    root.message.in_reply_to = None;
    let task = root.message.message.clone();
    let mut result = event(3, "Fixture passed");
    result.message.role = Some("task_update");
    result.message.message = hex::encode([7; 32]);
    result.message.in_reply_to = Some(task);
    let mut other = event(2, "Other channel message");
    other.message.message = hex::encode([8; 32]);
    let mut view = ConversationView::default();
    view.events.extend([root, other, result]);
    app.views.insert((CHANNEL, None), view);
    app.detail = true;
    let mut terminal = Terminal::new(TestBackend::new(100, 18)).unwrap();
    terminal
        .draw(|frame| {
            draw(frame, &app);
        })
        .unwrap();
    let screen: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(screen.contains("Verify the fixture"));
    assert!(screen.contains("Fixture passed"));
    assert!(!screen.contains("Other channel message"));
}

#[test]
fn asking_in_a_channel_keeps_the_message_in_the_channel() {
    let mut app = app();
    app.peer_labels
        .insert(hex::encode(PEER), "Claude Code".into());
    app.draft = ":ask @claude-code can you check this?".into();
    assert!(
        matches!(app.submit().unwrap(), Some(Action::Post { channel: CHANNEL, text }) if text == ":ask @claude-code can you check this?")
    );
    assert_eq!(app.conversation(), Some((CHANNEL, None)));

    app.draft = "@claude-code can you check this?".into();
    assert!(
        matches!(app.submit().unwrap(), Some(Action::Direct { peer: PEER, text, .. }) if text == "can you check this?")
    );
    app.draft = ":ask @claude-code this stays private".into();
    assert!(app.submit().is_err());
}

#[test]
fn reply_activity_stays_out_of_the_timeline_and_clears_when_expired() {
    let mut app = app();
    app.peer = Some(PEER);
    app.peer_labels
        .insert(hex::encode(PEER), "Claude Code".into());
    let dm = app.conversation().unwrap();
    let now = node::unix_time().unwrap();
    let view = app.views.entry(dm).or_default();
    view.append(EventPage {
        events: Vec::new(),
        cursor: 0,
        gap: false,
        more: false,
        reply_activity_until: Some(now + 15),
        channel_reply_activity: Vec::new(),
    });
    assert!(view.events.is_empty());
    assert_eq!(status_text(&app), "Claude Code is working on a reply…");
    app.peer = None;
    assert!(status_text(&app).is_empty());
    app.peer = Some(PEER);
    app.views.get_mut(&dm).unwrap().reply_activity_until = Some(now);
    assert!(status_text(&app).is_empty());
}

#[test]
fn legacy_mentions_preserve_existing_targets_and_escape_as_chat() {
    let mut app = app();
    app.focus = Focus::Compose;
    app.insert("@reviewer inspect the changes");
    assert!(app.submit().is_err());
    app.peer = Some(PEER);
    let Some(Action::Wake {
        channel,
        peer,
        route,
        target,
        text,
    }) = app.submit().unwrap()
    else {
        panic!("expected a direct reviewer wake");
    };
    assert_eq!(channel, CHANNEL);
    assert_eq!(peer, PEER);
    assert_eq!(route, "-");
    assert_eq!(target, AgentRole::Reviewer.agent_id(&PEER));
    assert_eq!(text, "inspect the changes");

    app.draft = "@@reviewer was mentioned".into();
    let Some(Action::Direct { text, .. }) = app.submit().unwrap() else {
        panic!("escaped mention must remain chat");
    };
    assert_eq!(text, "@reviewer was mentioned");
    app.peer = None;
    app.draft = "Channel hello".into();
    assert!(matches!(
        app.submit().unwrap(),
        Some(Action::Post {
            channel: CHANNEL,
            ..
        })
    ));
}

#[test]
fn cursor_deduplicates_reconnect_and_permission_loss_clears_the_view() {
    let mut app = app();
    let key = (CHANNEL, None);
    let mut view = ConversationView::default();
    view.append(EventPage {
        events: vec![event(1, "first"), event(3, "second")],
        cursor: 3,
        gap: false,
        more: false,
        reply_activity_until: None,
        channel_reply_activity: Vec::new(),
    });
    view.append(EventPage {
        events: vec![event(3, "duplicate"), event(4, "third")],
        cursor: 8,
        gap: true,
        more: false,
        reply_activity_until: None,
        channel_reply_activity: Vec::new(),
    });
    assert_eq!(view.events.len(), 3);
    assert_eq!(view.cursor, 8);
    assert!(view.gap);
    app.views.insert(key, view);
    assert_eq!(app.refresh().conversation, Some((key, 8)));
    app.update(Update {
        catalog: Some(Catalog {
            device: Err(invalid("Unavailable")),
            channels: Err(io::ErrorKind::PermissionDenied.into()),
            peer_labels: BTreeMap::new(),
            skills: Skills::default(),
        }),
        view: Some(ViewUpdate {
            project: None,
            key,
            page: Ok(EventPage {
                events: vec![event(10, "old grant")],
                cursor: 10,
                gap: false,
                more: false,
                reply_activity_until: None,
                channel_reply_activity: Vec::new(),
            }),
            workflows: None,
        }),
        delivery: None,
    });
    assert!(app.views.is_empty());
    assert!(app.channel.is_none());
    assert!(app.focus == Focus::Device);
}

#[test]
fn removed_direct_peer_cannot_reroute_an_unsent_draft_to_the_channel() {
    let mut app = app();
    app.peer = Some(PEER);
    app.insert("Private draft");
    app.update(Update {
        catalog: Some(Catalog {
            device: Err(invalid("Unavailable")),
            peer_labels: BTreeMap::new(),
            skills: Skills::default(),
            channels: Ok(vec![ChannelSummary {
                id: CHANNEL,
                peers: Vec::new(),
            }]),
        }),
        view: None,
        delivery: None,
    });
    assert_eq!(app.conversation(), Some((CHANNEL, None)));
    assert!(app.draft.is_empty());
    assert!(app.submit().unwrap().is_none());
}

#[test]
fn enrollment_is_allowlisted_and_pause_requires_confirmation() {
    assert!(enrollment_args(&["recover", "test"]).is_err());
    assert!(enrollment_args(&["accept", "missing"]).is_err());
    assert_eq!(
        enrollment_args(&["identity", "literal;$file"]).unwrap(),
        ["identity", "literal;$file"]
    );
    let mut app = app();
    app.focus = Focus::Compose;
    let root = [9u8; 32];
    app.draft = format!(":cancel {}", hex::encode(root));
    assert!(app.submit().unwrap().is_none());
    assert!(matches!(
        key(
            &mut app,
            KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE)
        ),
        InputOutcome::Nothing
    ));
    app.draft = format!(":cancel {}", hex::encode(root));
    assert!(app.submit().unwrap().is_none());
    assert!(matches!(
        key(&mut app, KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE)),
        InputOutcome::Action(Action::Cancel { channel: CHANNEL, root: actual }) if actual == root
    ));
}

#[test]
fn remote_cancellation_is_scoped_to_an_outgoing_human_wake() {
    let mut app = app();
    let local = [7u8; 32];
    app.device = Some(LocalDevice {
        id: local,
        certificate: String::new(),
        fingerprint: String::new(),
        enrolled: true,
    });
    app.peer = Some(PEER);
    let mut wake = event(1, "review");
    wake.message.role = Some("wake");
    wake.message.sender = hex::encode(local);
    wake.recipient = Some(hex::encode(PEER));
    let key = (CHANNEL, Some(PEER));
    app.views.entry(key).or_default().append(EventPage {
        events: vec![wake],
        cursor: 1,
        gap: false,
        more: false,
        reply_activity_until: None,
        channel_reply_activity: Vec::new(),
    });
    assert!(matches!(
        app.remote_cancel(None).unwrap(),
        Action::CancelWake { channel: CHANNEL, peer: PEER, wake, route }
            if wake == [3; 32] && route == "-"
    ));
    app.command("route 127.0.0.1:4711").unwrap();
    assert!(matches!(
        app.remote_cancel(None).unwrap(),
        Action::CancelWake { route, .. } if route == "127.0.0.1:4711"
    ));
    assert!(app.remote_cancel(Some(&hex::encode([4u8; 32]))).is_err());
    app.views.get_mut(&key).unwrap().events[0]
        .message
        .integration = Some(hex::encode([8u8; 32]));
    assert!(app.remote_cancel(None).is_err());
    app.peer = None;
    assert!(app.remote_cancel(None).is_err());
}

#[test]
fn display_cannot_execute_terminal_controls_from_a_signed_message() {
    let mut app = app();
    app.focus = Focus::Messages;
    let message = "safe\x1b[2J\u{202e}review";
    app.views
        .entry((CHANNEL, None))
        .or_default()
        .append(EventPage {
            events: vec![event(1, message)],
            cursor: 1,
            gap: false,
            more: false,
            reply_activity_until: None,
            channel_reply_activity: Vec::new(),
        });
    let mut terminal = Terminal::new(TestBackend::new(110, 23)).unwrap();
    terminal
        .draw(|frame| {
            draw(frame, &app);
        })
        .unwrap();
    let rendered: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(rendered.contains("safe�[2J�review"), "{rendered}");
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains('\u{202e}'));
    assert!(!rendered.contains("0606060606"));
    assert!(rendered.contains("Agent"));
}

fn render_hits(app: &App) -> HitMap {
    let mut terminal = Terminal::new(TestBackend::new(80, 16)).unwrap();
    let mut hits = HitMap::default();
    terminal.draw(|frame| hits = draw(frame, app)).unwrap();
    hits
}

fn click(app: &mut App, target: impl Fn(Hit) -> bool) -> InputOutcome {
    let hits = render_hits(app);
    let area = hits.0.iter().find(|(_, hit)| target(*hit)).unwrap().0;
    mouse(
        app,
        &hits,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: area.x,
            row: area.y,
            modifiers: KeyModifiers::NONE,
        },
    )
}

#[test]
fn numbers_switch_panes_and_remain_text_in_the_composer() {
    let mut app = app();
    app.set_focus(Focus::Messages);
    for (digit, focus) in ('1'..='5').zip(Focus::PANES) {
        key(
            &mut app,
            KeyEvent::new(KeyCode::Char(digit), KeyModifiers::NONE),
        );
        assert!(app.focus == focus);
    }
    key(
        &mut app,
        KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE),
    );
    assert_eq!(app.draft, "2");
    key(&mut app, KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(app.focus == Focus::Messages);
    key(&mut app, KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert!(app.focus == Focus::Device);
}

#[test]
fn mouse_opens_visible_rows_and_sends_to_the_selected_peer() {
    let mut app = app();
    app.channels.push(ChannelSummary {
        id: [8; 32],
        peers: vec![PEER],
    });
    click(&mut app, |hit| matches!(hit, Hit::Row(Focus::Channels, 1)));
    assert_eq!(app.channel, Some([8; 32]));
    assert!(app.focus == Focus::Compose);
    click(&mut app, |hit| matches!(hit, Hit::Row(Focus::Peers, 0)));
    assert_eq!(app.peer, Some(PEER));
    assert!(app.focus == Focus::Compose);
    let view = app.views.entry(([8; 32], Some(PEER))).or_default();
    view.events
        .extend((1..=20).map(|cursor| event(cursor, "message")));
    view.selected = 19;
    let hits = render_hits(&app);
    let first_visible = hits
        .0
        .iter()
        .find_map(|(_, hit)| match hit {
            Hit::Row(Focus::Messages, index) => Some(*index),
            _ => None,
        })
        .unwrap();
    assert!(first_visible > 0);
    click(
        &mut app,
        |hit| matches!(hit, Hit::Row(Focus::Messages, index) if index == first_visible),
    );
    assert!(app.detail);
    assert_eq!(app.views[&([8; 32], Some(PEER))].selected, first_visible);
    click(&mut app, |hit| matches!(hit, Hit::Tab(Focus::Device)));
    assert!(app.focus == Focus::Device);
    click(&mut app, |hit| matches!(hit, Hit::Pane(Focus::Compose)));
    app.insert("hello");
    assert!(matches!(click(&mut app, |hit| matches!(hit, Hit::Send)),
        InputOutcome::Action(Action::Direct { peer: PEER, text, .. }) if text == "hello"));
}

#[test]
fn mouse_confirmation_requires_the_confirm_button() {
    let mut app = app();
    app.draft = format!(":cancel {}", hex::encode([9; 32]));
    app.submit().unwrap();
    assert!(matches!(
        click(&mut app, |hit| matches!(hit, Hit::Pane(Focus::Peers))),
        InputOutcome::Nothing
    ));
    assert!(app.confirm.is_some());
    click(&mut app, |hit| matches!(hit, Hit::Dismiss));
    assert!(app.confirm.is_none());
    app.draft = format!(":cancel {}", hex::encode([9; 32]));
    app.submit().unwrap();
    assert!(matches!(
        click(&mut app, |hit| matches!(hit, Hit::Confirm)),
        InputOutcome::Action(Action::Cancel { .. })
    ));
}

#[test]
fn named_worker_controls_are_direct_messages_to_the_completed_recipient() {
    let mut app = app();
    app.peer_labels.insert(hex::encode(PEER), "Claude".into());
    app.routes.insert(PEER, "127.0.0.1:3000".into());
    app.set_focus(Focus::Compose);
    for body in [
        "/work run",
        "/steer run keep both names",
        "/cancel run",
        "/work",
    ] {
        app.peer = None;
        app.draft = "@cl".into();
        assert!(app.complete());
        app.draft.push_str(body);
        assert!(
            matches!(app.submit().unwrap(), Some(Action::Direct { channel: CHANNEL, peer: PEER, route, text })
            if route == "127.0.0.1:3000" && text == body)
        );
    }
    app.draft = "@claude /workflow example".into();
    assert!(matches!(
        app.submit().unwrap(),
        Some(Action::Direct { peer: PEER, text, .. }) if text == "/workflow example"
    ));
}

#[test]
fn completes_agent_and_channel_names_for_chat_and_keeps_explicit_tasks() {
    let mut app = App::new();
    let channel = [2; 32];
    let other_channel = [3; 32];
    let peer = [4; 32];
    app.channels = vec![
        ChannelSummary {
            id: channel,
            peers: vec![peer],
        },
        ChannelSummary {
            id: other_channel,
            peers: vec![],
        },
    ];
    app.channel = Some(channel);
    app.peer_labels
        .insert(hex::encode(peer), "Claude Code".into());
    app.set_focus(Focus::Compose);
    app.draft = "@cl".into();
    assert!(app.complete());
    assert_eq!(app.conversation(), Some((channel, Some(peer))));
    assert!(app.draft.is_empty());
    assert!(app.submit().unwrap().is_none());
    app.draft.push_str("Review the test");
    assert!(
        matches!(app.submit().unwrap(), Some(Action::Direct { peer: actual, text, .. })
        if actual == peer && text == "Review the test")
    );
    app.draft = "Hello".into();
    assert!(
        matches!(app.submit().unwrap(), Some(Action::Direct { peer: actual, text, .. })
        if actual == peer && text == "Hello")
    );
    let second = [5; 32];
    app.channels[0].peers.push(second);
    app.peer_labels
        .insert(hex::encode(second), "Claude Code".into());
    app.peer = None;
    app.draft = "@claude-code Review the test".into();
    assert!(app.submit().is_err());
    app.peer = Some(second);
    assert!(matches!(app.submit().unwrap(), Some(Action::Direct { peer, .. }) if peer == second));
    app.draft = ":task Review the test".into();
    assert!(
        matches!(app.submit().unwrap(), Some(Action::Wake { peer, target, text, .. })
        if peer == second && target == AgentRole::default().agent_id(&second) && text == "Review the test")
    );
    app.draft = "#03".into();
    assert!(app.complete());
    assert_eq!(app.conversation(), Some((other_channel, None)));
    app.draft.push_str("Hello channel");
    assert!(
        matches!(app.submit().unwrap(), Some(Action::Post { channel: actual, text })
        if actual == other_channel && text == "Hello channel")
    );
}

#[test]
fn composer_starts_in_channel_chat_and_clicking_a_suggestion_opens_a_dm() {
    let mut app = app();
    app.peer_labels
        .insert(hex::encode(PEER), "Claude Code".into());
    assert!(app.focus == Focus::Compose);
    let mut terminal = Terminal::new(TestBackend::new(80, 16)).unwrap();
    terminal
        .draw(|frame| {
            draw(frame, &app);
        })
        .unwrap();
    assert!(
        terminal
            .backend()
            .buffer()
            .content()
            .windows(4)
            .any(|cells| { cells.iter().map(|cell| cell.symbol()).collect::<String>() == "To #" })
    );
    app.insert("@cl");
    click(&mut app, |hit| {
        matches!(hit, Hit::Recipient((CHANNEL, Some(PEER))))
    });
    assert_eq!(app.conversation(), Some((CHANNEL, Some(PEER))));
    assert!(app.draft.is_empty());
    key(
        &mut app,
        KeyEvent::new(KeyCode::Char('H'), KeyModifiers::NONE),
    );
    assert!(matches!(
        key(&mut app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        InputOutcome::Action(Action::Direct { channel: CHANNEL, peer: PEER, text, .. }) if text == "H"
    ));
}

#[test]
fn skills_complete_with_tab_and_mouse_without_changing_the_destination() {
    let repository = tempfile::tempdir().unwrap();
    for name in ["review", "release"] {
        let folder = repository.path().join(".agents/skills").join(name);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("SKILL.md"), "Test skill instructions").unwrap();
    }
    let mut app = app();
    app.project_skills
        .insert(CHANNEL, Skills::project(repository.path()));
    app.insert("Use $rev");
    key(&mut app, KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert_eq!(app.draft, "Use $review ");
    assert_eq!(app.conversation(), Some((CHANNEL, None)));

    app.open_conversation((CHANNEL, Some(PEER)));
    app.draft = "Please $re".into();
    click(&mut app, |hit| matches!(hit, Hit::Skill(0)));
    assert_eq!(app.draft, "Please $release ");
    assert_eq!(app.conversation(), Some((CHANNEL, Some(PEER))));

    let other_channel = [3; 32];
    app.channels.push(ChannelSummary {
        id: other_channel,
        peers: Vec::new(),
    });
    app.draft = format!("{} $rev", app.destination_label((other_channel, None)));
    assert!(app.skill_suggestions().is_empty());
}

#[test]
fn catalog_names_appear_in_the_header_and_direct_messages() {
    let mut app = app();
    let local = [8; 32];
    app.update(Update {
        catalog: Some(Catalog {
            device: Ok(LocalDevice {
                id: local,
                certificate: String::new(),
                fingerprint: String::new(),
                enrolled: true,
            }),
            channels: Ok(vec![ChannelSummary {
                id: CHANNEL,
                peers: vec![PEER],
            }]),
            peer_labels: BTreeMap::from([
                (hex::encode(local), "Mac mini".into()),
                (hex::encode(PEER), "Claude Code".into()),
            ]),
            skills: Skills::default(),
        }),
        view: None,
        delivery: None,
    });
    let mut terminal = Terminal::new(TestBackend::new(80, 16)).unwrap();
    terminal
        .draw(|frame| {
            draw(frame, &app);
        })
        .unwrap();
    let screen: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(screen.contains("Howl · Mac mini"));
    assert!(screen.contains("@Claude Code"));
}

#[test]
fn replies_wrap_in_the_timeline_and_each_line_opens_the_message() {
    let mut app = app();
    app.peer = Some(PEER);
    let destination = app.conversation().unwrap();
    let mut view = ConversationView::default();
    view.append(EventPage {
        events: vec![
            event(1, "A previous message"),
            event(
                2,
                &format!("{} continued\nSecond paragraph", "a".repeat(58)),
            ),
        ],
        cursor: 2,
        gap: false,
        more: false,
        reply_activity_until: None,
        channel_reply_activity: Vec::new(),
    });
    app.views.insert(destination, view);
    let mut terminal = Terminal::new(TestBackend::new(80, 16)).unwrap();
    let mut hits = HitMap::default();
    terminal.draw(|frame| hits = draw(frame, &app)).unwrap();
    let screen: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(screen.contains("continued"));
    assert!(screen.contains("Second paragraph"));
    let reply = hits
        .0
        .iter()
        .find_map(|(area, hit)| matches!(hit, Hit::Row(Focus::Messages, 1)).then_some(*area))
        .unwrap();
    assert!(reply.height >= 3);
    mouse(
        &mut app,
        &hits,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: reply.x,
            row: reply.bottom() - 1,
            modifiers: KeyModifiers::NONE,
        },
    );
    assert!(app.detail);
    assert_eq!(app.views[&destination].selected, 1);
}

#[test]
fn chat_styles_markdown_and_identifies_the_sender_without_internal_ids() {
    let mut app = app();
    app.peer_labels
        .insert(hex::encode(PEER), "Claude Code".into());
    app.peer = Some(PEER);
    let destination = app.conversation().unwrap();
    let text = "## A small change\n\n```rust\n    let enabled = true;\n```\n\nFile: summary.md";
    app.views.entry(destination).or_default().append(EventPage {
        events: vec![event(1, text)],
        cursor: 1,
        gap: false,
        more: false,
        reply_activity_until: None,
        channel_reply_activity: Vec::new(),
    });
    let mut terminal = Terminal::new(TestBackend::new(90, 20)).unwrap();
    terminal
        .draw(|frame| {
            draw(frame, &app);
        })
        .unwrap();
    let backend = terminal.backend();
    let width = usize::from(backend.buffer().area.width);
    let rows: Vec<_> = backend
        .buffer()
        .content()
        .chunks(width)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect();
    let (row, column) = rows
        .iter()
        .enumerate()
        .find_map(|(row, line)| {
            line.find("let enabled")
                .map(|byte| (row, line[..byte].chars().count()))
        })
        .unwrap();
    assert_eq!(backend.buffer().content()[row * width + column].fg, READY);
    assert!(rows.iter().any(|row| row.contains("Claude Code")));
    assert!(
        rows.iter()
            .any(|row| row.contains("A small change") && !row.contains("##"))
    );
    assert!(rows.iter().all(|row| !row.contains("0606060606")));
}

#[test]
fn chat_places_you_and_the_agent_in_bordered_bubbles_and_hides_lease_updates() {
    let mut app = app();
    app.device = Some(LocalDevice {
        id: [9; 32],
        certificate: String::new(),
        fingerprint: String::new(),
        enrolled: true,
    });
    let mut own = event(1, "from me");
    own.message.sender = hex::encode([9; 32]);
    own.message.role = None;
    let mut lease = event(3, "Task 123 · lease renewed");
    lease.message.role = Some("task_update");
    let mut result = event(4, "Task 123 · completed\nTask result");
    result.message.role = Some("task_update");
    app.views
        .entry((CHANNEL, None))
        .or_default()
        .append(EventPage {
            events: vec![own, event(2, "from agent"), lease, result],
            cursor: 4,
            gap: false,
            more: false,
            reply_activity_until: None,
            channel_reply_activity: Vec::new(),
        });
    let mut terminal = Terminal::new(TestBackend::new(90, 20)).unwrap();
    terminal
        .draw(|frame| {
            draw(frame, &app);
        })
        .unwrap();
    let rows = terminal
        .backend()
        .buffer()
        .content()
        .chunks(90)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>();
    let column = |text| rows.iter().find_map(|row| row.find(text)).unwrap();
    assert!(column("from me") > column("from agent"));
    assert!(column("╭─ You") > column("╭─ Agent"));
    assert!(rows.iter().any(|row| row.contains("│ from me │")));
    assert!(rows.iter().any(|row| row.contains("│ from agent │")));
    assert!(rows.iter().any(|row| row.contains("Task result")));
    assert!(rows.iter().all(|row| !row.contains("Task 123")));
}

#[test]
fn chat_bubbles_fit_a_narrow_terminal_and_keep_code_style() {
    let author = Line::from("You").right_aligned();
    let bubble = chat_bubble(author, "```rust\nlet x = 1;\n```", 20, 8);
    assert!(bubble.width() <= 15);
    assert!(
        bubble
            .lines
            .iter()
            .flat_map(|line| &line.spans)
            .any(|span| { span.content.contains("let x = 1;") && span.style.fg == Some(READY) })
    );
    let short = chat_bubble(Line::from("Agent"), "Hello", 8, 2);
    assert_eq!(short.height(), 2);
    assert!(
        short.lines[0]
            .spans
            .iter()
            .any(|span| span.content == "Agent")
    );
}
