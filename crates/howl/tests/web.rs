use std::{
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use reqwest::{Client, Response, StatusCode, header};
use serde_json::{Value, json};

const WAIT: Duration = Duration::from_secs(15);

struct Howl(Child);

impl Drop for Howl {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(state: &Path, args: &[&str], final_line: &str) -> (Howl, Vec<String>) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_howl"));
    command
        .args(args)
        .arg(state)
        .args((args[0] == "mesh").then_some("127.0.0.1:0"));
    start_command(command, final_line)
}

fn start_command(mut command: Command, final_line: &str) -> (Howl, Vec<String>) {
    let mut child = Howl(command.stdout(Stdio::piped()).spawn().unwrap());
    let stdout = child.0.stdout.take().unwrap();
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if send.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + WAIT;
    let mut lines = Vec::new();
    while let Ok(line) = receive.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        let final_line = line.starts_with(final_line);
        lines.push(line);
        if final_line {
            return (child, lines);
        }
    }
    panic!("Howl did not start");
}

struct Browser {
    client: Client,
    origin: String,
    token: String,
}

impl Browser {
    fn start(state: &Path) -> (Howl, Self) {
        let (process, lines) = start(state, &["web"], "Open ");
        (process, Self::from_line(&lines[0]))
    }

    fn from_line(line: &str) -> Self {
        let (url, token) = line.strip_prefix("Open ").unwrap().split_once('#').unwrap();
        let origin = url.trim_end_matches('/');
        assert!(origin.starts_with("http://127.0.0.1:"));
        assert_eq!(token.len(), 64);
        Self {
            client: Client::builder().no_proxy().timeout(WAIT).build().unwrap(),
            origin: origin.to_owned(),
            token: token.to_owned(),
        }
    }

    fn request(&self, body: Value) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}/api", self.origin))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
    }

    async fn api(&self, body: Value) -> Value {
        let response = self
            .request(body)
            .header(header::ORIGIN, &self.origin)
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body = response.text().await.unwrap();
        assert!(status.is_success(), "HTTP {status}: {body}");
        serde_json::from_str(&body).unwrap()
    }

    async fn get(&self, path: &str) -> Response {
        self.client
            .get(format!("{}{path}", self.origin))
            .send()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn fixed_web_port_reopens_with_a_fresh_session() {
    let directory = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let start = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_howl"));
        command
            .args(["web", "--open"])
            .arg(directory.path().join("state"))
            .arg(port.to_string())
            .env("HOWL_NO_BROWSER", "1");
        let (process, lines) = start_command(command, "Open ");
        (process, Browser::from_line(&lines[0]))
    };
    let (process, original) = start();
    let overview = original.api(json!({"action":"chat_overview"})).await;
    drop(process);

    let (_process, reopened) = start();
    assert_eq!(reopened.origin, format!("http://127.0.0.1:{port}"));
    assert_eq!(reopened.origin, original.origin);
    let expired = reopened
        .request(json!({"action":"chat_overview"}))
        .header(header::ORIGIN, &reopened.origin)
        .bearer_auth(&original.token)
        .send()
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        reopened.api(json!({"action":"chat_overview"})).await,
        overview
    );
}

#[tokio::test]
async fn loopback_ui_rejects_spoofed_hosts_cross_origin_and_csrf() {
    let directory = tempfile::tempdir().unwrap();
    let (_process, browser) = Browser::start(&directory.path().join("state"));
    let page = browser.get("/").await;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(page.headers()[header::REFERRER_POLICY], "no-referrer");
    let csp = page.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("connect-src 'self'"));
    let html = page.text().await.unwrap();
    assert!(html.contains("/app.js") && html.contains("/app.css"));
    assert!(!html.contains(&browser.token));
    assert_eq!(browser.get("/app.js").await.status(), StatusCode::OK);

    let wrong_host = browser
        .client
        .get(&browser.origin)
        .header(header::HOST, "rebound.example")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_host.status(), StatusCode::FORBIDDEN);

    let create = json!({ "action": "create", "peers": [] });
    for (origin, token, expected) in [
        (None, Some(browser.token.as_str()), StatusCode::FORBIDDEN),
        (
            Some("https://example.test"),
            Some(browser.token.as_str()),
            StatusCode::FORBIDDEN,
        ),
        (
            Some("null"),
            Some(browser.token.as_str()),
            StatusCode::FORBIDDEN,
        ),
        (
            Some(browser.origin.as_str()),
            Some("wrong"),
            StatusCode::UNAUTHORIZED,
        ),
        (
            Some(browser.origin.as_str()),
            None,
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let mut request = browser.request(create.clone());
        if let Some(value) = origin {
            request = request.header(header::ORIGIN, value);
        }
        if let Some(value) = token {
            request = request.bearer_auth(value);
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), expected);
        assert!(
            !response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
    }
    let duplicate_origin = browser
        .request(create.clone())
        .header(header::ORIGIN, &browser.origin)
        .header(header::ORIGIN, "https://example.test")
        .bearer_auth(&browser.token)
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate_origin.status(), StatusCode::FORBIDDEN);

    let preflight = browser
        .client
        .request(reqwest::Method::OPTIONS, format!("{}/api", browser.origin))
        .header(header::ORIGIN, "https://example.test")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .send()
        .await
        .unwrap();
    assert!(preflight.status().is_client_error());
    assert!(
        !preflight
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );

    assert_eq!(
        browser.api(json!({"action": "overview"})).await["channels"],
        json!([])
    );
    let channel = browser.api(create).await;
    assert_eq!(
        browser.api(json!({"action": "overview"})).await["channels"],
        json!([channel])
    );
}

#[tokio::test]
async fn paired_web_sessions_send_search_inspect_and_wake_through_two_nodes() {
    let directory = tempfile::tempdir().unwrap();
    let alice_state = directory.path().join("alice");
    let bob_state = directory.path().join("bob");
    let (_alice_web, alice) = Browser::start(&alice_state);
    let (_bob_web, bob) = Browser::start(&bob_state);
    let alice_info = alice.api(json!({"action": "overview"})).await;
    let bob_info = bob.api(json!({"action": "overview"})).await;
    for (session, info) in [(&alice, &bob_info), (&bob, &alice_info)] {
        session
            .api(json!({
                "action": "pair", "fingerprint": info["local"]["fingerprint"],
                "certificate": info["local"]["certificate"],
            }))
            .await;
    }
    let alice_id = &alice_info["local"]["id"];
    let bob_id = &bob_info["local"]["id"];
    let created = alice
        .api(json!({"action": "create", "peers": [bob_id]}))
        .await;
    let channel = &created["id"];
    let joined = bob
        .api(json!({"action": "join", "manifest": created["manifest"]}))
        .await;
    assert_eq!(&joined["id"], channel);

    let (_alice_node, _) = start(&alice_state, &["mesh", "run"], "Ready ");
    let (_bob_node, lines) = start(&bob_state, &["mesh", "run"], "Ready ");
    let route = lines
        .iter()
        .find_map(|line| line.strip_prefix("Listening "))
        .unwrap();
    let grant = bob
        .api(json!({
            "action": "grant", "channel": channel, "peer": alice_id, "generation": 1,
        }))
        .await;

    let text = "Read-only review <script>literal</script>";
    let sent = alice
        .api(json!({
            "action": "send", "channel": channel, "peer": bob_id, "route": route, "text": text,
        }))
        .await;
    let wake = alice
        .api(json!({
            "action": "wake", "channel": channel, "peer": bob_id, "route": route,
            "text": "Review this plan", "lifetime": 120,
        }))
        .await;
    tokio::time::timeout(WAIT, async {
        loop {
            let chat = alice
                .api(json!({
                    "action": "delivery", "channel": channel, "message": sent["message"],
                }))
                .await;
            let wake = alice
                .api(json!({
                    "action": "delivery", "channel": channel, "message": wake["message"],
                }))
                .await;
            if chat["recipients"][0]["acknowledged"] == true
                && wake["recipients"][0]["acknowledged"] == true
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Both envelopes should be acknowledged");

    let conversation = bob
        .api(json!({"action": "conversation", "channel": channel}))
        .await;
    assert_eq!(conversation["messages"][0]["text"], text);
    assert_eq!(conversation["messages"][0]["sender"], *alice_id);
    assert_eq!(conversation["work"][0]["message"], wake["message"]);
    assert_eq!(conversation["work"][0]["target"], grant["target"]);
    assert_eq!(conversation["work"][0]["state"], "pending");
    let missing = bob
        .request(json!({
            "action": "pause", "channel": channel, "root": "00".repeat(32),
        }))
        .header(header::ORIGIN, &bob.origin)
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let search = bob
        .api(json!({"action": "search", "channel": channel, "query": "literal"}))
        .await;
    assert_eq!(search["matches"], json!([text]));
}

#[tokio::test]
async fn enrolled_chat_separates_direct_messages_and_uses_shared_tasks() {
    use ed25519_dalek::SigningKey;
    use howl::{enrollment::hosted, identity::LocalIdentity, node, task_threads};

    let directory = tempfile::tempdir().unwrap();
    let alice_state = directory.path().join("alice");
    let bob_state = directory.path().join("bob");
    let signer = SigningKey::from_bytes(&[41; 32]);
    let mut network = hosted::Network::account_owned(
        &SigningKey::from_bytes(&[42; 32]),
        &SigningKey::from_bytes(&[43; 32]),
        &signer,
    )
    .unwrap();
    let channel = [44; 32];
    for state in [&alice_state, &bob_state] {
        let candidate = hosted::candidate(state, &network.authority, &network.designation).unwrap();
        network = network.admit(channel, &signer, &candidate).unwrap();
    }
    for state in [&alice_state, &bob_state] {
        hosted::apply(state, channel, &network).unwrap();
    }
    let (_alice_node, alice_lines) = start(&alice_state, &["mesh", "run"], "Ready ");
    let (_bob_node, lines) = start(&bob_state, &["mesh", "run"], "Ready ");
    let route = lines
        .iter()
        .find_map(|line| line.strip_prefix("Listening "))
        .unwrap();
    let bob_hint = node::export_hint(&bob_state, route.parse().unwrap()).unwrap();
    node::import_hint(&alice_state, &bob_hint).unwrap();
    let alice_route = alice_lines
        .iter()
        .find_map(|line| line.strip_prefix("Listening "))
        .unwrap();
    let alice_hint = node::export_hint(&alice_state, alice_route.parse().unwrap()).unwrap();
    node::import_hint(&bob_state, &alice_hint).unwrap();
    let bob = hex::encode(
        LocalIdentity::load_or_create(&bob_state)
            .unwrap()
            .certificate()
            .device_id(),
    );
    let (_web, browser) = Browser::start(&alice_state);
    let channel_id = hex::encode(channel);
    let overview = browser.api(json!({"action": "chat_overview"})).await;
    assert_eq!(overview["channels"][0]["id"], channel_id);
    assert_eq!(overview["channels"][0]["name"], "general");
    assert_eq!(overview["channels"][0]["peers"][0]["id"], bob);
    let renamed = browser
        .api(json!({"action":"chat_rename", "channel":channel_id, "name":" #release-notes "}))
        .await;
    assert_eq!(renamed["name"], "release-notes");
    let invalid_name = browser
        .request(json!({"action":"chat_rename", "channel":channel_id, "name":"empty space"}))
        .header(header::ORIGIN, &browser.origin)
        .bearer_auth(&browser.token)
        .send()
        .await
        .unwrap();
    assert_eq!(invalid_name.status(), StatusCode::BAD_REQUEST);
    let (_bob_web, bob_browser) = Browser::start(&bob_state);
    tokio::time::timeout(WAIT, async {
        loop {
            let overview = bob_browser.api(json!({"action":"chat_overview"})).await;
            if overview["channels"][0]["name"] == "release-notes" {
                assert_eq!(overview["channels"][0]["unread"], Value::Null);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let direct = browser.api(json!({"action":"chat_send", "channel":channel_id, "peer":bob, "text":"Private question"})).await;
    let public = browser
        .api(json!({"action":"chat_send", "channel":channel_id, "text":"Channel question"}))
        .await;
    let channel_chat = browser
        .api(json!({"action":"chat_events", "channel":channel_id, "after":0}))
        .await;
    let direct_chat = browser
        .api(json!({"action":"chat_events", "channel":channel_id, "peer":bob, "after":0}))
        .await;
    assert_eq!(channel_chat["events"].as_array().unwrap().len(), 1);
    assert_eq!(channel_chat["events"][0]["message"], public["message"]);
    assert_eq!(direct_chat["events"].as_array().unwrap().len(), 1);
    assert_eq!(direct_chat["events"][0]["message"], direct["message"]);
    let misrouted = browser
        .request(json!({
            "action": "chat_reply", "channel": channel_id, "parent": direct["message"],
            "cursor": direct_chat["events"][0]["cursor"], "text": "Keep this private"
        }))
        .header(header::ORIGIN, &browser.origin)
        .bearer_auth(&browser.token)
        .send()
        .await
        .unwrap();
    assert_eq!(misrouted.status(), StatusCode::NOT_FOUND);
    let reply = browser
        .api(json!({
            "action": "chat_reply", "channel": channel_id, "peer": bob, "parent": direct["message"],
            "cursor": direct_chat["events"][0]["cursor"], "text": "Keep this private"
        }))
        .await;
    let direct_replies = browser
        .api(json!({
            "action": "chat_events", "channel": channel_id, "peer": bob, "after": direct_chat["cursor"]
        }))
        .await;
    assert_eq!(direct_replies["events"][0]["message"], reply["message"]);
    assert_eq!(
        direct_replies["events"][0]["in_reply_to"],
        direct["message"]
    );
    assert_eq!(direct_replies["events"][0]["text"], "Keep this private");
    let channel_replies = browser
        .api(
            json!({"action":"chat_events", "channel": channel_id, "after": channel_chat["cursor"]}),
        )
        .await;
    assert_eq!(channel_replies["events"], json!([]));
    let opened = browser
        .api(json!({"action":"create_task", "channel":channel_id, "text":"Verify a task"}))
        .await;
    let list = browser.api(json!({"action":"open_tasks"})).await;
    assert_eq!(list["channels"][0]["tasks"][0]["task"], opened["task"]);
    let task = opened["task"].as_str().unwrap();
    let cli = task_threads::execute(
        &alice_state,
        channel,
        task_threads::Command::Read { task: task.into() },
    )
    .await
    .unwrap();
    let web = browser
        .api(json!({"action":"task_thread", "channel":channel_id, "task":task}))
        .await;
    assert_eq!(web, cli);
    assert_eq!(web["thread"]["text"], "Verify a task");

    let alice = overview["device"].as_str().unwrap();
    let dm = bob_browser
        .api(json!({"action":"chat_send", "channel":channel_id, "peer":alice, "text":"Private reply from Bob"}))
        .await;
    tokio::time::timeout(WAIT, async {
        loop {
            let page = browser
                .api(json!({"action":"chat_events", "channel": channel_id, "peer": bob, "after": direct_replies["cursor"]}))
                .await;
            if page["events"].as_array().unwrap().iter().any(|event| event["message"] == dm["message"]) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        browser.api(json!({"action":"chat_overview"})).await["channels"][0]["unread"],
        Value::Null
    );
    let mut previous = 0;
    for text in ["Unread channel message", "New message after reading"] {
        bob_browser
            .api(json!({"action":"chat_send", "channel": channel_id, "text": text}))
            .await;
        let unread = tokio::time::timeout(WAIT, async {
            loop {
                let overview = browser.api(json!({"action":"chat_overview"})).await;
                if let Some(unread) = overview["channels"][0]["unread"].as_u64() {
                    break unread;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(unread > previous);
        let page = browser
            .api(json!({"action":"chat_events", "channel": channel_id, "after": previous}))
            .await;
        assert!(
            page["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|event| event["cursor"] == unread && event["text"] == text)
        );
        browser
            .api(json!({"action":"chat_read", "channel": channel_id, "through": previous}))
            .await;
        assert_eq!(
            browser.api(json!({"action":"chat_overview"})).await["channels"][0]["unread"],
            unread
        );
        browser
            .api(json!({"action":"chat_read", "channel": channel_id, "through": u64::MAX}))
            .await;
        assert_eq!(
            browser.api(json!({"action":"chat_overview"})).await["channels"][0]["unread"],
            Value::Null
        );
        previous = unread;
    }
    let (_new_web, reopened) = Browser::start(&alice_state);
    let channels = reopened.api(json!({"action":"chat_overview"})).await;
    assert_eq!(channels["channels"][0]["name"], "release-notes");
    assert_eq!(channels["channels"][0]["unread"], Value::Null);

    let plan = json!({"action":"create_task_plan", "channel":channel_id, "plan":{
        "nonce": "a".repeat(32), "tasks": [
            {"key":"review", "text":"Review the change", "labels":["role=review"], "needs":["build"]},
            {"key":"build", "text":"Build the change"}
        ]
    }});
    let created = reopened.api(plan.clone()).await;
    assert_eq!(reopened.api(plan.clone()).await, created);
    let mut conflict = plan;
    conflict["plan"]["tasks"][1]["text"] = json!("An unrelated task");
    let response = reopened
        .request(conflict)
        .header(header::ORIGIN, &reopened.origin)
        .bearer_auth(&reopened.token)
        .send()
        .await
        .unwrap();
    assert!(!response.status().is_success());
    let review = &created["tasks"][0]["task"];
    let build = &created["tasks"][1]["task"];
    tokio::time::timeout(WAIT, async {
        loop {
            let received = bob_browser
                .api(json!({"action":"channel_tasks", "channel":channel_id}))
                .await;
            let tasks = received["tasks"].as_array().unwrap();
            if let Some(item) = tasks.iter().find(|task| task["task"] == *review) {
                assert_eq!(item["waiting_for"], json!([build]));
                assert_eq!(item["labels"], json!(["role=review"]));
                assert_eq!(
                    tasks
                        .iter()
                        .filter(|task| task["text"] == "Build the change")
                        .count(),
                    1
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();

    let new_state = directory.path().join("new-member");
    let candidate =
        hosted::candidate(&new_state, &network.authority, &network.designation).unwrap();
    let network = network.admit(channel, &signer, &candidate).unwrap();
    for state in [&alice_state, &bob_state, &new_state] {
        hosted::apply(state, channel, &network).unwrap();
    }
    let (_new_node, lines) = start(&new_state, &["mesh", "run"], "Ready ");
    let route = lines
        .iter()
        .find_map(|line| line.strip_prefix("Listening "))
        .unwrap();
    let new_hint = node::export_hint(&new_state, route.parse().unwrap()).unwrap();
    node::import_hint(&alice_state, &new_hint).unwrap();
    node::import_hint(&bob_state, &new_hint).unwrap();
    let (_member_web, member) = Browser::start(&new_state);
    tokio::time::timeout(WAIT, async {
        loop {
            let overview = member.api(json!({"action":"chat_overview"})).await;
            if overview["channels"][0]["name"] == "release-notes" {
                assert_eq!(overview["channels"][0]["unread"], Value::Null);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn named_channel_is_delivered_only_to_selected_members() {
    use ed25519_dalek::SigningKey;
    use howl::{enrollment::hosted, identity::LocalIdentity, node};

    let directory = tempfile::tempdir().unwrap();
    let states = ["creator", "invited", "excluded"].map(|name| directory.path().join(name));
    let signer = SigningKey::from_bytes(&[71; 32]);
    let home = [72; 32];
    let mut network = hosted::Network::account_owned(
        &SigningKey::from_bytes(&[73; 32]),
        &SigningKey::from_bytes(&[74; 32]),
        &signer,
    )
    .unwrap();
    for state in &states {
        let candidate = hosted::candidate(state, &network.authority, &network.designation).unwrap();
        network = network.admit(home, &signer, &candidate).unwrap();
    }
    for state in &states {
        hosted::apply(state, home, &network).unwrap();
    }
    let devices = states.each_ref().map(|state| {
        hex::encode(
            LocalIdentity::load_or_create(state)
                .unwrap()
                .certificate()
                .device_id(),
        )
    });
    let nodes = states
        .each_ref()
        .map(|state| start(state, &["mesh", "run"], "Ready "));
    for (state, (_, lines)) in states.iter().zip(&nodes) {
        let route = lines
            .iter()
            .find_map(|line| line.strip_prefix("Listening "))
            .unwrap();
        let hint = node::export_hint(state, route.parse().unwrap()).unwrap();
        for other in states.iter().filter(|other| *other != state) {
            node::import_hint(other, &hint).unwrap();
        }
    }
    let [(_alice_web, alice), (_bob_web, bob), (_carol_web, carol)] =
        states.each_ref().map(|state| Browser::start(state));
    let source = hex::encode(home);
    let choices = alice.api(json!({"action":"chat_overview"})).await["invite_source"].clone();
    assert_eq!(choices["id"], source);
    assert_eq!(choices["peers"].as_array().unwrap().len(), 2);
    let request = json!({
        "action":"chat_create", "source":source, "nonce":"12345678901234567890123456789012",
        "name":"#release-notes", "peers":[devices[1]]
    });
    let created = alice.api(request.clone()).await;
    let channel = created["id"].as_str().unwrap();
    assert_eq!(created["name"], "release-notes");
    assert_eq!(alice.api(request).await, created);
    let bob_choice = tokio::time::timeout(WAIT, async {
        loop {
            let view = bob.api(json!({"action":"chat_overview"})).await;
            if let Some(record) = view["channels"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["id"] == channel)
            {
                break record.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(bob_choice["name"], "release-notes");
    assert_eq!(bob_choice["peers"].as_array().unwrap().len(), 1);
    assert_eq!(bob_choice["peers"][0]["id"], devices[0]);
    assert_eq!(bob_choice["unread"], Value::Null);
    let source_page = bob
        .api(json!({"action":"chat_events", "channel":source, "after":0}))
        .await;
    assert_eq!(source_page["events"], json!([]));

    let rejected = alice
        .request(json!({"action":"chat_set_responder", "channel":channel, "responder":devices[2]}))
        .header(header::ORIGIN, &alice.origin)
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert!(rejected.status().is_client_error());
    alice
        .api(json!({"action":"chat_set_responder", "channel":channel, "responder":devices[1]}))
        .await;
    tokio::time::timeout(WAIT, async {
        loop {
            let view = bob.api(json!({"action":"chat_overview"})).await;
            if view["channels"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["id"] == channel && item["responder"] == devices[1])
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();

    alice
        .api(json!({"action":"chat_send", "channel":channel, "text":"Private release update"}))
        .await;
    let original = tokio::time::timeout(WAIT, async {
        loop {
            let page = bob
                .api(json!({"action":"chat_events", "channel":channel, "after":0}))
                .await;
            if page["events"][0]["text"] == "Private release update" {
                assert_eq!(page["events"][0]["responder"], devices[1]);
                break page["events"][0].clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let sent = alice
        .api(json!({"action":"chat_events", "channel":channel, "after":0}))
        .await;
    assert_eq!(sent["events"][0]["message"], original["message"]);
    alice
        .api(json!({"action":"chat_send", "channel":channel, "text":"@codex Take a look"}))
        .await;
    alice
        .api(json!({"action":"chat_set_responder", "channel":channel, "responder":null}))
        .await;
    alice.api(json!({"action":"chat_reply", "channel":channel, "cursor":sent["events"][0]["cursor"], "parent":original["message"], "text":"Any news?"})).await;
    tokio::time::timeout(WAIT, async {
        loop {
            let page = bob
                .api(json!({"action":"chat_events", "channel":channel, "after":0}))
                .await;
            let events = page["events"].as_array().unwrap();
            if let (Some(follow_up), Some(mention)) = (
                events.iter().find(|event| event["text"] == "Any news?"),
                events
                    .iter()
                    .find(|event| event["text"] == "@codex Take a look"),
            ) {
                assert_eq!(follow_up["text"], "Any news?");
                assert_eq!(follow_up["responder"], devices[1]);
                assert_eq!(follow_up["in_reply_to"], original["message"]);
                assert!(mention.get("responder").is_none());
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let carol_channels = carol.api(json!({"action":"chat_overview"})).await;
    assert_eq!(carol_channels["channels"].as_array().unwrap().len(), 1);
    assert_eq!(carol_channels["channels"][0]["id"], source);
    let rejected = carol
        .request(json!({"action":"chat_events", "channel":channel, "after":0}))
        .header(header::ORIGIN, &carol.origin)
        .bearer_auth(&carol.token)
        .send()
        .await
        .unwrap();
    assert!(rejected.status().is_client_error());
}

#[tokio::test]
async fn https_approval_origin_serves_only_device_actions() {
    let directory = tempfile::tempdir().unwrap();
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let origin = "https://founder.example.test:8447";
    let mut command = Command::new(env!("CARGO_BIN_EXE_howl"));
    command
        .arg("web")
        .arg(directory.path().join("device"))
        .arg(addr.port().to_string())
        .env("HOWL_WEB_APPROVAL_ORIGIN", origin);
    let (_web, lines) = start_command(command, "Open ");
    let token = lines[0]
        .strip_prefix(&format!("Open {origin}/devices#"))
        .unwrap();
    let client = Client::builder().no_proxy().timeout(WAIT).build().unwrap();
    let call = |action: &str, authority: &str, origin: &str| {
        client
            .post(format!("http://{addr}/api"))
            .header(header::HOST, authority)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({"action":action}).to_string())
    };
    let host = "founder.example.test:8447";
    let list = call("device_requests", host, origin)
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&list.text().await.unwrap()).unwrap()["membership"],
        "unconfigured"
    );
    assert_eq!(
        call("device_requests", host, origin)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    for (action, host, origin) in [
        ("overview", host, origin),
        ("chat_overview", host, origin),
        ("open_tasks", host, origin),
        ("device_requests", "wrong.example.test", origin),
        ("device_requests", host, "https://wrong.example.test"),
    ] {
        assert_eq!(
            call(action, host, origin)
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }
}
