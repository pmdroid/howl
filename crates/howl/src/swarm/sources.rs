use std::{fmt, io, time::Duration};

use howl_envelope::Id;
use reqwest::{
    Client, RequestBuilder, StatusCode,
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue},
    redirect::Policy,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::identity::StateDirectory;

use super::MAX_CONTEXT;

const CONFIG: &str = "swarm-sources.json";
const MAX_REPLY: usize = 2 * 1024 * 1024;
const DATADOG_SITES: &[&str] = &[
    "datadoghq.com",
    "us3.datadoghq.com",
    "us5.datadoghq.com",
    "datadoghq.eu",
    "ap1.datadoghq.com",
    "ap2.datadoghq.com",
    "uk1.datadoghq.com",
    "ddog-gov.com",
    "us2.ddog-gov.com",
];
const SENTRY_HOSTS: &[&str] = &["sentry.io", "us.sentry.io", "de.sentry.io"];
const LINEAR_QUERY: &str = "query HowlTriage($id: String!) { issue(id: $id) { identifier title description url priorityLabel state { name } team { name } updatedAt } }";

#[derive(Debug)]
pub(crate) struct SourceError(String);

impl fmt::Display for SourceError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

impl std::error::Error for SourceError {}

fn failure(kind: io::ErrorKind, message: impl Into<String>) -> io::Error {
    io::Error::new(kind, SourceError(message.into()))
}

fn invalid(message: &str) -> io::Error {
    failure(io::ErrorKind::InvalidInput, message)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    channels: Vec<String>,
    datadog: Option<Datadog>,
    sentry: Option<Sentry>,
    #[serde(default)]
    linear: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Datadog {
    site: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sentry {
    organization: String,
    host: Option<String>,
}

#[derive(Clone, Copy)]
enum Record<'a> {
    DatadogMonitor(&'a str),
    DatadogEvent(&'a str),
    SentryIssue(&'a str),
    SentryShortId(&'a str),
    LinearIssue(&'a str),
}

impl<'a> Record<'a> {
    fn parse(source: &'a str) -> io::Result<Self> {
        let valid = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        };
        let number = |value: &str| value.parse::<u64>().is_ok_and(|n| n > 0) && valid(value);
        let Some((provider, id)) = source.split_once(':') else {
            return Err(invalid("include a source prefix such as sentry:"));
        };
        match provider {
            "datadog" => {
                if let Some(event) = id.strip_prefix("event/").filter(|event| valid(event)) {
                    return Ok(Self::DatadogEvent(event));
                }
                let monitor = id.strip_prefix("monitor/").unwrap_or(id);
                if number(monitor) {
                    return Ok(Self::DatadogMonitor(monitor));
                }
            }
            "sentry" if number(id) => return Ok(Self::SentryIssue(id)),
            "sentry" if valid(id) && id.contains('-') => return Ok(Self::SentryShortId(id)),
            "linear" if valid(id) && id.contains('-') => return Ok(Self::LinearIssue(id)),
            _ => {}
        }
        Err(invalid(
            "use a Datadog monitor or event ID, a Sentry issue ID, or a Linear issue ID",
        ))
    }

    fn provider(self) -> &'static str {
        match self {
            Self::DatadogMonitor(_) | Self::DatadogEvent(_) => "Datadog",
            Self::SentryIssue(_) | Self::SentryShortId(_) => "Sentry",
            Self::LinearIssue(_) => "Linear",
        }
    }

    fn request(
        self,
        client: &Client,
        state: &StateDirectory,
        config: &Config,
    ) -> io::Result<RequestBuilder> {
        let disabled = || invalid("enable this provider in swarm-sources.json");
        let request = match self {
            Self::DatadogMonitor(id) | Self::DatadogEvent(id) => {
                let site = &config.datadog.as_ref().ok_or_else(disabled)?.site;
                if !DATADOG_SITES.contains(&site.as_str()) {
                    return Err(invalid("configure a Datadog site such as datadoghq.com"));
                }
                let path = match self {
                    Self::DatadogMonitor(_) => "v1/monitor",
                    _ => "v2/events",
                };
                client
                    .get(format!("https://api.{site}/api/{path}/{id}"))
                    .header("DD-API-KEY", secret(state, "datadog-api-key", "")?)
                    .header("DD-APPLICATION-KEY", secret(state, "datadog-app-key", "")?)
            }
            Self::SentryIssue(id) | Self::SentryShortId(id) => {
                let sentry = config.sentry.as_ref().ok_or_else(disabled)?;
                let host = sentry.host.as_deref().unwrap_or("sentry.io");
                let org = &sentry.organization;
                if !SENTRY_HOSTS.contains(&host)
                    || org.is_empty()
                    || org.len() > 128
                    || !org
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                {
                    return Err(invalid("configure a Sentry organization slug and API host"));
                }
                let path = match self {
                    Self::SentryIssue(_) => "issues",
                    _ => "shortids",
                };
                client
                    .get(format!(
                        "https://{host}/api/0/organizations/{org}/{path}/{id}/"
                    ))
                    .header(AUTHORIZATION, secret(state, "sentry-token", "Bearer ")?)
            }
            Self::LinearIssue(id) => {
                if !config.linear {
                    return Err(disabled());
                }
                client
                    .post("https://api.linear.app/graphql")
                    .header(AUTHORIZATION, secret(state, "linear-api-key", "")?)
                    .header(CONTENT_TYPE, "application/json")
                    .body(json!({"query": LINEAR_QUERY, "variables": {"id": id}}).to_string())
            }
        };
        Ok(request.header(ACCEPT, "application/json"))
    }

    fn report(self, reply: &Value) -> io::Result<String> {
        let (record, title, fields): (&Value, &str, &[(&str, &str)]) = match self {
            Self::DatadogMonitor(_) => (
                reply,
                "/name",
                &[
                    ("Title", "/name"),
                    ("State", "/overall_state"),
                    ("Type", "/type"),
                    ("Priority", "/priority"),
                    ("Query", "/query"),
                    ("Message", "/message"),
                ],
            ),
            Self::DatadogEvent(_) => (
                &reply["data"]["attributes"],
                "/attributes/title",
                &[
                    ("Title", "/attributes/title"),
                    ("Status", "/attributes/status"),
                    ("Service", "/attributes/service"),
                    ("Time", "/timestamp"),
                    ("Message", "/message"),
                ],
            ),
            Self::SentryIssue(_) | Self::SentryShortId(_) => {
                let record = if matches!(self, Self::SentryShortId(_)) {
                    &reply["group"]
                } else {
                    reply
                };
                (
                    record,
                    "/title",
                    &[
                        ("Title", "/title"),
                        ("Issue", "/shortId"),
                        ("Status", "/status"),
                        ("Level", "/level"),
                        ("Occurrences", "/count"),
                        ("Last seen", "/lastSeen"),
                        ("Project", "/project/slug"),
                        ("URL", "/permalink"),
                        ("Culprit", "/culprit"),
                        ("Error", "/metadata/value"),
                    ],
                )
            }
            Self::LinearIssue(_) => {
                if reply
                    .get("errors")
                    .is_some_and(|errors| errors.as_array().is_none_or(|items| !items.is_empty()))
                {
                    return Err(failure(
                        io::ErrorKind::NotFound,
                        "Linear could not read the requested issue",
                    ));
                }
                (
                    &reply["data"]["issue"],
                    "/title",
                    &[
                        ("Title", "/title"),
                        ("Issue", "/identifier"),
                        ("Status", "/state/name"),
                        ("Priority", "/priorityLabel"),
                        ("Team", "/team/name"),
                        ("Updated", "/updatedAt"),
                        ("URL", "/url"),
                        ("Description", "/description"),
                    ],
                )
            }
        };
        let title = record.pointer(title).and_then(Value::as_str);
        let has_event_message = matches!(self, Self::DatadogEvent(_))
            && record["message"]
                .as_str()
                .is_some_and(|text| !text.trim().is_empty());
        if title.is_none_or(|text| text.trim().is_empty()) && !has_event_message {
            return Err(failure(
                io::ErrorKind::InvalidData,
                format!("{} did not return a record", self.provider()),
            ));
        }
        let mut report = String::new();
        for (label, pointer) in fields {
            match record.pointer(pointer) {
                Some(Value::String(text)) if !text.trim().is_empty() => {
                    report.push_str(label);
                    report.push_str(": ");
                    report.extend(
                        text.trim()
                            .chars()
                            .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
                            .take(MAX_CONTEXT),
                    );
                    report.push('\n');
                }
                Some(Value::Number(number)) => {
                    report.push_str(&format!("{label}: {number}\n"));
                }
                _ => {}
            }
            if report.len() > MAX_CONTEXT {
                let suffix = "\n[Snapshot truncated]";
                report.truncate(report.floor_char_boundary(MAX_CONTEXT - suffix.len()));
                report.push_str(suffix);
                break;
            }
        }
        Ok(report)
    }
}

fn secret(state: &StateDirectory, name: &str, prefix: &str) -> io::Result<HeaderValue> {
    let missing = || {
        invalid(&format!(
            "save the provider credential in a private {name} file"
        ))
    };
    let bytes = state.read_bounded(name, 2048).map_err(|_| missing())?;
    let value = std::str::from_utf8(&bytes).map_err(|_| missing())?.trim();
    if value.is_empty() || value.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err(missing());
    }
    let mut header = HeaderValue::from_str(&format!("{prefix}{value}")).map_err(|_| missing())?;
    header.set_sensitive(true);
    Ok(header)
}

pub(super) async fn fetch(state: &StateDirectory, channel: Id, source: &str) -> io::Result<String> {
    let record = Record::parse(source)?;
    let file = state
        .read_bounded(CONFIG, 16_384)
        .map_err(|_| invalid("configure a private swarm-sources.json for ID-only launches"))?;
    let config: Config =
        serde_json::from_slice(&file).map_err(|_| invalid("invalid swarm-sources.json"))?;
    if !config
        .channels
        .iter()
        .any(|value| crate::task_threads::id(value).is_ok_and(|allowed| allowed == channel))
    {
        return Err(failure(
            io::ErrorKind::PermissionDenied,
            "source lookup is disabled in this channel",
        ));
    }
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| io::Error::other("could not initialize source lookup"))?;
    let request = record.request(&client, state, &config)?;
    record.report(&response(request, record.provider()).await?)
}

async fn response(request: RequestBuilder, provider: &str) -> io::Result<Value> {
    let unavailable = || {
        failure(
            io::ErrorKind::Other,
            format!("{provider} source lookup failed"),
        )
    };
    let mut reply = request.send().await.map_err(|_| unavailable())?;
    let status = reply.status();
    if !status.is_success() {
        let kind = match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => io::ErrorKind::PermissionDenied,
            StatusCode::NOT_FOUND => io::ErrorKind::NotFound,
            _ => io::ErrorKind::Other,
        };
        return Err(failure(
            kind,
            format!("{provider} source lookup returned HTTP {}", status.as_u16()),
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = reply.chunk().await.map_err(|_| unavailable())? {
        if chunk.len() > MAX_REPLY - bytes.len() {
            return Err(failure(
                io::ErrorKind::InvalidData,
                format!("{provider} response exceeded the size limit"),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        failure(
            io::ErrorKind::InvalidData,
            format!("{provider} returned an invalid response"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_read_only_requests_to_the_expected_provider() {
        let temp = tempfile::tempdir().unwrap();
        let state = StateDirectory::open(&temp.path().join("state")).unwrap();
        for name in [
            "datadog-api-key",
            "datadog-app-key",
            "sentry-token",
            "linear-api-key",
        ] {
            state.write(name, b"test-secret\n").unwrap();
        }
        let config: Config = serde_json::from_value(json!({
            "channels": [],
            "datadog": {"site": "datadoghq.eu"},
            "sentry": {"organization": "my-org", "host": "de.sentry.io"},
            "linear": true
        }))
        .unwrap();
        let client = Client::new();
        for (input, url, auth_header, auth_value) in [
            (
                "datadog:123",
                "https://api.datadoghq.eu/api/v1/monitor/123",
                "dd-api-key",
                "test-secret",
            ),
            (
                "datadog:event/Ab-Cd",
                "https://api.datadoghq.eu/api/v2/events/Ab-Cd",
                "dd-application-key",
                "test-secret",
            ),
            (
                "sentry:123",
                "https://de.sentry.io/api/0/organizations/my-org/issues/123/",
                "authorization",
                "Bearer test-secret",
            ),
            (
                "sentry:BACKEND-17",
                "https://de.sentry.io/api/0/organizations/my-org/shortids/BACKEND-17/",
                "authorization",
                "Bearer test-secret",
            ),
            (
                "linear:ENG-42",
                "https://api.linear.app/graphql",
                "authorization",
                "test-secret",
            ),
        ] {
            let request = Record::parse(input)
                .unwrap()
                .request(&client, &state, &config)
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(request.url().as_str(), url);
            assert_eq!(request.headers()[auth_header], auth_value);
            assert!(request.headers()[auth_header].is_sensitive());
            if input.starts_with("linear:") {
                assert_eq!(request.method(), reqwest::Method::POST);
                let body: Value =
                    serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap();
                assert_eq!(body["variables"]["id"], "ENG-42");
                assert!(body["query"].as_str().unwrap().starts_with("query "));
            } else {
                assert_eq!(request.method(), reqwest::Method::GET);
            }
        }
        for input in [
            "sentry:../projects",
            "datadog:event/%2e",
            "linear:ENG-1?query=bad",
        ] {
            assert!(Record::parse(input).is_err(), "{input}");
        }
    }

    #[test]
    fn extracts_bounded_evidence_from_each_provider() {
        for (input, reply) in [
            (
                "datadog:1",
                json!({"name": "report", "message": "content", "other": "excluded"}),
            ),
            (
                "datadog:event/Ab-C",
                json!({"data": {"attributes": {"attributes": {"title": "report"}, "message": "content", "other": "excluded"}}}),
            ),
            (
                "sentry:123",
                json!({"title": "report", "metadata": {"value": "content"}, "other": "excluded"}),
            ),
            (
                "sentry:BACKEND-17",
                json!({"group": {"title": "report", "metadata": {"value": "content"}, "other": "excluded"}}),
            ),
            (
                "linear:ENG-42",
                json!({"data": {"issue": {"title": "report", "description": "content", "other": "excluded"}}}),
            ),
        ] {
            let text = Record::parse(input).unwrap().report(&reply).unwrap();
            assert!(text.contains("report") && text.contains("content"));
            assert!(!text.contains("excluded"));
        }
        let huge = json!({"title":"report", "metadata": {"value": "界".repeat(2000)}});
        let text = Record::parse("sentry:123").unwrap().report(&huge).unwrap();
        assert!(text.len() <= MAX_CONTEXT && text.ends_with("[Snapshot truncated]"));
        let error = json!({"errors": [{"message": "private provider response"}]});
        let denied = Record::parse("linear:ENG-42")
            .unwrap()
            .report(&error)
            .unwrap_err();
        assert!(!denied.to_string().contains("private provider response"));
    }

    #[tokio::test]
    async fn unlisted_channels_cannot_run_source_lookups() {
        let temp = tempfile::tempdir().unwrap();
        let state = StateDirectory::open(&temp.path().join("state")).unwrap();
        state
            .write(CONFIG, br#"{"channels": [], "linear": true}"#)
            .unwrap();
        assert_eq!(
            fetch(&state, [9; 32], "linear:ENG-42")
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
