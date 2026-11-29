use serde_json::Value;
use std::sync::atomic::{AtomicI64, Ordering};

use super::*;

pub(crate) struct WorkTools {
    state: PathBuf,
    thread: OngoingThread,
    peers: Vec<AgentPeer>,
    task_threads: bool,
    asking_turn: AtomicI64,
    sending_peer: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendPeer {
    peer: String,
    text: String,
    thread: Option<String>,
}

fn resolve_peer<'a>(peers: &'a [AgentPeer], target: &str) -> io::Result<&'a AgentPeer> {
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    if let Ok(id) = parse_id(target) {
        return peers.iter().find(|peer| peer.id == id).ok_or_else(denied);
    }
    let mut matches = peers.iter().filter(|peer| {
        !target.is_empty()
            && peer
                .name
                .as_ref()
                .is_some_and(|name| name.eq_ignore_ascii_case(target))
    });
    let peer = matches.next().ok_or_else(denied)?;
    if matches.next().is_some() {
        return Err(denied());
    }
    Ok(peer)
}

impl WorkTools {
    pub(super) fn new(
        state: PathBuf,
        thread: OngoingThread,
        conversation: &Conversation,
        sending_peer: Arc<tokio::sync::Mutex<()>>,
        channel_mode: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            state,
            thread,
            peers: if channel_mode {
                Vec::new()
            } else {
                conversation.peers.clone()
            },
            task_threads: conversation.channel_replies.is_some() && thread.origin.is_none(),
            asking_turn: AtomicI64::new(0),
            sending_peer,
        })
    }

    pub(crate) fn set_source(&self, source: OngoingSource, turn: i64) {
        self.asking_turn.store(
            if matches!(
                source,
                OngoingSource::DirectMessage | OngoingSource::Schedule
            ) {
                turn
            } else {
                0
            },
            Ordering::Release,
        );
    }

    pub(crate) async fn call(&self, tool: &str, arguments: Value) -> io::Result<String> {
        let turn = self.asking_turn.load(Ordering::Acquire);
        match tool {
            "send_peer" if turn > 0 => self.send_peer(arguments, turn).await,
            "task_thread" if self.task_threads => {
                self.authorized_store()?;
                let command = serde_json::from_value(arguments).map_err(io::Error::other)?;
                let result =
                    crate::task_threads::execute(&self.state, self.thread.channel, command).await?;
                Ok(result.to_string())
            }
            _ => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }

    async fn send_peer(&self, arguments: Value, turn: i64) -> io::Result<String> {
        let request: SendPeer = serde_json::from_value(arguments).map_err(io::Error::other)?;
        let peer = resolve_peer(&self.peers, &request.peer)?;
        let text = match request.thread {
            Some(name) if super::valid_thread_name(&name) => {
                format!("/thread {name} {}", request.text)
            }
            Some(_) => return Err(invalid("invalid shared thread name")),
            None => request.text.clone(),
        };
        if request.text.trim().is_empty() || text.len() > 4096 {
            return Err(invalid("invalid peer message"));
        }
        let now = i64::try_from(node::unix_time()?).map_err(io::Error::other)?;
        let _sending = self.sending_peer.lock().await;
        let store = self.authorized_store()?;
        if store
            .peer_pending(self.thread.scope, now)
            .map_err(io::Error::other)?
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        drop(store);
        let receipt = node::send(
            &self.state,
            self.thread.channel,
            peer.id,
            peer.route.as_deref().unwrap_or("-"),
            &text,
        )
        .await?;
        let id = parse_id(
            receipt
                .strip_prefix("queued ")
                .ok_or_else(|| io::Error::other("invalid peer receipt"))?,
        )?;
        self.authorized_store()?
            .expect_peer_reply(
                self.thread.scope,
                id,
                peer.id,
                now.saturating_add(300),
                turn,
            )
            .map_err(io::Error::other)?;
        Ok(format!("Peer message {} queued.", hex::encode(id)))
    }

    fn authorized_store(&self) -> io::Result<DeliveryStore> {
        let identity = LocalIdentity::load_or_create(&self.state)?;
        let roster = Channel::load(&self.state, &identity, &self.thread.channel)?;
        let local = identity.certificate();
        let allowed = [ChannelPermission::Receive, ChannelPermission::Send]
            .into_iter()
            .all(|permission| {
                roster.allows(local.device_id(), permission)
                    && roster.allows(&self.thread.peer.device, permission)
            });
        if roster.epoch() != self.thread.epoch || !allowed {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let directory = StateDirectory::open(&self.state)?;
        node::open_delivery(&self.state, &directory, &local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_only_configured_ids_and_unambiguous_names() {
        let peers = ["Codex", "Grok", "grok"].map(|name| AgentPeer {
            id: [name.as_bytes()[0]; 32],
            name: Some(name.into()),
            route: None,
        });
        assert_eq!(resolve_peer(&peers, "codex").unwrap().id, peers[0].id);
        for peer in &peers {
            assert_eq!(
                resolve_peer(&peers, &hex::encode(peer.id)).unwrap().id,
                peer.id
            );
        }
        for target in ["Grok", "unknown", "", &hex::encode([9; 32])] {
            assert!(resolve_peer(&peers, target).is_err());
        }
    }
}
