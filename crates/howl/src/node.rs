use std::{
    io,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::VerifyingKey;
use howl_envelope::{
    AgentReply, AuthorizedSender, Body, DeviceAddress, Id, Metadata, ReceivePolicy, Recipient,
    RecipientSecret, Routing,
};
use sha2::{Digest, Sha256};
use tokio::{
    task::JoinSet,
    time::{MissedTickBehavior, interval},
};

use crate::{
    channel::{Channel, member},
    delivery::{
        ACK_LENGTH, ACK_TAG, Acknowledgment, AdmissionTime, ApprovedAgentReply, ChannelName,
        DeliveryStore, Device, Frame, IntegrationDelivery, IntegrationDispatch, IntegrationRun,
        NewIntegrationRun, Payload, Receipt, Stream,
        channel_routing::{self, Responder},
        run_fingerprint, valid_integration_owner,
    },
    discovery::{self, HINT_LEN, RouteHint},
    enrollment::{ChannelPermission, profile::Profile},
    identity::{LocalIdentity, PeerCertificate, PeerTrust, StateDirectory},
    interaction::LocalInteraction,
    local_control::{self, ControlServer},
    transport::{EndpointAddr, Network, ReceivedFrame, RelayUrl, Transport},
};

pub const CHAT_LIMIT: usize = 65_532;
pub const WAKE_LIMIT: usize = CHAT_LIMIT - 32;
const INTEGRATION_CHAT_LIMIT: usize = CHAT_LIMIT - 32;
pub(crate) const INTEGRATION_WAKE_LIMIT: usize = WAKE_LIMIT - 32;
const CONTROL_WORKERS: usize = 16;
const DELIVERY_WORKERS: usize = 8;
pub(crate) const DELIVERY_KEY: &str = "delivery.key";
const DELIVERY_DB: &str = "delivery.db";

pub async fn run(state: &Path, listen: &str, relay: Option<&str>) -> io::Result<()> {
    run_node(state, listen, relay, true).await
}

pub async fn run_client(state: &Path, listen: &str, relay: Option<&str>) -> io::Result<()> {
    run_node(state, listen, relay, false).await
}

async fn run_node(
    state: &Path,
    listen: &str,
    relay: Option<&str>,
    accepts_wakes: bool,
) -> io::Result<()> {
    let identity = Arc::new(LocalIdentity::load_or_create(state)?);
    let local = identity.certificate();
    let directory = StateDirectory::open(state)?;
    let hosted = crate::network_client::configured(state)?;
    if hosted && Profile::account(state)?.is_none() {
        crate::network_client::await_approval(state).await?;
    }
    if !accepts_wakes {
        LocalInteraction::new(state).require_enrolled()?;
    }
    let control = ControlServer::bind(state)?;
    let relay = relay.map(parse_relay).transpose()?;
    let bind = if listen == "-" {
        None
    } else {
        Some(listen.parse::<SocketAddr>().map_err(io::Error::other)?)
    };
    let network = match (&relay, bind) {
        (Some(relay), None) => Network::RelayOnly(relay.clone()),
        (Some(relay), Some(_)) => Network::Automatic(relay.clone()),
        (None, _) if hosted => Network::Hosted,
        (None, _) => Network::Direct,
    };
    let transport =
        Arc::new(Transport::bind(&identity, PeerTrust::open(state)?, network, bind).await?);
    let mut delivery = open_delivery(state, &directory, &local)?;
    if accepts_wakes {
        delivery.recover_wakes().map_err(io::Error::other)?;
    }
    let address = transport.address();
    for ip in address.ip_addrs() {
        println!("Listening {ip}");
    }
    if let Some(url) = &relay {
        println!("Relay {url}");
    }
    println!("Ready {}", hex::encode(local.device_id()));

    let mut discovery_task = JoinSet::new();
    if hosted {
        let state = state.to_owned();
        let transport = Arc::clone(&transport);
        let report_state = state.clone();
        let report_transport = Arc::clone(&transport);
        discovery_task.spawn(async move {
            crate::discovery_client::report_status(&report_state, &report_transport).await;
        });
        discovery_task.spawn(async move {
            crate::network_client::discover(&state, &transport, bind).await;
        });
    }
    let mut tick = interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut name_tick = interval(Duration::from_secs(5));
    name_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut controls = JoinSet::new();
    let mut replies = JoinSet::new();
    let mut deliveries = JoinSet::new();
    let mut task_cursor = 0;
    let stop_link = loop {
        tokio::select! {
            result = control.listener.accept(), if controls.len() + replies.len() < CONTROL_WORKERS => {
                let (mut link, _) = result?;
                controls.spawn(async move {
                    let request = local_control::read_request(&mut link).await;
                    (link, request)
                });
            }
            completed = controls.join_next(), if !controls.is_empty() => {
                let Some(Ok((mut link, request))) = completed else { continue; };
                if matches!(&request, Ok(bytes) if bytes == b"X") {
                    break Some(link);
                }
                let queued = request.and_then(|bytes| {
                    if bytes == b"P" {
                        return Ok("running".into());
                    }
                    if !accepts_wakes && bytes.first() == Some(&b'G') {
                        return Err(forbidden("client-only device cannot grant inbound wake"));
                    }
                    queue(state, &identity, &mut delivery, relay.is_some() || hosted, &bytes)
                });
                replies.spawn(async move { local_control::reply(&mut link, queued).await });
            }
            reply = replies.join_next(), if !replies.is_empty() => {
                if let Some(Ok(Err(error))) = reply {
                    eprintln!("Mesh control reply failed. {error}");
                }
            }
            incoming = transport.receive(), if deliveries.len() < DELIVERY_WORKERS => {
                let Some(incoming) = incoming else { break None; };
                match accept(state, &identity, &mut delivery, &incoming, accepts_wakes) {
                    Ok(Some(ack)) => {
                        deliveries.spawn(async move { incoming.reply(ack.as_bytes()).await });
                    }
                    Ok(None) => {}
                    Err(error) => eprintln!("Rejected mesh frame. {error}"),
                }
            }
            _ = name_tick.tick() => {
                if let Err(error) = sync_channel_settings(state, &identity, &mut delivery) {
                    eprintln!("Channel settings sync will retry. {error}");
                }
            }
            _ = tick.tick(), if deliveries.len() < DELIVERY_WORKERS => {
                if let Err(error) = crate::task_threads::apply(state, &identity, &mut delivery, &mut task_cursor) {
                    eprintln!("Task processing will retry. {error}");
                }
                let slots = DELIVERY_WORKERS - deliveries.len();
                let attempts = delivery.claim_due(None, unix_time()?, slots).map_err(io::Error::other)?;
                for attempt in attempts {
                    match target_address(state, &identity, &delivery, &transport, relay.as_ref(), &attempt) {
                        Ok(destination) => {
                            let transport = Arc::clone(&transport);
                            let identity = Arc::clone(&identity);
                            let state = state.to_owned();
                            deliveries.spawn(async move {
                                transport.send_authorized(
                                    &attempt.recipient.device,
                                    destination,
                                    &attempt.frame,
                                    || check_outbound(&state, &identity, &attempt),
                                ).await
                            });
                        }
                        Err(error) => eprintln!("Delivery queued for retry. {error}"),
                    }
                }
            }
            result = deliveries.join_next(), if !deliveries.is_empty() => {
                if let Some(Ok(Err(error))) = result {
                    eprintln!("Delivery will retry. {error}");
                }
            }
        }
    };
    discovery_task.shutdown().await;
    controls.shutdown().await;
    replies.shutdown().await;
    deliveries.shutdown().await;
    let transport = Arc::into_inner(transport).expect("mesh owns the transport after workers stop");
    transport.close().await;
    drop(control);
    if let Some(mut link) = stop_link {
        local_control::reply(&mut link, Ok("stopped".to_owned())).await?;
    }
    Ok(())
}

pub fn export_hint(state: &Path, address: SocketAddr) -> io::Result<String> {
    let identity = LocalIdentity::load_or_create(state)?;
    let hint = RouteHint::issue(&identity, address, discovery::now()?)?;
    Ok(hex::encode(hint.as_bytes()))
}

pub fn import_hint(state: &Path, encoded: &str) -> io::Result<()> {
    let mut bytes = [0; HINT_LEN];
    hex::decode_to_slice(encoded, &mut bytes)
        .map_err(|_| invalid("invalid address hint encoding"))?;
    let hint = RouteHint::from_bytes(bytes);
    let peer = PeerTrust::open(state)?.pinned(hint.device())?;
    if hint.address(&peer, discovery::now()?)?.is_none() {
        return Err(invalid("address hint expired"));
    }
    let identity = LocalIdentity::load_or_create(state)?;
    let directory = StateDirectory::open(state)?;
    let delivery = open_delivery(state, &directory, &identity.certificate())?;
    if !delivery.import_hint(&hint).map_err(io::Error::other)? {
        return Err(invalid(
            "address hint is older than or conflicts with the saved hint",
        ));
    }
    Ok(())
}

pub(crate) fn import_routes(state: &Path, target: &Id, bytes: &[u8]) -> io::Result<()> {
    let peer = PeerTrust::open(state)?.pinned(target)?;
    if discovery::read_routes(bytes, &peer, discovery::now()?)?.is_none() {
        return Err(invalid("signed route set expired"));
    }
    let identity = LocalIdentity::load_or_create(state)?;
    let directory = StateDirectory::open(state)?;
    let delivery = open_delivery(state, &directory, &identity.certificate())?;
    if !delivery
        .import_routes(target, bytes)
        .map_err(io::Error::other)?
    {
        return Err(invalid(
            "route set is older than or conflicts with the saved route set",
        ));
    }
    Ok(())
}

pub async fn send(
    state: &Path,
    channel: Id,
    recipient: Id,
    route: &str,
    message: &str,
) -> io::Result<String> {
    StateDirectory::open(state)?;
    if message.is_empty() || message.len() > CHAT_LIMIT {
        return Err(invalid("invalid chat length"));
    }
    request_message(state, channel, recipient, route, b'S', message.as_bytes()).await
}

pub(crate) async fn send_channel(state: &Path, channel: Id, text: &str) -> io::Result<String> {
    StateDirectory::open(state)?;
    if text.is_empty() || text.len() > CHAT_LIMIT {
        return Err(invalid("invalid chat length"));
    }
    request_message(state, channel, [0; 32], "-", b'C', text.as_bytes()).await
}

pub(crate) async fn rename_channel(state: &Path, channel: Id, name: &str) -> io::Result<()> {
    request_message(state, channel, [0; 32], "-", b'N', name.as_bytes()).await?;
    Ok(())
}

pub(crate) async fn set_channel_responder(
    state: &Path,
    channel: Id,
    device: Option<Id>,
) -> io::Result<()> {
    request_message(
        state,
        channel,
        [0; 32],
        "-",
        b'R',
        &device.unwrap_or_default(),
    )
    .await?;
    Ok(())
}

pub(crate) async fn request_peer_cancel(
    state: &Path,
    channel: Id,
    peer: Id,
    route: &str,
    wake: Id,
) -> io::Result<String> {
    StateDirectory::open(state)?;
    request_message(state, channel, peer, route, b'K', &wake).await
}

pub(crate) async fn send_integration_chat(
    state: &Path,
    channel: Id,
    peer: Option<Id>,
    owner: &str,
    text: &str,
) -> io::Result<String> {
    StateDirectory::open(state)?;
    if !valid_integration_owner(owner) || text.is_empty() || text.len() > INTEGRATION_CHAT_LIMIT {
        return Err(invalid("invalid integration chat"));
    }
    let mut body = Vec::with_capacity(1 + owner.len() + text.len());
    body.push(owner.len() as u8);
    body.extend_from_slice(owner.as_bytes());
    body.extend_from_slice(text.as_bytes());
    let (command, peer) = match peer {
        Some(peer) => (b'I', peer),
        None => (b'P', [0; 32]),
    };
    request_message(state, channel, peer, "-", command, &body).await
}

pub async fn send_wake(
    state: &Path,
    channel: Id,
    recipient: Id,
    route: &str,
    target: Id,
    lifetime_secs: u16,
    message: &str,
) -> io::Result<String> {
    StateDirectory::open(state)?;
    let body = encode_wake(target, lifetime_secs, message)?;
    request_message(state, channel, recipient, route, b'W', &body).await
}

pub(crate) fn prepare_integration_run(
    state: &Path,
    request: NewIntegrationRun<'_>,
) -> io::Result<IntegrationRun> {
    LocalInteraction::new(state).authorize(request.channel, ChannelPermission::Wake)?;
    run_delivery(state)?
        .prepare_integration_run(&request, unix_time()?)
        .map_err(integration_error)
}

pub(crate) fn integration_run(
    state: &Path,
    owner: &str,
    id: Id,
) -> io::Result<Option<IntegrationRun>> {
    run_delivery(state)?
        .integration_run(owner, id, unix_time()?)
        .map_err(integration_error)
}

pub(crate) fn cancel_integration_run(
    state: &Path,
    owner: &str,
    id: Id,
) -> io::Result<Option<IntegrationRun>> {
    run_delivery(state)?
        .cancel_integration_run(owner, id, unix_time()?)
        .map_err(integration_error)
}

pub(crate) async fn send_integration_wake(
    state: &Path,
    id: Id,
    request: NewIntegrationRun<'_>,
) -> io::Result<String> {
    if request.text.len() > INTEGRATION_WAKE_LIMIT {
        return Err(invalid("integration wake text is too large"));
    }
    let mut body = id.to_vec();
    body.extend(encode_wake(request.target, request.lifetime, request.text)?);
    request_message(state, request.channel, request.peer, "-", b'T', &body).await
}

fn run_delivery(state: &Path) -> io::Result<DeliveryStore> {
    let identity = LocalIdentity::load_or_create(state)?;
    open_delivery(
        state,
        &StateDirectory::open(state)?,
        &identity.certificate(),
    )
}

fn integration_error(error: crate::delivery::Error) -> io::Error {
    match error {
        crate::delivery::Error::Conflict => invalid("idempotency key is already in use"),
        crate::delivery::Error::InvalidFrame => invalid("invalid integration run"),
        _ => io::Error::other(error),
    }
}

fn encode_wake(target: Id, lifetime_secs: u16, message: &str) -> io::Result<Vec<u8>> {
    if message.is_empty() || message.len() > WAKE_LIMIT || !(1..=300).contains(&lifetime_secs) {
        return Err(invalid("invalid wake text or lifetime"));
    }
    let mut body = Vec::with_capacity(34 + message.len());
    body.extend_from_slice(&target);
    body.extend_from_slice(&lifetime_secs.to_be_bytes());
    body.extend_from_slice(message.as_bytes());
    Ok(body)
}

pub async fn grant_wake(
    state: &Path,
    channel: Id,
    sender: Id,
    target: Id,
    generation: u64,
) -> io::Result<()> {
    StateDirectory::open(state)?;
    let mut request = Vec::with_capacity(105);
    request.push(b'G');
    request.extend_from_slice(&channel);
    request.extend_from_slice(&sender);
    request.extend_from_slice(&target);
    request.extend_from_slice(&generation.to_be_bytes());
    local_control::request(state, &request).await?;
    Ok(())
}

async fn request_message(
    state: &Path,
    channel: Id,
    recipient: Id,
    route: &str,
    command: u8,
    body: &[u8],
) -> io::Result<String> {
    let route = parse_route(route.as_bytes())?;
    let text = route.map_or("-".to_owned(), |address| address.to_string());
    let mut request = Vec::with_capacity(66 + text.len() + body.len());
    request.push(command);
    request.extend_from_slice(&channel);
    request.extend_from_slice(&recipient);
    request.push(text.len() as u8);
    request.extend_from_slice(text.as_bytes());
    request.extend_from_slice(body);
    local_control::request(state, &request).await
}

pub async fn stop(state: &Path) -> io::Result<()> {
    StateDirectory::open(state)?;
    local_control::request(state, b"X").await?;
    Ok(())
}

pub(crate) async fn mesh_running(state: &Path) -> io::Result<bool> {
    match local_control::request(state, b"P").await {
        Ok(_) => Ok(true),
        Err(error)
            if error.kind() == io::ErrorKind::Other
                && error.to_string() == "invalid mesh channel" =>
        {
            Ok(true)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub fn read(state: &Path, id: Id) -> io::Result<()> {
    for item in LocalInteraction::new(state).history_messages(id, 100)? {
        let device = hex::encode(item.sender.device);
        let sender = match item.integration {
            Some(actor) => format!("integration {} {device}", hex::encode(actor)),
            None => device,
        };
        match item.body {
            Body::Chat(text) => println!("{sender} {} {text:?}", item.received_at),
            Body::AgentReply(reply) => println!(
                "agent {sender} {} message={} reply-to={} context={} {} {:?}",
                hex::encode(reply.agent),
                hex::encode(item.message),
                hex::encode(reply.in_reply_to),
                hex::encode(reply.context_digest),
                item.received_at,
                reply.text,
            ),
            Body::Wake { session, text } => println!(
                "wake-history {sender} target={} message={} {} {text:?}",
                hex::encode(session),
                hex::encode(item.message),
                item.received_at,
            ),
            Body::CancelWake { wake } => println!("wake-cancel {sender} {}", hex::encode(wake)),
            Body::ReplyActivity { .. } => {}
        }
    }
    Ok(())
}

pub fn status(state: &Path, channel: Id, message: Id) -> io::Result<()> {
    let results = LocalInteraction::new(state).delivery_status(channel, message)?;
    if results.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "unknown outgoing message",
        ));
    }
    for result in results {
        let state = if result.acknowledged {
            "delivered"
        } else {
            "queued"
        };
        println!(
            "{} {state} attempts={}",
            hex::encode(result.recipient.device),
            result.attempts
        );
    }
    Ok(())
}

fn queue(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &mut DeliveryStore,
    can_resolve_route: bool,
    request: &[u8],
) -> io::Result<String> {
    let ([command], request) = request
        .split_first_chunk()
        .ok_or_else(|| invalid("invalid mesh command"))?;
    let (channel, rest) = request
        .split_first_chunk()
        .ok_or_else(|| invalid("invalid mesh channel"))?;
    let (peer, rest) = rest
        .split_first_chunk()
        .ok_or_else(|| invalid("invalid mesh peer"))?;
    if *command == b'G' {
        return enable_grant(state, identity, delivery, *channel, peer, rest);
    }

    let ([route_length], rest) = rest
        .split_first_chunk()
        .ok_or_else(|| invalid("invalid peer route"))?;
    let (route, body) = rest
        .split_at_checked(usize::from(*route_length))
        .ok_or_else(|| invalid("invalid peer route"))?;
    let route = parse_route(route)?;
    if matches!(*command, b'I' | b'P' | b'T') && route.is_some() {
        return Err(invalid("integration operations require a signed route"));
    }
    let post = matches!(*command, b'C' | b'P' | b'N' | b'R');
    if post && (*peer != [0; 32] || route.is_some()) {
        return Err(invalid(
            "channel posts use the current signed recipients and routes",
        ));
    }
    if !post && route.is_none() && !can_resolve_route {
        let peer = PeerTrust::open(state)?.pinned(peer)?;
        if cached_address(delivery, &peer)?.is_none() {
            return Err(invalid(
                "peer address, signed address hint, or relay is required",
            ));
        }
    }
    let address = Destination {
        channel: *channel,
        audience: (!post).then_some(*peer).into(),
        route,
        integration: None,
    };
    match command {
        b'N' => {
            let name = std::str::from_utf8(body).map_err(io::Error::other)?;
            let roster = Channel::load(state, identity, channel)?;
            let previous = delivery.channel_name(*channel).map_err(io::Error::other)?;
            let name = ChannelName::next(name, previous, unix_time()?)?;
            publish_channel_setting(
                state,
                identity,
                delivery,
                &roster,
                ChannelSetting::Name(name),
            )
        }
        b'R' => {
            let device: Id = body
                .try_into()
                .map_err(|_| invalid("invalid responder device"))?;
            let roster = Channel::load(state, identity, channel)?;
            if device != [0; 32]
                && (device == *identity.certificate().device_id() || !can_respond(&roster, &device))
            {
                return Err(invalid("Choose a responder with access to this channel."));
            }
            let previous = delivery
                .channel_responder(*channel)
                .map_err(io::Error::other)?;
            let responder = Responder::next(device, previous, unix_time()?)?;
            publish_channel_setting(
                state,
                identity,
                delivery,
                &roster,
                ChannelSetting::Responder(responder),
            )
        }
        b'S' | b'I' | b'C' | b'P' => {
            let (integration, body) = if matches!(*command, b'I' | b'P') {
                let ([length], body) = body
                    .split_first_chunk()
                    .ok_or_else(|| invalid("missing integration owner"))?;
                let (owner, body) = body
                    .split_at_checked(usize::from(*length))
                    .ok_or_else(|| invalid("invalid integration owner length"))?;
                let owner = std::str::from_utf8(owner).map_err(io::Error::other)?;
                if !valid_integration_owner(owner) {
                    return Err(invalid("invalid integration owner"));
                }
                let actor = integration_actor(identity.certificate().device_id(), owner);
                (Some(IntegrationSource::Chat(actor)), body)
            } else {
                (None, body)
            };
            let text = std::str::from_utf8(body).map_err(io::Error::other)?;
            let text_limit = if integration.is_some() {
                INTEGRATION_CHAT_LIMIT
            } else {
                CHAT_LIMIT
            };
            if text.is_empty() || text.len() > text_limit {
                return Err(invalid("invalid chat length"));
            }
            let mut addressed = None;
            if *command == b'C' {
                let roster = Channel::load(state, identity, channel)?;
                if text.starts_with(crate::task_threads::PREFIX) {
                    if let Some(message) = crate::task_threads::existing_plan(
                        delivery,
                        &roster,
                        identity.certificate().device_id(),
                        text,
                    )? {
                        return Ok(format!("queued {}", hex::encode(message)));
                    }
                } else if crate::attachments::chunk(text).is_none()
                    && !crate::attachments::is_notice(text)
                    && !text.starts_with(crate::agent_catalog::PREFIX)
                    && let Some(device) = delivery
                        .responder_for_post(*channel, roster.epoch(), text)
                        .map_err(io::Error::other)?
                {
                    let routed = channel_routing::addressed(device, text);
                    if routed.len() > CHAT_LIMIT {
                        return Err(invalid("Addressed channel message is too long."));
                    }
                    addressed = Some(routed);
                }
            }
            queue_frame(
                state,
                identity,
                delivery,
                Destination {
                    integration,
                    ..address
                },
                Body::Chat(addressed.as_deref().unwrap_or(text)),
                0,
                None,
            )
        }
        b'W' | b'T' => {
            let (integration, body) = if *command == b'T' {
                let (id, body) = body
                    .split_first_chunk::<32>()
                    .ok_or_else(|| invalid("invalid integration run"))?;
                (Some(*id), body)
            } else {
                (None, body)
            };
            let (target, rest) = body
                .split_first_chunk()
                .ok_or_else(|| invalid("invalid wake target"))?;
            let (lifetime, bytes) = rest
                .split_first_chunk()
                .ok_or_else(|| invalid("invalid wake lifetime"))?;
            let lifetime = u16::from_be_bytes(*lifetime);
            let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
            let text_limit = if integration.is_some() {
                INTEGRATION_WAKE_LIMIT
            } else {
                WAKE_LIMIT
            };
            if text.is_empty() || text.len() > text_limit || !(1..=300).contains(&lifetime) {
                return Err(invalid("invalid wake text or lifetime"));
            }
            let address = Destination {
                integration: integration.map(|id| {
                    IntegrationSource::Wake(IntegrationDispatch {
                        id,
                        fingerprint: run_fingerprint(*channel, *peer, *target, lifetime, text),
                    })
                }),
                ..address
            };
            queue_frame(
                state,
                identity,
                delivery,
                address,
                Body::Wake {
                    session: *target,
                    text,
                },
                lifetime,
                None,
            )
        }
        b'K' => {
            let wake = body
                .try_into()
                .map_err(|_| invalid("invalid wake cancellation"))?;
            queue_frame(
                state,
                identity,
                delivery,
                address,
                Body::CancelWake { wake },
                0,
                None,
            )
        }
        _ => Err(invalid("invalid mesh command")),
    }
}

fn enable_grant(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &mut DeliveryStore,
    channel: Id,
    peer: &Id,
    bytes: &[u8],
) -> io::Result<String> {
    let (target, generation) = bytes
        .split_first_chunk()
        .ok_or_else(|| invalid("invalid wake grant target"))?;
    let generation = u64::from_be_bytes(
        generation
            .try_into()
            .map_err(|_| invalid("invalid wake grant generation"))?,
    );
    let roster = Channel::load(state, identity, &channel)?;
    let sender = channel_peer(
        &roster,
        &identity.certificate(),
        peer,
        ChannelPermission::Wake,
    )?;
    delivery
        .set_epoch(channel, roster.epoch())
        .map_err(io::Error::other)?;
    delivery
        .establish_wake_time(unix_time()?)
        .map_err(io::Error::other)?;
    delivery
        .enable_network_wake_target(channel, device_for(state, sender)?, *target, generation)
        .map_err(io::Error::other)?;
    Ok("granted".to_owned())
}

enum Audience<'a> {
    Channel,
    Direct(Id),
    Selected(&'a [Id]),
}

impl From<Option<Id>> for Audience<'_> {
    fn from(peer: Option<Id>) -> Self {
        peer.map_or(Self::Channel, Self::Direct)
    }
}

struct Destination<'a> {
    channel: Id,
    audience: Audience<'a>,
    route: Option<SocketAddr>,
    integration: Option<IntegrationSource>,
}

pub(crate) fn create_member_channel(
    state: &Path,
    identity: &LocalIdentity,
    source: Id,
    name: &str,
    nonce: [u8; 16],
    peers: &[Id],
) -> io::Result<Channel> {
    let roster = Channel::load(state, identity, &source)?;
    let channel = member::create(state, identity, &roster, name, nonce, peers)?;
    let directory = StateDirectory::open(state)?;
    let _lock = directory.lock("member-channel-create.lock")?;
    if state.join(member::filename(channel.id())).try_exists()? {
        return Channel::load(state, identity, channel.id());
    }
    let mut delivery = open_delivery(state, &directory, &identity.certificate())?;
    queue_frame(
        state,
        identity,
        &mut delivery,
        Destination {
            channel: source,
            audience: Audience::Selected(peers),
            route: None,
            integration: None,
        },
        Body::Chat(&member::invitation(&channel)),
        0,
        None,
    )?;
    member::persist(state, &channel)?;
    Ok(channel)
}

pub(crate) fn can_respond(channel: &Channel, device: &Id) -> bool {
    channel.allows(device, ChannelPermission::Send)
        && channel.allows(device, ChannelPermission::Receive)
}

enum ChannelSetting {
    Name(ChannelName),
    Responder(Responder),
}

fn publish_channel_setting(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &mut DeliveryStore,
    channel: &Channel,
    setting: ChannelSetting,
) -> io::Result<String> {
    let local = identity.certificate();
    if !channel.allows(local.device_id(), ChannelPermission::Send) {
        return Err(forbidden("local device cannot update this channel"));
    }
    if !channel.members().iter().any(|member| {
        member.device_id() != local.device_id()
            && channel.allows(member.device_id(), ChannelPermission::Receive)
    }) {
        match &setting {
            ChannelSetting::Name(name) => {
                delivery.record_channel_name(*channel.id(), channel.epoch(), name)
            }
            ChannelSetting::Responder(responder) => {
                delivery.save_channel_responder(*channel.id(), channel.epoch(), responder)
            }
        }
        .map_err(io::Error::other)?;
        return Ok("saved".to_owned());
    }
    let encoded = match &setting {
        ChannelSetting::Name(name) => name.encode(),
        ChannelSetting::Responder(responder) => responder.encode(),
    };
    queue_frame(
        state,
        identity,
        delivery,
        Destination {
            channel: *channel.id(),
            audience: Audience::Channel,
            route: None,
            integration: None,
        },
        Body::Chat(&encoded),
        0,
        None,
    )
}

fn sync_channel_settings(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &mut DeliveryStore,
) -> io::Result<()> {
    let local = identity.certificate();
    let names = delivery.named_channels().map_err(io::Error::other)?;
    let responders = delivery
        .channel_responder_updates()
        .map_err(io::Error::other)?;
    for (id, epoch, setting) in names
        .into_iter()
        .map(|(id, epoch, name)| (id, epoch, ChannelSetting::Name(name)))
        .chain(
            responders
                .into_iter()
                .map(|(id, epoch, responder)| (id, epoch, ChannelSetting::Responder(responder))),
        )
    {
        let channel = match Channel::load(state, identity, &id) {
            Ok(channel) => channel,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::PermissionDenied
                        | io::ErrorKind::InvalidData
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        if channel.epoch() > epoch && channel.allows(local.device_id(), ChannelPermission::Send) {
            publish_channel_setting(state, identity, delivery, &channel, setting)?;
        }
    }
    Ok(())
}

pub(crate) fn queue_task_event(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &mut DeliveryStore,
    channel: Id,
    text: &str,
) -> io::Result<String> {
    queue_frame(
        state,
        identity,
        delivery,
        Destination {
            channel,
            audience: Audience::Channel,
            route: None,
            integration: None,
        },
        Body::Chat(text),
        0,
        None,
    )
}

enum IntegrationSource {
    Chat(Id),
    Wake(IntegrationDispatch),
}

enum ReplyDispatch<'a> {
    Wake(ApprovedAgentReply<&'a str>),
    Conversation(i64),
}

pub(crate) fn integration_actor(gateway: &Id, owner: &str) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"howl/integration-actor/v1\0");
    hash.update(gateway);
    hash.update(owner.as_bytes());
    hash.finalize().into()
}

pub fn queue_agent_reply(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &mut DeliveryStore,
    channel: Id,
    recipient: Id,
    route: &str,
    approved: ApprovedAgentReply<&str>,
) -> io::Result<String> {
    queue_frame(
        state,
        identity,
        delivery,
        Destination {
            channel,
            audience: Audience::Direct(recipient),
            route: parse_route(route.as_bytes())?,
            integration: None,
        },
        Body::AgentReply(approved.reply),
        0,
        Some(ReplyDispatch::Wake(approved)),
    )
}

pub(crate) fn queue_ongoing_reply(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &mut DeliveryStore,
    thread: crate::delivery::OngoingThread,
    route: &str,
    publication: &crate::delivery::OngoingPublication,
) -> io::Result<String> {
    let role = howl_envelope::AgentRole::default();
    let agent = role.agent_id(identity.certificate().device_id());
    queue_frame(
        state,
        identity,
        delivery,
        Destination {
            channel: thread.channel,
            audience: (!publication.in_channel)
                .then_some(thread.peer.device)
                .into(),
            route: if publication.in_channel {
                None
            } else {
                parse_route(route.as_bytes())?
            },
            integration: None,
        },
        Body::AgentReply(howl_envelope::AgentReply {
            agent,
            role,
            in_reply_to: publication.source,
            context_digest: Sha256::digest([thread.scope, publication.source].as_flattened())
                .into(),
            text: &publication.result,
        }),
        0,
        Some(ReplyDispatch::Conversation(publication.id)),
    )
}

pub(crate) fn queue_reply_activity(
    state: &Path,
    identity: &LocalIdentity,
    channel: Id,
    recipient: Id,
    route: &str,
    in_reply_to: Id,
) -> io::Result<()> {
    let local = identity.certificate();
    let mut delivery = open_delivery(state, &StateDirectory::open(state)?, &local)?;
    queue_frame(
        state,
        identity,
        &mut delivery,
        Destination {
            channel,
            audience: Audience::Direct(recipient),
            route: parse_route(route.as_bytes())?,
            integration: None,
        },
        Body::ReplyActivity { in_reply_to },
        howl_envelope::REPLY_ACTIVITY_TTL as u16,
        None,
    )?;
    Ok(())
}

fn queue_frame(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &mut DeliveryStore,
    destination: Destination<'_>,
    body: Body<&str>,
    lifetime: u16,
    approved: Option<ReplyDispatch<'_>>,
) -> io::Result<String> {
    let Destination {
        channel,
        audience,
        route,
        integration,
    } = destination;
    let roster = Channel::load(state, identity, &channel)?;
    let local = identity.certificate();
    let permission = match &body {
        Body::Wake { .. } | Body::CancelWake { .. } => ChannelPermission::Wake,
        Body::Chat(_) | Body::AgentReply(_) | Body::ReplyActivity { .. } => ChannelPermission::Send,
    };
    if !roster.allows(local.device_id(), permission) {
        return Err(forbidden(
            "local device lacks the required signed channel permission",
        ));
    }
    let direct = matches!(audience, Audience::Direct(_));
    let selected = matches!(audience, Audience::Selected(_));
    let peers = match audience {
        Audience::Direct(peer) => vec![channel_peer(
            &roster,
            &local,
            &peer,
            ChannelPermission::Receive,
        )?],
        Audience::Selected(peers) => peers
            .iter()
            .map(|peer| channel_peer(&roster, &local, peer, ChannelPermission::Receive))
            .collect::<io::Result<Vec<_>>>()?,
        Audience::Channel => roster
            .members()
            .iter()
            .filter(|peer| {
                peer.device_id() != local.device_id()
                    && roster.allows(peer.device_id(), ChannelPermission::Receive)
            })
            .collect(),
    };
    if peers.is_empty() {
        return Err(forbidden("channel has no other signed recipients"));
    }
    let integration = match integration {
        None => None,
        Some(IntegrationSource::Chat(actor)) => Some(IntegrationDelivery {
            actor,
            dispatch: None,
        }),
        Some(IntegrationSource::Wake(dispatch)) => {
            let (owner, message) = delivery
                .integration_dispatch(dispatch, unix_time()?)
                .map_err(integration_error)?;
            if let Some(message) = message {
                return Ok(format!("queued {}", hex::encode(message)));
            }
            Some(IntegrationDelivery {
                actor: integration_actor(local.device_id(), &owner),
                dispatch: Some(dispatch),
            })
        }
    };
    let stream = local_stream(state, channel, &local)?;
    delivery
        .set_epoch(channel, roster.epoch())
        .map_err(io::Error::other)?;
    let sequence = delivery
        .reserve_sequence(stream)
        .map_err(io::Error::other)?;
    let now = unix_time()?;
    let expires_at = if lifetime == 0 {
        0
    } else {
        now.checked_add(u64::from(lifetime))
            .ok_or_else(|| invalid("invalid wake deadline"))?
    };
    let key_seed = zeroize::Zeroizing::new(identity.signing_key().to_bytes());
    let signer = howl_envelope::SigningKey::from_bytes(&key_seed);
    if matches!(&body, Body::AgentReply(_)) != approved.is_some() {
        return Err(invalid("invalid reply approval"));
    }
    let routing = Routing {
        channel,
        sender: address(stream.sender),
        epoch: roster.epoch(),
        sequence,
        created_at: now,
        expires_at,
    };
    let devices = peers
        .iter()
        .map(|peer| device_for(state, peer))
        .collect::<io::Result<Vec<_>>>()?;
    let recipients = devices
        .iter()
        .copied()
        .zip(peers)
        .map(|(device, peer)| recipient(device, peer))
        .collect::<Vec<_>>();
    let sealed = match integration {
        Some(attribution) => howl_envelope::seal_integration(
            routing,
            body.clone(),
            &signer,
            &recipients,
            attribution.actor,
        ),
        None if matches!(&body, Body::Chat(text) if crate::attachments::chunk(text).is_some()) => {
            let Body::Chat(text) = &body else {
                unreachable!()
            };
            howl_envelope::seal_file_chunk(routing, text, &signer, &recipients, !direct)
        }
        None if selected || (!direct && recipients.len() == 1) => {
            howl_envelope::seal_channel(routing, body.clone(), &signer, &recipients)
        }
        None => howl_envelope::seal(routing, body.clone(), &signer, &recipients),
    }
    .map_err(io::Error::other)?;
    let metadata = howl_envelope::inspect_unverified(&sealed).map_err(io::Error::other)?;
    let outbound = frame(metadata);
    if let Some(attribution) = integration {
        let message = delivery
            .enqueue_integration(outbound, &sealed, &devices, body, now, attribution)
            .map_err(integration_error)?;
        return Ok(format!("queued {}", hex::encode(message)));
    }
    let route = direct.then(|| route.map_or("-".to_owned(), |address| address.to_string()));
    let target = devices[0];
    let message = match (approved, route.as_deref()) {
        (Some(ReplyDispatch::Wake(approved)), Some(route)) => delivery
            .enqueue_agent_reply(outbound, &sealed, target, route, unix_time, approved)
            .map(|()| metadata.message_id),
        (Some(ReplyDispatch::Conversation(turn)), route) => {
            let Body::AgentReply(reply) = body else {
                return Err(invalid("invalid conversation reply"));
            };
            delivery.enqueue_ongoing_reply(outbound, &sealed, &devices, route, turn, reply)
        }
        (None, Some(route)) => {
            let visible = (!matches!(&body, Body::CancelWake { .. } | Body::ReplyActivity { .. }))
                .then_some(body);
            delivery
                .enqueue_routed_message(outbound, &sealed, target, route, now, visible)
                .map(|()| metadata.message_id)
        }
        (None, None) => delivery
            .enqueue_channel_message(outbound, &sealed, &devices, body, now)
            .map(|()| metadata.message_id),
        (Some(ReplyDispatch::Wake(_)), None) => {
            return Err(invalid("wake replies require a direct recipient"));
        }
    }
    .map_err(io::Error::other)?;
    Ok(format!("queued {}", hex::encode(message)))
}

fn channel_peer<'a>(
    roster: &'a Channel,
    local: &PeerCertificate,
    id: &Id,
    permission: ChannelPermission,
) -> io::Result<&'a PeerCertificate> {
    roster
        .members()
        .iter()
        .find(|member| member.device_id() == id)
        .filter(|member| member.device_id() != local.device_id() && roster.allows(id, permission))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer is outside the channel or is the local device",
            )
        })
}

fn target_address(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &DeliveryStore,
    transport: &Transport,
    relay: Option<&RelayUrl>,
    attempt: &crate::delivery::Attempt,
) -> io::Result<EndpointAddr> {
    check_outbound(state, identity, attempt)?;
    let peer = PeerTrust::open(state)?.pinned(&attempt.recipient.device)?;
    if device_for(state, &peer)? != attempt.recipient {
        return Err(invalid(
            "stored peer route does not match the pinned device",
        ));
    }
    let explicit = parse_route(attempt.route.as_deref().unwrap_or("-").as_bytes())?;
    let mut destination = EndpointAddr::new(peer.endpoint());
    if let Some(address) = explicit {
        destination = destination.with_ip_addr(address);
    } else if let Some(signed) = delivery
        .peer_routes(peer.device_id())
        .map_err(io::Error::other)?
        && let Some(routes) = discovery::read_routes(&signed, &peer, discovery::now()?)?
    {
        destination =
            destination.with_addrs(routes.addresses.into_iter().map(iroh::TransportAddr::Ip));
        if let Some(url) = routes.relay.filter(|url| transport.allows_relay(url)) {
            destination = destination.with_relay_url(url);
        }
    }
    if destination.is_empty() {
        match cached_address(delivery, &peer) {
            Ok(Some(address)) => destination = destination.with_ip_addr(address),
            Ok(None) => {}
            Err(_) if relay.is_some() => {}
            Err(error) => return Err(error),
        }
    }
    if let Some(url) = relay {
        destination = destination.with_relay_url(url.clone());
    }
    if destination.is_empty() {
        return Err(invalid(
            "peer address, signed address hint, or relay is required",
        ));
    }
    Ok(destination)
}

fn check_outbound(
    state: &Path,
    identity: &LocalIdentity,
    attempt: &crate::delivery::Attempt,
) -> io::Result<()> {
    let metadata = howl_envelope::inspect_unverified(&attempt.frame).map_err(io::Error::other)?;
    let roster = Channel::load(state, identity, &metadata.routing.channel)?;
    let permission = if metadata.intent.requires_wake_permission() {
        ChannelPermission::Wake
    } else {
        ChannelPermission::Send
    };
    if roster.epoch() != metadata.routing.epoch
        || !roster.allows(identity.certificate().device_id(), permission)
        || !roster.allows(&attempt.recipient.device, ChannelPermission::Receive)
    {
        return Err(forbidden(
            "outbox frame no longer has current signed channel authority",
        ));
    }
    Ok(())
}

fn cached_address(
    delivery: &DeliveryStore,
    peer: &PeerCertificate,
) -> io::Result<Option<SocketAddr>> {
    match delivery
        .peer_hint(peer.device_id())
        .map_err(io::Error::other)?
    {
        Some(hint) => hint.address(peer, discovery::now()?),
        None => Ok(None),
    }
}

fn accept(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &mut DeliveryStore,
    incoming: &ReceivedFrame,
    accepts_wakes: bool,
) -> io::Result<Option<Acknowledgment>> {
    let bytes = &incoming.bytes;
    let peer = &incoming.peer;
    if bytes.first() == Some(&ACK_TAG) {
        let bytes: [u8; ACK_LENGTH] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| invalid("invalid delivery acknowledgment length"))?;
        let ack = Acknowledgment::from_bytes(bytes);
        let key = VerifyingKey::from_bytes(&peer.signing_public()).map_err(io::Error::other)?;
        delivery
            .apply_ack(&ack, device_for(state, peer)?, &key)
            .map_err(io::Error::other)?;
        return Ok(None);
    }

    let unverified = howl_envelope::inspect_unverified(bytes).map_err(io::Error::other)?;
    if !accepts_wakes && unverified.intent.is_wake() {
        return Err(forbidden("client-only device cannot receive wakes"));
    }
    let receipt = accept_envelope(
        state,
        identity,
        delivery,
        bytes,
        unverified,
        EnvelopeSource::Peer(peer),
    )?;
    Ok(Some(receipt.acknowledgment))
}

pub(crate) enum EnvelopeSource<'a> {
    Peer(&'a PeerCertificate),
    Mailbox,
}

pub(crate) fn accept_envelope(
    state: &Path,
    identity: &LocalIdentity,
    delivery: &mut DeliveryStore,
    bytes: &[u8],
    unverified: Metadata,
    source: EnvelopeSource<'_>,
) -> io::Result<Receipt> {
    let local = identity.certificate();
    let peer_pin;
    let peer = match source {
        EnvelopeSource::Peer(peer) => peer,
        EnvelopeSource::Mailbox => {
            if unverified.routing.sender.device == *local.device_id() {
                return Err(invalid("mailbox envelope claims the local sender"));
            }
            peer_pin = PeerTrust::open(state)?.pinned(&unverified.routing.sender.device)?;
            &peer_pin
        }
    };
    let mailbox = matches!(source, EnvelopeSource::Mailbox);
    if mailbox && unverified.intent == howl_envelope::Intent::ReplyActivity {
        return Err(invalid("reply activity is live only"));
    }
    if mailbox && unverified.intent.is_file_chunk() {
        return Err(invalid("file chunks use mesh delivery"));
    }
    let roster = Channel::load(state, identity, &unverified.routing.channel)?;
    let wake = unverified.intent.is_wake();
    let permission = if unverified.intent.requires_wake_permission() {
        ChannelPermission::Wake
    } else {
        ChannelPermission::Send
    };
    if !roster.allows(peer.device_id(), permission) {
        return Err(forbidden(
            "sender lacks the required signed channel permission",
        ));
    }
    if !roster.allows(local.device_id(), ChannelPermission::Receive) {
        return Err(forbidden(
            "local device lacks the signed channel receive permission",
        ));
    }
    let account = Profile::account(state)?;
    let allowed = roster
        .members()
        .iter()
        .filter(|member| roster.allows(member.device_id(), ChannelPermission::Receive))
        .map(|member| recipient(device_with_account(member, account), member))
        .collect::<Vec<_>>();
    let key = zeroize::Zeroizing::new(identity.encryption_key().to_bytes());
    let secret = RecipientSecret::from_bytes(address(device_with_account(&local, account)), &key)
        .map_err(io::Error::other)?;
    let now = unix_time()?;
    if wake && !mailbox {
        delivery.observe_wake_time(now).map_err(io::Error::other)?;
        if !delivery
            .wake_sender_authorized(*roster.id(), device_with_account(peer, account))
            .map_err(io::Error::other)?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "sender has no wake grant",
            ));
        }
    }
    let policy = ReceivePolicy {
        channel: *roster.id(),
        epoch: roster.epoch(),
        now,
        sender: AuthorizedSender {
            address: address(device_with_account(peer, account)),
            signing_key: peer.signing_public(),
            chat: true,
            wake: unverified.intent.requires_wake_permission(),
        },
        authorized_recipients: &allowed,
    };
    let opened = if mailbox {
        howl_envelope::open_history(bytes, &policy, &secret)
    } else {
        howl_envelope::open(bytes, &policy, &secret)
    }
    .map_err(io::Error::other)?;
    let invitation = if let Body::Chat(text) = &opened.body
        && opened.integration.is_none()
        && member::is_invitation(text)
    {
        if opened.metadata.intent != howl_envelope::Intent::ChannelChat {
            return Err(forbidden(
                "channel invitations require encrypted channel delivery",
            ));
        }
        Some(member::receive(
            state,
            identity,
            roster.id(),
            peer.device_id(),
            text,
        )?)
    } else {
        None
    };
    delivery
        .set_epoch(*roster.id(), roster.epoch())
        .map_err(io::Error::other)?;
    let metadata = frame(opened.metadata);
    let payload = match &opened.body {
        Body::Chat(text) if opened.metadata.intent.is_file_chunk() => Payload::FileChunk(text),
        Body::Chat(text) => Payload::Chat(text),
        Body::Wake { session, text } => Payload::Wake {
            target: *session,
            text,
        },
        Body::CancelWake { wake } => Payload::CancelWake { wake: *wake },
        Body::ReplyActivity { in_reply_to } => Payload::ReplyActivity {
            in_reply_to: *in_reply_to,
        },
        Body::AgentReply(reply) => Payload::AgentReply(AgentReply {
            agent: reply.agent,
            role: reply.role,
            in_reply_to: reply.in_reply_to,
            context_digest: reply.context_digest,
            text: &reply.text,
        }),
    };
    let time = if mailbox {
        AdmissionTime::MailboxHistory(now)
    } else if wake {
        AdmissionTime::NetworkWake(&unix_time)
    } else {
        AdmissionTime::Known(now)
    };
    let receipt = delivery
        .accept_payload(
            metadata,
            bytes,
            payload,
            time,
            opened.integration,
            identity.signing_key(),
        )
        .map_err(io::Error::other)?;
    if let Some(channel) = invitation {
        member::persist(state, &channel)?;
    }
    Ok(receipt)
}

pub(crate) fn history_delivery(
    state: &Path,
    identity: &LocalIdentity,
    channel: Id,
) -> io::Result<(DeliveryStore, Stream)> {
    let local = identity.certificate();
    let directory = StateDirectory::open(state)?;
    if Channel::history_is_enrolled(state, identity, &channel)? {
        let delivery = open_delivery(state, &directory, &local)?;
        return Ok((delivery, local_stream(state, channel, &local)?));
    }
    let key = directory.key(DELIVERY_KEY)?;
    let device = device_with_account(&local, None);
    let delivery =
        DeliveryStore::open(&state.join(DELIVERY_DB), &key, device).map_err(io::Error::other)?;
    Ok((delivery, stream_from_device(channel, &local, device)))
}

pub(crate) fn open_delivery(
    state: &Path,
    directory: &StateDirectory,
    local: &PeerCertificate,
) -> io::Result<DeliveryStore> {
    let account = Profile::account(state)?;
    let key = directory.key(DELIVERY_KEY)?;
    let database = if account.is_some() {
        "delivery-enrolled.db"
    } else {
        DELIVERY_DB
    };
    DeliveryStore::open(
        &state.join(database),
        &key,
        device_with_account(local, account),
    )
    .map_err(io::Error::other)
}

fn address(device: Device) -> DeviceAddress {
    DeviceAddress {
        account: device.account,
        device: device.device,
    }
}

pub(crate) fn device_for(state: &Path, cert: &PeerCertificate) -> io::Result<Device> {
    Ok(device_with_account(cert, Profile::account(state)?))
}

fn device_with_account(cert: &PeerCertificate, account: Option<Id>) -> Device {
    Device {
        account: account.unwrap_or_else(|| cert.manual_account_id()),
        device: *cert.device_id(),
    }
}

fn recipient(device: Device, cert: &PeerCertificate) -> Recipient {
    Recipient {
        address: address(device),
        encryption_key: cert.encryption_public(),
    }
}

pub(crate) fn local_stream(
    state: &Path,
    channel: Id,
    certificate: &PeerCertificate,
) -> io::Result<Stream> {
    Ok(stream_from_device(
        channel,
        certificate,
        device_for(state, certificate)?,
    ))
}

fn stream_from_device(channel: Id, certificate: &PeerCertificate, device: Device) -> Stream {
    let mut hash = Sha256::new();
    hash.update(b"howl/key/v1/device-signing\0");
    hash.update(certificate.signing_public());
    Stream {
        channel,
        sender: device,
        signing_key: hash.finalize().into(),
    }
}

fn frame(metadata: Metadata) -> Frame {
    let routing = metadata.routing;
    Frame {
        stream: Stream {
            channel: routing.channel,
            sender: Device {
                account: routing.sender.account,
                device: routing.sender.device,
            },
            signing_key: metadata.signing_key_id,
        },
        message: metadata.message_id,
        sequence: routing.sequence,
        epoch: routing.epoch,
        created_at: routing.created_at,
        expires_at: routing.expires_at,
    }
}

pub(crate) fn parse_route(route: &[u8]) -> io::Result<Option<SocketAddr>> {
    if route == b"-" {
        return Ok(None);
    }
    let value = std::str::from_utf8(route).map_err(io::Error::other)?;
    value
        .parse::<SocketAddr>()
        .map(Some)
        .map_err(io::Error::other)
}

fn parse_relay(value: &str) -> io::Result<RelayUrl> {
    value.parse().map_err(io::Error::other)
}

pub(crate) fn unix_time() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(io::Error::other)
}

fn forbidden(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod integration_tests {
    use howl_envelope::{AgentRole, Intent};

    use super::*;

    #[test]
    fn shared_agent_catalog_only_applies_to_approved_matching_sessions() {
        use crate::agent_catalog::{PREFIX, approve, resolve, show};
        use serde_json::{Value, json};

        let root = tempfile::tempdir().unwrap();
        let publisher = root.path().join("publisher");
        let host = root.path().join("host");
        let publisher_identity = LocalIdentity::load_or_create(&publisher).unwrap();
        let host_identity = LocalIdentity::load_or_create(&host).unwrap();
        let publisher_certificate = publisher_identity.certificate();
        let host_certificate = host_identity.certificate();
        let publisher_id = *publisher_certificate.device_id();
        let host_id = *host_certificate.device_id();
        PeerTrust::open(&publisher)
            .unwrap()
            .pin(&host_certificate, &host_certificate.fingerprint())
            .unwrap();
        PeerTrust::open(&host)
            .unwrap()
            .pin(&publisher_certificate, &publisher_certificate.fingerprint())
            .unwrap();
        let channel = Channel::create(&publisher, &publisher_identity, &[host_id]).unwrap();
        let channel_id = *channel.id();
        Channel::join(&host, &host_identity, channel.manifest()).unwrap();
        let mut sender = run_delivery(&publisher).unwrap();
        let mut receiver = run_delivery(&host).unwrap();
        let mut deliver = |contents: Value, audience: Option<Id>| {
            let content = format!("{PREFIX}{contents}");
            queue_frame(
                &publisher,
                &publisher_identity,
                &mut sender,
                Destination {
                    channel: channel_id,
                    audience: audience.into(),
                    route: None,
                    integration: None,
                },
                Body::Chat(&content),
                0,
                None,
            )
            .unwrap();
            let now = unix_time().unwrap();
            for frame in sender.claim_due(Some(channel_id), now, 10).unwrap() {
                let metadata = howl_envelope::inspect_unverified(&frame.frame).unwrap();
                accept_envelope(
                    &host,
                    &host_identity,
                    &mut receiver,
                    &frame.frame,
                    metadata,
                    EnvelopeSource::Peer(&publisher_certificate),
                )
                .unwrap();
            }
        };
        let local_binding = br#"{"kind":"http","url":"http://127.0.0.1:1234/mcp"}"#;
        let confined = json!({"entries":[
            {"name":"incident-tools","kind":"mcp","agents":[hex::encode(host_id)],"channels":[hex::encode(channel_id)]},
            {"name":"review-checklist","kind":"skill","channels":[hex::encode(channel_id)]}
        ]});
        deliver(confined, None);
        let published = show(&host, channel_id, publisher_id).unwrap();
        let digest = |index: usize| {
            crate::task_threads::id(published["entries"][index]["digest"].as_str().unwrap())
                .unwrap()
        };
        assert!(
            resolve(&host, host_id, channel_id)
                .unwrap()
                .servers
                .is_empty()
        );
        approve(
            &host,
            channel_id,
            publisher_id,
            "incident-tools",
            digest(0),
            local_binding,
        )
        .unwrap();
        let skill = root.path().join("SKILL.md");
        std::fs::write(&skill, "Check for one queued job after a retry.").unwrap();
        approve(
            &host,
            channel_id,
            publisher_id,
            "review-checklist",
            digest(1),
            &serde_json::to_vec(&json!({"kind":"skill","file":skill})).unwrap(),
        )
        .unwrap();
        assert!(
            resolve(&host, host_id, channel_id)
                .unwrap()
                .skills
                .contains("one queued job")
        );
        assert!(resolve(&host, host_id, [77; 32]).unwrap().skills.is_empty());
        assert_eq!(
            resolve(&host, host_id, channel_id).unwrap().servers.len(),
            1
        );
        assert!(
            resolve(&host, host_id, [77; 32])
                .unwrap()
                .servers
                .is_empty()
        );
        assert!(
            resolve(&host, [77; 32], channel_id)
                .unwrap()
                .servers
                .is_empty()
        );
        let broad = json!({"entries":[{"name":"incident-tools","kind":"mcp"}]});
        deliver(broad.clone(), Some(host_id));
        assert_eq!(
            resolve(&host, host_id, channel_id).unwrap().servers.len(),
            1
        );
        deliver(broad, None);
        assert!(
            approve(
                &host,
                channel_id,
                publisher_id,
                "incident-tools",
                digest(0),
                local_binding
            )
            .is_err()
        );
        assert!(
            resolve(&host, host_id, channel_id)
                .unwrap()
                .servers
                .is_empty()
        );
        assert_eq!(
            show(&host, channel_id, host_id).unwrap()["entries"],
            json!([])
        );
        assert!(
            receiver
                .channel_events(channel_id, 0, 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_channel_turn_replies_in_the_channel_without_using_direct_history() {
        let root = tempfile::tempdir().unwrap();
        let client = root.path().join("client");
        let agent = root.path().join("agent");
        let human = LocalIdentity::load_or_create(&client).unwrap();
        let responder = LocalIdentity::load_or_create(&agent).unwrap();
        let human_cert = human.certificate();
        let agent_cert = responder.certificate();
        PeerTrust::open(&client)
            .unwrap()
            .pin(&agent_cert, &agent_cert.fingerprint())
            .unwrap();
        PeerTrust::open(&agent)
            .unwrap()
            .pin(&human_cert, &human_cert.fingerprint())
            .unwrap();
        let channel = Channel::create(&client, &human, &[*agent_cert.device_id()]).unwrap();
        Channel::join(&agent, &responder, channel.manifest()).unwrap();
        let thread = crate::delivery::OngoingThread {
            scope: [11; 32],
            channel: *channel.id(),
            peer: device_for(&agent, &human_cert).unwrap(),
            epoch: channel.epoch(),
            origin: None,
        };
        let public = crate::delivery::OngoingThread {
            scope: [12; 32],
            ..thread
        };
        let mut sender = run_delivery(&client).unwrap();
        let mut worker = run_delivery(&agent).unwrap();
        worker.prepare_thread(thread, false).unwrap();
        worker.prepare_thread(public, false).unwrap();
        for (peer, text) in [
            (Some(*agent_cert.device_id()), "private question"),
            (None, "a plain channel post"),
            (None, ":ask @other a different agent"),
            (None, ":ask @codex a channel question"),
        ] {
            queue_frame(
                &client,
                &human,
                &mut sender,
                Destination {
                    channel: thread.channel,
                    audience: peer.into(),
                    route: None,
                    integration: None,
                },
                Body::Chat(text),
                0,
                None,
            )
            .unwrap();
        }
        for frame in sender
            .claim_due(Some(thread.channel), unix_time().unwrap(), 10)
            .unwrap()
        {
            let metadata = howl_envelope::inspect_unverified(&frame.frame).unwrap();
            accept_envelope(
                &agent,
                &responder,
                &mut worker,
                &frame.frame,
                metadata,
                EnvelopeSource::Peer(&human_cert),
            )
            .unwrap();
        }
        let private = worker
            .next_ongoing(thread, &[], None, unix_time().unwrap() as i64)
            .unwrap()
            .unwrap();
        assert_eq!(private.text, "private question");
        worker
            .finish_ongoing(private.id, "private answer", true)
            .unwrap();
        let mut wrong_audience = worker.pending_ongoing(thread.scope).unwrap().unwrap();
        wrong_audience.in_channel = true;
        assert!(
            queue_ongoing_reply(
                &agent,
                &responder,
                &mut worker,
                thread,
                "-",
                &wrong_audience
            )
            .is_err()
        );

        let rules = crate::delivery::ChannelReplies {
            mention: "codex".into(),
        };
        let ask = worker
            .next_channel_turn(public, &rules, None, (public.channel, public.epoch), 1)
            .unwrap()
            .unwrap();
        assert_eq!(ask.text, "a channel question");
        assert!(ask.source == crate::delivery::OngoingSource::ChannelMessage);
        assert!(
            worker
                .ongoing_history(public.scope, ask.id, None)
                .unwrap()
                .is_empty()
        );
        assert!(
            worker
                .next_channel_turn(public, &rules, None, (public.channel, public.epoch), 1)
                .unwrap()
                .is_none()
        );
        worker
            .finish_ongoing(ask.id, "public answer", true)
            .unwrap();
        let reply = worker.pending_ongoing(public.scope).unwrap().unwrap();
        assert!(reply.in_channel);
        queue_ongoing_reply(&agent, &responder, &mut worker, public, "-", &reply).unwrap();
        let frame = worker
            .claim_due(Some(thread.channel), unix_time().unwrap(), 4)
            .unwrap()
            .pop()
            .unwrap();
        let metadata = howl_envelope::inspect_unverified(&frame.frame).unwrap();
        assert_eq!(metadata.intent, Intent::ChannelReply);
        accept_envelope(
            &client,
            &human,
            &mut sender,
            &frame.frame,
            metadata,
            EnvelopeSource::Peer(&agent_cert),
        )
        .unwrap();
        let events = sender.channel_events(thread.channel, 0, 12).unwrap();
        assert_eq!(events.last().unwrap().recipient, None);
        assert!(
            matches!(&events.last().unwrap().message.body, Body::AgentReply(reply) if reply.text == "public answer")
        );

        let recent = sender
            .public_channel_messages(thread.channel, thread.epoch, None)
            .unwrap();
        assert!(
            matches!(&recent[0].body, Body::AgentReply(reply) if reply.text == "public answer" && reply.in_reply_to == ask.message)
        );
        assert!(
            recent.iter().all(
                |event| !matches!(&event.body, Body::Chat(text) if text == "private question")
            )
        );
        assert!(
            sender
                .public_channel_messages(thread.channel, thread.epoch + 1, None)
                .unwrap()
                .is_empty()
        );
        for body in [
            "another plain post",
            ":ask @other please tell @codex",
            "Can @codex, please check this?",
        ] {
            queue_frame(
                &client,
                &human,
                &mut sender,
                Destination {
                    channel: thread.channel,
                    audience: Audience::Channel,
                    route: None,
                    integration: None,
                },
                Body::Chat(body),
                0,
                None,
            )
            .unwrap();
        }
        for frame in sender
            .claim_due(Some(thread.channel), unix_time().unwrap(), 12)
            .unwrap()
        {
            let metadata = howl_envelope::inspect_unverified(&frame.frame).unwrap();
            accept_envelope(
                &agent,
                &responder,
                &mut worker,
                &frame.frame,
                metadata,
                EnvelopeSource::Peer(&human_cert),
            )
            .unwrap();
        }
        let post = worker
            .next_channel_turn(public, &rules, None, (public.channel, public.epoch), 1)
            .unwrap()
            .unwrap();
        assert_eq!(post.text, "Can @codex, please check this?");
        assert!(post.source == crate::delivery::OngoingSource::ChannelMessage);
        let recent = worker
            .public_channel_messages(thread.channel, thread.epoch, Some(post.message))
            .unwrap();
        assert!(
            recent.iter().any(
                |event| matches!(&event.body, Body::Chat(text) if text == "another plain post")
            )
        );
        assert!(!recent.iter().any(|event| event.message == post.message));
        assert!(
            worker
                .next_channel_turn(public, &rules, None, (public.channel, public.epoch), 1)
                .unwrap()
                .is_none()
        );
        assert!(
            worker
                .next_ongoing(
                    thread,
                    &[],
                    Some(crate::delivery::SharedThread {
                        name: "codex",
                        id: [13; 32],
                        channel_mentions: false,
                    }),
                    unix_time().unwrap() as i64,
                )
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn reply_activity_crosses_the_mesh_without_entering_chat_history() {
        let temp = tempfile::tempdir().unwrap();
        let client = temp.path().join("client");
        let agent = temp.path().join("agent");
        let human = LocalIdentity::load_or_create(&client).unwrap();
        let responder = LocalIdentity::load_or_create(&agent).unwrap();
        let human_cert = human.certificate();
        let responder_cert = responder.certificate();
        PeerTrust::open(&client)
            .unwrap()
            .pin(&responder_cert, &responder_cert.fingerprint())
            .unwrap();
        PeerTrust::open(&agent)
            .unwrap()
            .pin(&human_cert, &human_cert.fingerprint())
            .unwrap();
        let channel = Channel::create(&client, &human, &[*responder_cert.device_id()]).unwrap();
        Channel::join(&agent, &responder, channel.manifest()).unwrap();
        let thread = crate::delivery::OngoingThread {
            scope: [12; 32],
            channel: *channel.id(),
            peer: device_for(&agent, &human_cert).unwrap(),
            epoch: channel.epoch(),
            origin: None,
        };
        let mut human_store = run_delivery(&client).unwrap();
        let mut agent_store = run_delivery(&agent).unwrap();
        let peer = device_for(&client, &responder_cert).unwrap();
        agent_store.prepare_thread(thread, false).unwrap();
        let now = unix_time().unwrap();
        queue_frame(
            &client,
            &human,
            &mut human_store,
            Destination {
                channel: thread.channel,
                audience: Audience::Direct(peer.device),
                route: None,
                integration: None,
            },
            Body::Chat("hello"),
            0,
            None,
        )
        .unwrap();
        let prompt = human_store
            .claim_due(Some(thread.channel), now + 1, 4)
            .unwrap()
            .pop()
            .unwrap();
        let prompt_metadata = howl_envelope::inspect_unverified(&prompt.frame).unwrap();
        accept_envelope(
            &agent,
            &responder,
            &mut agent_store,
            &prompt.frame,
            prompt_metadata,
            EnvelopeSource::Peer(&human_cert),
        )
        .unwrap();
        let input = agent_store
            .next_ongoing(thread, &[], None, now as i64)
            .unwrap()
            .unwrap();
        assert_eq!(input.reply_activity, Some(prompt_metadata.message_id));

        for request in [[99; 32], prompt_metadata.message_id] {
            queue_reply_activity(
                &agent,
                &responder,
                thread.channel,
                thread.peer.device,
                "-",
                request,
            )
            .unwrap();
        }
        let mut frames = agent_store
            .claim_due(Some(thread.channel), now + 1, 4)
            .unwrap()
            .into_iter();
        let unrelated = frames.next().unwrap();
        let unrelated_meta = howl_envelope::inspect_unverified(&unrelated.frame).unwrap();
        accept_envelope(
            &client,
            &human,
            &mut human_store,
            &unrelated.frame,
            unrelated_meta,
            EnvelopeSource::Peer(&responder_cert),
        )
        .unwrap();
        assert_eq!(
            human_store
                .reply_activity_until(thread.channel, peer, now)
                .unwrap(),
            None
        );
        let activity = frames.next().unwrap();
        let metadata = howl_envelope::inspect_unverified(&activity.frame).unwrap();
        assert_eq!(metadata.intent, Intent::ReplyActivity);
        assert!(
            accept_envelope(
                &client,
                &human,
                &mut human_store,
                &activity.frame,
                metadata,
                EnvelopeSource::Mailbox
            )
            .is_err()
        );
        accept_envelope(
            &client,
            &human,
            &mut human_store,
            &activity.frame,
            metadata,
            EnvelopeSource::Peer(&responder_cert),
        )
        .unwrap();
        assert_eq!(
            human_store
                .reply_activity_until(thread.channel, peer, now)
                .unwrap(),
            Some(metadata.routing.expires_at)
        );
        assert_eq!(
            human_store
                .reply_activity_until(thread.channel, peer, metadata.routing.expires_at)
                .unwrap(),
            None
        );
        assert_eq!(
            human_store
                .channel_events(thread.channel, 0, 10)
                .unwrap()
                .len(),
            1
        );

        let markdown = "# Encrypted plan sample\n\n1. Add a test.";
        agent_store
            .finish_ongoing(
                input.id,
                &format!("Plan ready.\n:howl-plan/v1\n{markdown}"),
                true,
            )
            .unwrap();
        let reply = agent_store.pending_ongoing(thread.scope).unwrap().unwrap();
        queue_ongoing_reply(&agent, &responder, &mut agent_store, thread, "-", &reply).unwrap();
        let (reply, reply_metadata) = agent_store
            .claim_due(Some(thread.channel), now + 2, 4)
            .unwrap()
            .into_iter()
            .find_map(|frame| {
                let metadata = howl_envelope::inspect_unverified(&frame.frame).ok()?;
                (metadata.intent == Intent::AgentReply).then_some((frame, metadata))
            })
            .unwrap();
        assert!(
            !reply
                .frame
                .windows(markdown.len())
                .any(|window| window == markdown.as_bytes())
        );
        accept_envelope(
            &client,
            &human,
            &mut human_store,
            &reply.frame,
            reply_metadata,
            EnvelopeSource::Peer(&responder_cert),
        )
        .unwrap();
        let plans = serde_json::to_value(
            human_store
                .thread_plans(
                    thread.channel,
                    Some((device_for(&client, &human_cert).unwrap(), peer)),
                    input.message,
                    None,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(plans["document"]["markdown"], markdown);
        assert_eq!(
            human_store
                .reply_activity_until(thread.channel, peer, now)
                .unwrap(),
            None
        );
        assert_eq!(
            human_store
                .channel_events(thread.channel, 0, 10)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn integration_channel_post_uses_one_envelope_for_the_signed_roster() {
        let temp = tempfile::tempdir().unwrap();
        let gateway = temp.path().join("gateway");
        let sender = LocalIdentity::load_or_create(&gateway).unwrap();
        let peers = ["first", "second"].map(|name| {
            let identity = LocalIdentity::load_or_create(&temp.path().join(name)).unwrap();
            let peer = identity.certificate();
            PeerTrust::open(&gateway)
                .unwrap()
                .pin(&peer, &peer.fingerprint())
                .unwrap();
            peer
        });
        let channel = Channel::create(
            &gateway,
            &sender,
            &peers.each_ref().map(|peer| *peer.device_id()),
        )
        .unwrap();
        let channel = *channel.id();
        let mut outbox = run_delivery(&gateway).unwrap();
        let mut request = vec![b'P'];
        request.extend(channel);
        request.extend([0; 32]);
        request.extend(b"\x01-\x06sourcechannel discussion");
        let receipt = queue(&gateway, &sender, &mut outbox, false, &request).unwrap();
        let frames = outbox
            .claim_due(Some(channel), unix_time().unwrap(), 10)
            .unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].frame, frames[1].frame);
        assert_ne!(frames[0].recipient, frames[1].recipient);
        let metadata = howl_envelope::inspect_unverified(&frames[0].frame).unwrap();
        assert_eq!(
            receipt,
            format!("queued {}", hex::encode(metadata.message_id))
        );
        let events = outbox.channel_events(channel, 0, 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].recipient, None);
        let local = device_for(&gateway, &sender.certificate()).unwrap();
        for attempt in frames {
            assert!(
                outbox
                    .direct_events(channel, local, attempt.recipient, 0, 10)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn integration_chat_and_run_sign_the_same_owner_across_the_wire() {
        let temp = tempfile::tempdir().unwrap();
        let gateway = temp.path().join("gateway");
        let receiver = temp.path().join("receiver");
        let sender = LocalIdentity::load_or_create(&gateway).unwrap();
        let recipient = LocalIdentity::load_or_create(&receiver).unwrap();
        let sender_cert = sender.certificate();
        let recipient_cert = recipient.certificate();
        let peer = *recipient_cert.device_id();
        PeerTrust::open(&gateway)
            .unwrap()
            .pin(&recipient_cert, &recipient_cert.fingerprint())
            .unwrap();
        PeerTrust::open(&receiver)
            .unwrap()
            .pin(&sender_cert, &sender_cert.fingerprint())
            .unwrap();
        let channel = Channel::create(&gateway, &sender, &[peer]).unwrap();
        Channel::join(&receiver, &recipient, channel.manifest()).unwrap();
        let channel = *channel.id();
        let mut outbox = run_delivery(&gateway).unwrap();
        let mut inbox = run_delivery(&receiver).unwrap();
        let owner = "review-source";

        let command = |operation, body: &[u8]| {
            let mut command = vec![operation];
            command.extend_from_slice(&channel);
            command.extend_from_slice(&peer);
            command.extend_from_slice(b"\x01-");
            command.extend_from_slice(body);
            command
        };
        let mut chat = vec![owner.len() as u8];
        chat.extend_from_slice(owner.as_bytes());
        chat.extend_from_slice(b"private note from the connector");
        queue(&gateway, &sender, &mut outbox, true, &command(b'I', &chat)).unwrap();

        let request = NewIntegrationRun {
            owner,
            key: "review-once",
            channel,
            peer,
            target: AgentRole::Reviewer.agent_id(&peer),
            lifetime: 60,
            text: "review the selected documents",
        };
        let run = outbox
            .prepare_integration_run(&request, unix_time().unwrap())
            .unwrap();
        let mut wake = run.id.to_vec();
        wake.extend(encode_wake(request.target, request.lifetime, request.text).unwrap());
        let wake = command(b'T', &wake);
        let first = queue(&gateway, &sender, &mut outbox, true, &wake).unwrap();
        assert_eq!(
            queue(&gateway, &sender, &mut outbox, true, &wake).unwrap(),
            first
        );
        let actor = Some(integration_actor(sender_cert.device_id(), owner));
        let events = outbox.channel_events(channel, 0, 10).unwrap();
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|event| event.message.integration == actor)
        );

        let frames = outbox
            .claim_due(Some(channel), unix_time().unwrap(), 10)
            .unwrap();
        assert_eq!(frames.len(), 2);
        assert!(frames.iter().any(|frame| {
            howl_envelope::inspect_unverified(&frame.frame)
                .unwrap()
                .intent
                == Intent::IntegrationWake
        }));
        let chat = frames
            .iter()
            .find(|frame| {
                howl_envelope::inspect_unverified(&frame.frame)
                    .unwrap()
                    .intent
                    == Intent::IntegrationChat
            })
            .unwrap();
        accept_envelope(
            &receiver,
            &recipient,
            &mut inbox,
            &chat.frame,
            howl_envelope::inspect_unverified(&chat.frame).unwrap(),
            EnvelopeSource::Peer(&sender_cert),
        )
        .unwrap();
        let events = inbox.channel_events(channel, 0, 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].message.integration, actor);
        assert_ne!(
            actor,
            Some(integration_actor(sender_cert.device_id(), "other-reviewer"))
        );
    }
}
