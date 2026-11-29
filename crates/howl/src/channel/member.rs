use std::{fs, io, path::Path};

use sha2::{Digest, Sha256};

use super::{Channel, MAX_MEMBERS, denied, invalid};
use crate::{
    delivery::ChannelName,
    enrollment::{ChannelPermission, profile::Profile},
    identity::{LocalIdentity, StateDirectory},
};

type Id = [u8; 32];
const FILE: &str = "member-channel-";
const DOMAIN: &[u8] = b"howl/member-channel/v1\0";
const INVITE: &str = ":howl-channel-invite/v1 ";
const MAX_LEN: u64 = (DOMAIN.len() + 113 + MAX_MEMBERS * 32 + 192 + 64) as u64;

struct Manifest<'a> {
    account: Id,
    source: Id,
    creator: Id,
    peers: &'a [Id],
    name: &'a str,
    signed: &'a [u8],
    signature: &'a [u8; 64],
}

impl<'a> Manifest<'a> {
    fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        let invalid_manifest = || invalid("invalid channel invitation");
        let (signed, signature) = bytes.split_last_chunk().ok_or_else(invalid_manifest)?;
        let (header, body) = signed
            .strip_prefix(DOMAIN)
            .and_then(|body| body.split_first_chunk::<113>())
            .ok_or_else(invalid_manifest)?;
        let count = usize::from(header[112]);
        let (peers, name) = body
            .split_at_checked(count * 32)
            .ok_or_else(invalid_manifest)?;
        let name = std::str::from_utf8(name).map_err(|_| invalid_manifest())?;
        let peers = peers.as_chunks().0;
        let creator = super::field(header, 64);
        if bytes.len() as u64 > MAX_LEN
            || count == 0
            || count > MAX_MEMBERS
            || peers.windows(2).any(|pair| pair[0] >= pair[1])
            || peers.binary_search(creator).is_err()
            || ChannelName::validate(name)? != name
        {
            return Err(invalid_manifest());
        }
        Ok(Self {
            account: *super::field(header, 0),
            source: *super::field(header, 32),
            creator: *creator,
            peers,
            name,
            signed,
            signature,
        })
    }

    fn verify(
        &self,
        local: &LocalIdentity,
        profile: &Profile,
        bytes: &[u8],
    ) -> io::Result<Channel> {
        if self.account != profile.local.account
            || self.peers.binary_search(&profile.local.device).is_err()
        {
            return Err(denied("this device is outside the invited channel"));
        }
        let owner = if self.creator == profile.local.device {
            local.certificate()
        } else {
            profile.peer(self.creator)?.1
        };
        owner.verify_signature(self.signed, self.signature)?;
        let mut members = Vec::new();
        for id in self.peers {
            match profile.member(*id, 0) {
                Ok(_) if *id == profile.local.device => members.push(local.certificate()),
                Ok(_) => members.push(profile.peer(*id)?.1),
                Err(error)
                    if error.kind() == io::ErrorKind::PermissionDenied
                        && *id != profile.local.device => {}
                Err(error) => return Err(error),
            }
        }
        Ok(Channel {
            id: Sha256::digest(self.signed).into(),
            members,
            manifest: bytes.to_vec(),
            roster: None,
        })
    }
}

pub(crate) fn filename(id: &Id) -> String {
    format!("{FILE}{}", hex::encode(id))
}

pub(crate) fn file_id(name: &str) -> Option<Id> {
    hex::decode(name.strip_prefix(FILE)?).ok()?.try_into().ok()
}

pub(crate) fn ids(state: &Path) -> io::Result<Vec<Id>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(state)? {
        if let Some(id) = entry?.file_name().to_str().and_then(file_id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

pub(super) fn load(
    state: &Path,
    local: &LocalIdentity,
    id: &Id,
    profile: &Profile,
) -> io::Result<Option<Channel>> {
    let bytes = match StateDirectory::open(state)?.read_bounded(&filename(id), MAX_LEN) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let channel = Manifest::parse(&bytes)?.verify(local, profile, &bytes)?;
    if channel.id() != id {
        return Err(invalid("stored channel ID does not match"));
    }
    Ok(Some(channel))
}

pub(crate) fn details(channel: &Channel) -> Option<(Id, Id, &str)> {
    let manifest = Manifest::parse(channel.manifest()).ok()?;
    Some((manifest.source, manifest.creator, manifest.name))
}

pub(super) fn is_member_channel(channel: &Channel) -> bool {
    channel.manifest().starts_with(DOMAIN)
}

pub(crate) fn create(
    state: &Path,
    local: &LocalIdentity,
    source: &Channel,
    name: &str,
    nonce: [u8; 16],
    peers: &[Id],
) -> io::Result<Channel> {
    let profile = Profile::load(state, &local.certificate())?
        .ok_or_else(|| denied("enroll this device before creating a channel"))?;
    if !source.allows(&profile.local.device, ChannelPermission::Send)
        || !source.allows(&profile.local.device, ChannelPermission::Receive)
    {
        return Err(denied(
            "the local device cannot invite members from this channel",
        ));
    }
    if peers.is_empty() {
        return Err(invalid("choose at least one agent or device"));
    }
    if peers.len() >= MAX_MEMBERS {
        return Err(invalid("too many channel members"));
    }
    let mut members = [peers, &[profile.local.device]].concat();
    members.sort_unstable();
    if members.windows(2).any(|pair| pair[0] == pair[1])
        || peers
            .iter()
            .any(|peer| !source.allows(peer, ChannelPermission::Receive))
    {
        return Err(invalid("choose distinct eligible devices"));
    }
    let name = ChannelName::validate(name)?;
    let mut bytes = [
        DOMAIN,
        &profile.local.account,
        source.id(),
        &profile.local.device,
        &nonce,
        &[members.len() as u8],
    ]
    .concat();
    bytes.extend_from_slice(members.as_flattened());
    bytes.extend_from_slice(name.as_bytes());
    bytes.extend_from_slice(&local.sign(&bytes));
    Manifest::parse(&bytes)?.verify(local, &profile, &bytes)
}

pub(crate) fn persist(state: &Path, channel: &Channel) -> io::Result<()> {
    let directory = StateDirectory::open(state)?;
    let filename = filename(channel.id());
    if !directory.write(&filename, channel.manifest())?
        && directory.read_bounded(&filename, MAX_LEN)? != channel.manifest()
    {
        return Err(denied(
            "channel invitation conflicts with the saved manifest",
        ));
    }
    Ok(())
}

pub(crate) fn invitation(channel: &Channel) -> String {
    format!("{INVITE}{}", hex::encode(channel.manifest()))
}

pub(crate) fn is_invitation(text: &str) -> bool {
    text.starts_with(INVITE)
}

pub(crate) fn receive(
    state: &Path,
    identity: &LocalIdentity,
    source: &Id,
    sender: &Id,
    text: &str,
) -> io::Result<Channel> {
    let encoded = text
        .strip_prefix(INVITE)
        .filter(|text| text.len() as u64 <= MAX_LEN * 2)
        .ok_or_else(|| invalid("invalid channel invitation"))?;
    let bytes = hex::decode(encoded).map_err(|_| invalid("invalid channel invitation"))?;
    let profile = Profile::load(state, &identity.certificate())?
        .ok_or_else(|| denied("channel invitations require enrollment"))?;
    let manifest = Manifest::parse(&bytes)?;
    if &manifest.source != source || &manifest.creator != sender {
        return Err(denied(
            "channel invitation does not match the sender or source channel",
        ));
    }
    manifest.verify(identity, &profile, &bytes)
}
