use std::{collections::BTreeMap, io, path::Path};

use crate::{control_client::device_name, enrollment::hosted::Network, identity::StateDirectory};

const HOSTED: &str = "hosted-device-names.json";
const HOSTED_LIMIT: u64 = 32 * 1024;

pub(crate) fn load(state: &Path) -> BTreeMap<String, String> {
    let Ok(directory) = StateDirectory::open(state) else {
        return BTreeMap::new();
    };
    let mut names = read(&directory, HOSTED, HOSTED_LIMIT);
    names.extend(read(&directory, "peer-labels.json", 16 * 1024));
    names
}

fn read(directory: &StateDirectory, file: &str, limit: u64) -> BTreeMap<String, String> {
    directory
        .read_bounded(file, limit)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub(crate) fn sync(
    state: &Path,
    network: &Network,
    names: &BTreeMap<String, String>,
) -> io::Result<()> {
    let directory = StateDirectory::open(state)?;
    let mut approved = BTreeMap::new();
    for device in &network.devices {
        let id = hex::encode(device.identity()?.device_id());
        if let Some(name) = names.get(&id).and_then(|name| device_name(name).ok()) {
            approved.insert(id, name);
        }
    }
    let bytes = serde_json::to_vec(&approved)?;
    if !directory
        .read_bounded(HOSTED, HOSTED_LIMIT)
        .is_ok_and(|cached| cached == bytes)
    {
        directory.replace(HOSTED, &bytes)?;
    }
    Ok(())
}
