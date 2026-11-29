import { decodeHex, digest, encodeHex, jsonBody, randomId, reply, requireValue } from "./http.ts";
import {
  type Session,
  authorizeNative,
  checkSignature,
  joinBytes,
  prepareCredentials,
  proofBytes,
  word,
} from "./native-auth.ts";
import { seal, sealWithKey, unseal, unsealWithKey } from "./state-keys.ts";

type Candidate = { peer: string; proof: string };
type Snapshot = {
  authority: string[];
  designation: string;
  devices: { peer: string; certificate: string }[];
  rosters: string[];
};
type Network = {
  github_id: number;
  channel: string;
  founder: string;
  snapshot: Snapshot;
  signer: string;
  recovery: string | null;
  revision: number;
};
type Link = {
  account: string | null;
  native_account: string | null;
  native_nonce: string;
  native_credentials: string | null;
  device: string;
  peer: string;
  public_key: string;
  name: string;
  state: string;
};
type PollInput = { nonce: string; signature: string; candidate?: Candidate };

const encoder = new TextEncoder();
const genesisDomain = encoder.encode("howl/identity/v1/genesis\0");
const designateDomain = encoder.encode("howl/identity/v1/membership-signer\0");
const deviceDomain = encoder.encode("howl/identity/v1/device\0");
const rosterDomain = encoder.encode("howl/identity/v1/roster\0");
const peerDomain = encoder.encode("howl/manual-peer/v1\0");

function bigEndian(value: number, size: number) {
  const bytes = new Uint8Array(size);
  const view = new DataView(bytes.buffer);
  if (size === 8) view.setBigUint64(0, BigInt(value));
  else view.setUint16(0, value);
  return bytes;
}

async function sign(key: CryptoKey, body: Uint8Array<ArrayBuffer>) {
  return new Uint8Array(await crypto.subtle.sign("Ed25519", key, body));
}

export async function peerIdentity(peer: string) {
  requireValue(typeof peer === "string" && /^[0-9a-f]{514}$/.test(peer));
  const bytes = decodeHex(peer);
  const device = peer.slice(2, 66);
  const key = peer.slice(66, 130);
  const endpoint = peer.slice(130, 194);
  const encryption = peer.slice(194, 258);
  requireValue(bytes[0] === 1 && /[1-9a-f]/.test(device));
  requireValue(new Set([key, endpoint, encryption]).size === 3 && /[1-9a-f]/.test(encryption));
  const body = bytes.slice(0, 129);
  const signed = joinBytes(peerDomain, body);
  requireValue(await checkSignature(key, signed, peer.slice(258, 386)));
  requireValue(await checkSignature(endpoint, signed, peer.slice(386)));
  return { key, device, endpoint, encryption, fingerprint: await digest(body) };
}

function signerContext(github: number, channel: string) {
  return "howl/d1/signer/v1:" + github + ":" + channel;
}

async function signingKey(seed: Uint8Array) {
  const pkcs8 = joinBytes(decodeHex("302e020100300506032b657004220420"), seed);
  return crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", false, ["sign"]);
}

async function openSigner(env: Env, target: Network) {
  const context = signerContext(target.github_id, target.channel);
  const opened = await unseal(env, context, target.signer);
  if (!opened.current) {
    const sealed = await seal(env, context, opened.bytes);
    await env.DB.prepare(
      "UPDATE control_networks SET signer = ? WHERE github_id = ? AND signer = ?",
    )
      .bind(sealed, target.github_id, target.signer)
      .run();
  }
  return opened.bytes;
}

async function keyPair() {
  const { privateKey, publicKey } = await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ]);
  const secret = new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey)).slice(-32);
  const publicBytes = new Uint8Array(await crypto.subtle.exportKey("raw", publicKey));
  return { privateKey, publicBytes, secret };
}

export async function ensureNativeNetwork(env: Env, github: number) {
  const current = await network(env, github);
  if (current) return current;
  const [root, recovery, delegated] = await Promise.all([keyPair(), keyPair(), keyPair()]);
  const genesis = joinBytes(genesisDomain, root.publicBytes, recovery.publicBytes);
  const account = await digest(genesis);
  const designation = joinBytes(
    designateDomain,
    decodeHex(account),
    decodeHex(account),
    bigEndian(1, 8),
    delegated.publicBytes,
    bigEndian(0, 2),
  );
  const snapshot = {
    authority: [
      encodeHex(
        joinBytes(
          genesis,
          await sign(root.privateKey, genesis),
          await sign(recovery.privateKey, genesis),
        ),
      ),
    ],
    designation: encodeHex(
      joinBytes(
        designation,
        await sign(root.privateKey, designation),
        await sign(delegated.privateKey, designation),
      ),
    ),
    devices: [],
    rosters: [],
  };
  const channel = randomId();
  const sealed = await seal(env, signerContext(github, channel), delegated.secret);
  await env.DB.prepare(`
    INSERT INTO control_networks (github_id, channel, founder, snapshot, signer) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT (github_id) DO NOTHING`)
    .bind(github, channel, account, JSON.stringify(snapshot), sealed)
    .run();
  return network(env, github);
}

async function network(env: Env, github: number): Promise<Network | null> {
  const record = await env.DB.prepare("SELECT * FROM control_networks WHERE github_id = ?")
    .bind(github)
    .first<Omit<Network, "snapshot"> & { snapshot: string }>();
  return record && { ...record, snapshot: JSON.parse(record.snapshot) as Snapshot };
}

async function approvedPeer(env: Env, session: Session) {
  const peer = await env.DB.prepare(
    "SELECT peer FROM control_members WHERE github_id = ? AND device = ?",
  )
    .bind(session.github_id, session.device_id)
    .first<string>("peer");
  return peer && peer.slice(66, 130) === session.signing_key ? peer : null;
}

export async function requireMember(env: Env, session: Session) {
  const peer = await approvedPeer(env, session);
  requireValue(peer, 401);
  return peer;
}

export async function ownerGitHub(env: Env, account: string) {
  const id = await env.DB.prepare("SELECT github_id FROM owners WHERE account = ?")
    .bind(account)
    .first<number>("github_id");
  requireValue(id !== null && Number.isSafeInteger(id) && id > 0, 401);
  return id;
}

function designationBody(snapshot: Snapshot) {
  const record = decodeHex(snapshot.designation);
  requireValue(record.length >= designateDomain.length + 106 + 128, 409);
  return record.slice(0, -128);
}

export async function recoverSigner(
  env: Env,
  account: string,
  request: Request,
  operation: "backup" | "restore",
) {
  const {
    parsed: { recovery_key: recoveryKey },
  } = await jsonBody<{ recovery_key: string }>(request);
  requireValue(
    typeof recoveryKey === "string" && word.test(recoveryKey) && !/^0+$/.test(recoveryKey),
  );
  const github = await ownerGitHub(env, account);
  const target = await network(env, github);
  requireValue(target?.snapshot, 404);
  const context = "howl/d1/signer-recovery/v1:" + github + ":" + target.channel;
  const { DB: db } = env;
  if (operation === "backup" && !target.recovery) {
    const seed = await openSigner(env, target);
    const sealed = await sealWithKey(recoveryKey, context, seed);
    const saved = await db
      .prepare("UPDATE control_networks SET recovery = ? WHERE github_id = ? AND recovery IS NULL")
      .bind(sealed, github)
      .run();
    requireValue(saved.meta.changes === 1, 409);
    return reply({ configured: true }, 201);
  }

  requireValue(target.recovery, 409);
  const seed = await unsealWithKey(recoveryKey, context, target.recovery);
  const designation = designationBody(target.snapshot);
  const offset = designateDomain.length + 72;
  const publicKey = encodeHex(designation.slice(offset, offset + 32));
  const probe = encoder.encode("howl/d1/check-recovered-signer/v1");
  requireValue(
    seed.length === 32 &&
      (await checkSignature(
        publicKey,
        probe,
        encodeHex(await sign(await signingKey(seed), probe)),
      )),
    409,
  );
  if (operation === "backup") return reply({ configured: true });
  const sealed = await seal(env, signerContext(github, target.channel), seed);
  const changed = await db
    .prepare(`
    UPDATE control_networks SET signer = ?, revision = revision + 1
    WHERE github_id = ? AND revision = ? AND recovery = ?
  `)
    .bind(sealed, github, target.revision, target.recovery)
    .run();
  requireValue(changed.meta.changes === 1, 409);
  return reply({ configured: true });
}

async function candidateBody(snapshot: Snapshot, candidate: Candidate, peer: string) {
  requireValue(candidate?.peer === peer && /^[0-9a-f]{128}$/.test(candidate?.proof ?? ""), 401);
  const designation = designationBody(snapshot);
  const record = decodeHex(peer);
  const account = designation.slice(designateDomain.length, designateDomain.length + 32);
  const body = joinBytes(
    deviceDomain,
    account,
    decodeHex(await digest(designation)),
    record.slice(1, 33),
    bigEndian(1, 8),
    record.slice(33, 129),
  );
  requireValue(await checkSignature(peer.slice(66, 130), body, candidate.proof), 401);
  return body;
}

async function admit(env: Env, target: Network, candidate: Candidate) {
  const { snapshot } = target;
  requireValue(snapshot && target.signer && snapshot.devices.length < 64, 409);
  const body = await candidateBody(snapshot, candidate, candidate.peer);
  const key = await signingKey(await openSigner(env, target));
  const certificate = encodeHex(joinBytes(body, await sign(key, body), decodeHex(candidate.proof)));
  const devices = [...snapshot.devices, { peer: candidate.peer, certificate }];
  const next = await appendRoster(target, devices, key);
  const count = devices.length;
  const last = next.rosters.at(-1)!;
  const reserved = count * (last.length - 97 * (count + 1) + 3);
  requireValue(JSON.stringify(next).length + reserved <= 1_000_000, 409);
  return next;
}

async function appendRoster(target: Network, devices: Snapshot["devices"], key: CryptoKey) {
  const { channel, snapshot } = target;
  const roster = await rosterBody(snapshot, devices, channel);
  const signed = encodeHex(joinBytes(roster, await sign(key, roster)));
  return { ...snapshot, devices, rosters: [...snapshot.rosters, signed] };
}

async function rosterBody(snapshot: Snapshot, devices: Snapshot["devices"], channel: string) {
  const designation = designationBody(snapshot);
  const account = designation.slice(designateDomain.length, designateDomain.length + 32);
  const members = await Promise.all(
    devices.map(async (device) =>
      joinBytes(
        account,
        decodeHex(device.peer.slice(2, 66)),
        decodeHex(await digest(decodeHex(device.certificate).slice(0, -128))),
        new Uint8Array([3]),
      ),
    ),
  );
  members.sort((a, b) => {
    for (let i = 32; i < 64; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return 0;
  });
  const last = snapshot.rosters.at(-1);
  const previous = last
    ? decodeHex(await digest(decodeHex(last).slice(0, -64)))
    : new Uint8Array(32);
  return joinBytes(
    rosterDomain,
    account,
    decodeHex(await digest(designation)),
    decodeHex(channel),
    previous,
    bigEndian(snapshot.rosters.length + 1, 8),
    new Uint8Array([0]),
    bigEndian(devices.length, 2),
    ...members,
  );
}

export async function revokeDevice(env: Env, account: string, device: string, request: Request) {
  const {
    parsed: { fingerprint },
  } = await jsonBody<{ fingerprint: string }>(request);
  requireValue(typeof fingerprint === "string" && word.test(fingerprint));
  const github = await ownerGitHub(env, account);
  const { DB: db } = env;
  const revoked = await db
    .prepare("SELECT peer FROM control_revocations WHERE github_id = ? AND device = ?")
    .bind(github, device)
    .first<string>("peer");
  if (revoked) {
    requireValue((await digest(decodeHex(revoked.slice(0, 258)))) === fingerprint, 404);
    return reply({ state: "revoked" });
  }
  const target = await network(env, github);
  const peer = target?.snapshot.devices.find((item) => item.peer.slice(2, 66) === device)?.peer;
  requireValue(
    target && peer && (await digest(decodeHex(peer.slice(0, 258)))) === fingerprint,
    404,
  );
  const key = await signingKey(await openSigner(env, target));
  const snapshot = JSON.stringify(
    await appendRoster(
      target,
      target.snapshot.devices.filter((item) => item.peer !== peer),
      key,
    ),
  );
  const tombstone = "EXISTS (SELECT 1 FROM control_revocations WHERE github_id = ? AND device = ?)";
  const [changed] = await db.batch([
    db
      .prepare(`
      UPDATE control_networks SET snapshot = ?, revision = revision + 1
      WHERE github_id = ? AND revision = ?
    `)
      .bind(snapshot, github, target.revision),
    db
      .prepare(`
      INSERT INTO control_revocations (github_id, device, peer, name, requested_at, approved_at, revoked_at)
      SELECT github_id, device, peer, name, requested_at, approved_at, unixepoch()
      FROM control_members WHERE github_id = ? AND device = ? AND EXISTS (
        SELECT 1 FROM control_networks WHERE github_id = ? AND snapshot = ?
      )
    `)
      .bind(github, device, github, snapshot),
    db
      .prepare(`
      UPDATE device_links SET state = 'denied', native_credentials = NULL
      WHERE native_account = ? AND device = ? AND ${tombstone}
    `)
      .bind(account, device, github, device),
    db
      .prepare(`
      DELETE FROM control_sessions WHERE github_id = ? AND device_id = ? AND ${tombstone}
    `)
      .bind(github, device, github, device),
    db
      .prepare(`
      DELETE FROM control_mailbox_envelopes WHERE github_id = ?
      AND (recipient = ? OR sender_device = ?) AND ${tombstone}
    `)
      .bind(github, device, device, github, device),
    db
      .prepare(`
      DELETE FROM control_mailbox_inboxes WHERE github_id = ? AND recipient = ? AND ${tombstone}
    `)
      .bind(github, device, github, device),
    ...["control_route_hints", "control_route_sets", "control_mesh_status", "control_members"].map(
      (table) =>
        db
          .prepare(`DELETE FROM ${table} WHERE github_id = ? AND device = ? AND ${tombstone}`)
          .bind(github, device, github, device),
    ),
  ]);
  requireValue(changed.meta.changes === 1, 409);
  return reply({ state: "revoked" });
}

async function readNetwork(request: Request, env: Env) {
  const session = await authorizeNative(env, request, "network-read");
  const current = await network(env, session.github_id);
  if (!current) return reply(null, 409);
  const member = await approvedPeer(env, session);
  const names = member
    ? await env.DB.prepare(
        "SELECT device, name FROM control_members WHERE github_id = ? AND name IS NOT NULL",
      )
        .bind(session.github_id)
        .all<{ device: string; name: string }>()
    : null;
  return reply({
    state: member ? "approved" : "pending",
    account_managed: true,
    network: current.channel,
    founder: current.founder,
    snapshot: member ? current.snapshot : null,
    device_names: Object.fromEntries(
      names?.results.map(({ device, name }) => [device, name]) ?? [],
    ),
    authority: current.snapshot?.authority ?? [],
    designation: current.snapshot?.designation ?? null,
    pending: [],
  });
}

async function pollNative(env: Env, request: Request, id: string) {
  const {
    parsed: { nonce, signature, candidate },
  } = await jsonBody<PollInput>(request);
  requireValue(word.test(nonce ?? ""), 401);
  const { DB: db } = env;
  const link = await db
    .prepare("SELECT * FROM device_links WHERE id = ? AND expires_at > unixepoch()")
    .bind(id)
    .first<Link>();
  requireValue(link, 404);
  requireValue(link.native_nonce === nonce, 401);
  const candidateBytes = candidate
    ? encoder.encode(JSON.stringify({ peer: candidate.peer, proof: candidate.proof }))
    : new Uint8Array();
  const proof = await proofBytes(
    env.CONTROL_AUDIENCE,
    id,
    "device-link",
    nonce,
    null,
    candidateBytes,
  );
  requireValue(await checkSignature(link.public_key, proof, signature), 401);
  const nextNonce = randomId();
  const updated = await db
    .prepare(
      "UPDATE device_links SET native_nonce = ? WHERE id = ? AND native_nonce = ? AND expires_at > unixepoch()",
    )
    .bind(nextNonce, id, nonce)
    .run();
  requireValue(updated.meta.changes === 1, 401);
  const pending: {
    state: string;
    nonce: string;
    network?: string;
    authority?: string[];
    designation?: string;
  } = {
    state: "waiting",
    nonce: nextNonce,
  };
  if (!link.native_account) return reply(pending);
  const github = await ownerGitHub(env, link.native_account);
  const target = await network(env, github);
  if (link.state === "denied") return reply({ state: "denied" });
  requireValue(target?.snapshot, 409);
  pending.network = target.channel;
  pending.authority = target.snapshot.authority;
  pending.designation = target.snapshot.designation;
  if (link.state !== "approved" || !candidate) return reply(pending);
  await candidateBody(target.snapshot, candidate, link.peer);
  const linkContext = "howl/d1/link/v1:" + id;
  if (link.native_credentials) {
    return reply({
      state: "approved",
      credentials: JSON.parse(
        new TextDecoder().decode((await unseal(env, linkContext, link.native_credentials)).bytes),
      ),
    });
  }
  const existing = target.snapshot.devices.find(
    (device) => device.peer.slice(2, 66) === link.device,
  );
  requireValue(!existing || existing.peer === link.peer, 409);
  const addsMember = !existing;
  const snapshot = addsMember ? await admit(env, target, candidate) : target.snapshot;
  const session = {
    id: randomId(),
    github_id: github,
    device_id: link.device,
    signing_key: link.public_key,
  };
  const tokens = await prepareCredentials(db, session, "TRUE", []);
  const sealed = await seal(env, linkContext, encoder.encode(JSON.stringify(tokens.value)));
  const [lock] = await db.batch([
    db
      .prepare(`
      UPDATE device_links SET native_credentials = ? WHERE id = ? AND native_nonce = ?
        AND native_credentials IS NULL AND state = 'approved' AND expires_at > unixepoch()
        AND EXISTS (SELECT 1 FROM control_networks WHERE github_id = ? AND revision = ?)
        AND NOT EXISTS (SELECT 1 FROM control_revocations WHERE github_id = ? AND device = device_links.device)
    `)
      .bind(sealed, id, nextNonce, github, target.revision, github),
    db
      .prepare(`
      UPDATE control_networks SET snapshot = ?, revision = revision + ? WHERE github_id = ?
      AND EXISTS (SELECT 1 FROM device_links WHERE id = ? AND native_credentials = ?)
    `)
      .bind(JSON.stringify(snapshot), addsMember ? 1 : 0, github, id, sealed),
    db
      .prepare(`
      INSERT INTO control_members (github_id, device, peer, name, requested_at, approved_at)
      SELECT ?, ?, ?, ?, requested_at, approved_at FROM device_links WHERE ? = 1 AND id = ? AND native_credentials = ?
      ON CONFLICT (github_id, device) DO NOTHING
    `)
      .bind(github, link.device, link.peer, link.name, Number(addsMember), id, sealed),
    db
      .prepare(`
      INSERT INTO control_sessions (id, github_id, device_id, signing_key, expires_at)
      SELECT ?, ?, ?, ?, unixepoch() + 2592000 WHERE EXISTS (
        SELECT 1 FROM device_links WHERE id = ? AND native_credentials = ?
      )
    `)
      .bind(session.id, github, link.device, link.public_key, id, sealed),
    ...tokens.statements,
  ]);
  return reply(
    lock.meta.changes === 1 ? { state: "approved", credentials: tokens.value } : pending,
  );
}

export async function nativeNetworkRoute(route: string, request: Request, env: Env) {
  if (!env.CONTROL_AUDIENCE) return null;
  switch (route) {
    case "GET /v1/network":
      return readNetwork(request, env);
  }
  const link = /^(GET|POST) \/v1\/device-links\/([0-9a-f]{64})\/(challenge|poll)$/.exec(route);
  if (!link) return null;
  if (link[1] === "POST" && link[3] === "poll") return pollNative(env, request, link[2]);
  requireValue(link[1] === "GET" && link[3] === "challenge", 404);
  const nonce = await env.DB.prepare(
    "SELECT native_nonce FROM device_links WHERE id = ? AND expires_at > unixepoch()",
  )
    .bind(link[2])
    .first("native_nonce");
  requireValue(nonce, 404);
  return reply({ nonce });
}
