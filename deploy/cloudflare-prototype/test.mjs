import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { Client } from "pg";
import { PostgresDatabase } from "./.build/postgres.mjs";

const origin = "https://howl.test";
const audience = randomBytes(32);
const hash = (data) => createHash("sha256").update(data).digest();
const randomId = () => randomBytes(32).toString("hex");
const empty = Buffer.alloc(0);
const hex = (bytes) => bytes.toString("hex");
const bytes = (value) => Buffer.from(value, "hex");

function u64(number) {
  const value = Buffer.alloc(8);
  value.writeBigUInt64BE(BigInt(number));
  return value;
}

function device() {
  const signing = generateKeyPairSync("ed25519");
  const endpoint = generateKeyPairSync("ed25519");
  const encryption = generateKeyPairSync("x25519");
  const raw = (key) => key.publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  const id = randomBytes(32);
  const body = Buffer.concat([Buffer.from([1]), id, raw(signing), raw(endpoint), raw(encryption)]);
  const payload = Buffer.concat([Buffer.from("howl/manual-peer/v1\0"), body]);
  return {
    id: hex(id),
    peer: hex(
      Buffer.concat([
        body,
        sign(null, payload, signing.privateKey),
        sign(null, payload, endpoint.privateKey),
      ]),
    ),
    fingerprint: hex(hash(body)),
    sign: (body) => sign(null, body, signing.privateKey),
  };
}

function proof(identity, subject, operation, nonce, token, body = empty) {
  return hex(
    identity.sign(
      Buffer.concat([
        Buffer.from("howl/control-proof/v1\0"),
        audience,
        bytes(subject),
        hash(operation),
        bytes(nonce),
        token ? hash(bytes(token)) : Buffer.alloc(32),
        hash(body),
      ]),
    ),
  );
}

function hint(identity, time) {
  const body = Buffer.concat([
    Buffer.from([1]),
    bytes(identity.id),
    bytes(identity.fingerprint),
    u64(time),
    u64(time + 3600_000),
    Buffer.from([4, 100, 64, 1, 5]),
    Buffer.alloc(12),
    Buffer.from([0xa0, 0x3b]),
  ]);
  return Buffer.concat([
    body,
    identity.sign(Buffer.concat([Buffer.from("howl/peer-address/v1\0"), body])),
  ]);
}

function routeSet(
  identity,
  legacy,
  relay,
  addresses = [
    legacy.subarray(81, 100),
    Buffer.from([4, 192, 168, 8, 4, ...Buffer.alloc(12), 0xa0, 0x3b]),
    Buffer.from("0620010db8000000000000000000000007d76d", "hex"),
  ],
) {
  const prefix = Buffer.from(legacy.subarray(0, 81));
  prefix[0] = 2;
  const body = Buffer.concat([
    prefix,
    Buffer.from([addresses.length]),
    ...addresses,
    Buffer.from([0, Buffer.byteLength(relay)]),
    Buffer.from(relay),
  ]);
  return Buffer.concat([
    body,
    identity.sign(Buffer.concat([Buffer.from("howl/peer-routes/v2\0"), body])),
  ]);
}

function signedFrame(sender, recipient, snapshot) {
  const genesis = bytes(snapshot.authority[0]).subarray(0, -128);
  const account = hash(genesis);
  const channel = bytes(snapshot.channel);
  const now = Math.floor(Date.now() / 1000);
  const senderKey = bytes(sender.peer.slice(66, 130));
  const recipientKey = bytes(recipient.peer.slice(194, 258));
  const keyId = (label, key) =>
    hash(Buffer.concat([Buffer.from("howl/key/v1/" + label + "\0"), key]));
  const message = randomBytes(32);
  const payload = randomBytes(272);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(payload.length);
  const body = Buffer.concat([
    Buffer.from([1, 1]),
    channel,
    account,
    bytes(sender.id),
    keyId("device-signing", senderKey),
    u64(1),
    u64(1),
    u64(now),
    u64(0),
    message,
    randomBytes(32),
    Buffer.from([0, 1]),
    account,
    bytes(recipient.id),
    keyId("device-encryption", recipientKey),
    randomBytes(80),
    length,
    payload,
  ]);
  return {
    ciphertext: hex(
      Buffer.concat([body, sender.sign(Buffer.concat([Buffer.from("howl/envelope/v1\0"), body]))]),
    ),
    message: hex(message),
  };
}

async function status(response, expected) {
  const result = await response;
  const raw = await result.text();
  assert.equal(result.status, expected, raw);
  return raw ? JSON.parse(raw) : null;
}

async function verifyWorker(t, postgresUrl) {
  const postgres = Boolean(postgresUrl);
  let githubId = 42;
  let challenge;
  let revoked = 0;
  const options = {
    modules: true,
    scriptPath: fileURLToPath(
      new URL(postgres ? "./.build/postgres-worker.mjs" : "./.build/worker.mjs", import.meta.url),
    ),
    compatibilityDate: "2026-07-30",
    ...(postgres
      ? {
          compatibilityFlags: ["nodejs_compat"],
          hyperdrives: { HYPERDRIVE: postgresUrl },
        }
      : {
          d1Databases: { DB: "00000000-0000-4000-8000-000000000001" },
        }),
    bindings: {
      WEB_ORIGIN: origin,
      GITHUB_CLIENT_ID: "fixture",
      GITHUB_CLIENT_SECRET: "fixture-secret",
      CONTROL_AUDIENCE: hex(audience),
      CONTROL_STATE_KEY: randomId(),
    },
    outboundService: async (request) => {
      switch (request.url) {
        case "https://github.com/login/oauth/access_token": {
          const form = new URLSearchParams(await request.text());
          assert.equal(form.get("redirect_uri"), origin + "/login/github/callback");
          assert.equal(hash(form.get("code_verifier")).toString("base64url"), challenge);
          return Response.json({ access_token: "fixture-token" });
        }
        case "https://api.github.com/user":
          assert.equal(request.headers.get("Authorization"), "Bearer fixture-token");
          return Response.json({ id: githubId, login: "owner-" + githubId });
        case "https://api.github.com/applications/fixture/token":
          assert.equal(request.method, "DELETE");
          assert.deepEqual(await request.json(), { access_token: "fixture-token" });
          revoked++;
          return new Response(null, { status: 204 });
        default:
          throw Error("Unexpected upstream " + request.url);
      }
    },
  };
  const runtime = new Miniflare(options);
  t.after(() => runtime.dispose());

  const openDatabase = () =>
    postgres ? new PostgresDatabase(postgresUrl) : runtime.getD1Database("DB");
  const db = await openDatabase();
  if (postgres) {
    t.after(() => db.close());
    const client = new Client({ connectionString: postgresUrl });
    await client.connect();
    try {
      await client.query(
        await readFile(new URL("./postgres/0001_control_plane.sql", import.meta.url), "utf8"),
      );
    } finally {
      await client.end();
    }
  } else {
    const migrations = new URL("./migrations/", import.meta.url);
    for (const file of (await readdir(migrations)).sort()) {
      const schema = await readFile(new URL(file, migrations), "utf8");
      await db.batch(
        schema
          .split(";")
          .filter((sql) => sql.trim())
          .map((sql) => db.prepare(sql)),
      );
    }
  }

  function http(path, options = {}) {
    return runtime.dispatchFetch(origin + path, { redirect: "manual", ...options });
  }

  function post(path, data, headers = {}) {
    return http(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(data),
    });
  }

  async function owner(id) {
    githubId = id;
    const start = await http("/login/github");
    assert.equal(start.status, 303);
    const target = new URL(start.headers.get("location"));
    assert.equal(target.searchParams.get("code_challenge_method"), "S256");
    challenge = target.searchParams.get("code_challenge");
    const url = "/login/github/callback?code=fixture&state=" + target.searchParams.get("state");
    await status(http(url), 401);
    const finish = await http(url, {
      headers: { Cookie: start.headers.getSetCookie()[0].split(";")[0] },
    });
    assert.equal(finish.status, 303, await finish.text());
    assert.equal(finish.headers.get("location"), "/devices");
    await status(
      http(url, { headers: { Cookie: start.headers.getSetCookie()[0].split(";")[0] } }),
      401,
    );
    const cookie = finish.headers
      .getSetCookie()
      .find((value) => value.startsWith("__Host-howl-owner="));
    assert.match(cookie, /Secure; HttpOnly; SameSite=Strict/);
    return { Cookie: cookie.split(";")[0], Origin: origin };
  }

  async function link(identity, name, headers) {
    const link = await status(post("/v1/device-links", { peer: identity.peer, name }), 201);
    const viewed = await status(
      post("/api/device-links/view", { secret: link.secret }, headers),
      200,
    );
    assert.equal(viewed.fingerprint, identity.fingerprint);
    return link;
  }

  async function poll(identity, link, state, candidate) {
    const value = candidate ? Buffer.from(JSON.stringify(candidate)) : empty;
    const result = await status(
      post("/v1/device-links/" + link.id + "/poll", {
        nonce: link.nonce,
        signature: proof(identity, link.id, "device-link", link.nonce, null, value),
        candidate,
      }),
      200,
    );
    assert.equal(result.state, state);
    link.nonce = result.nonce ?? link.nonce;
    return result;
  }

  async function approve(identity, link, headers) {
    const waiting = await poll(identity, link, "waiting");
    const genesis = bytes(waiting.authority[0]).subarray(0, -128);
    const designation = bytes(waiting.designation).subarray(0, -128);
    const cert = bytes(identity.peer);
    const body = Buffer.concat([
      Buffer.from("howl/identity/v1/device\0"),
      hash(genesis),
      hash(designation),
      bytes(identity.id),
      u64(1),
      cert.subarray(33, 129),
    ]);
    await status(
      post(
        "/api/device-links/decide",
        {
          secret: link.secret,
          device: identity.id,
          fingerprint: identity.fingerprint,
          decision: "approve",
        },
        headers,
      ),
      200,
    );
    identity.credentials = (
      await poll(identity, link, "approved", {
        peer: identity.peer,
        proof: hex(identity.sign(body)),
      })
    ).credentials;
  }

  async function signed(identity, path, operation, params, { token, nonce, proofBody } = {}) {
    const creds = identity.credentials;
    const access = token ?? creds.access_token;
    const auth = { Authorization: "Bearer " + access };
    const challenge =
      nonce ?? (await status(post("/v1/auth/challenge", { operation }, auth), 200)).nonce;
    const raw =
      params === undefined
        ? empty
        : Buffer.isBuffer(params)
          ? params
          : Buffer.from(JSON.stringify(params));
    const sig = proof(identity, creds.session.id, operation, challenge, access, proofBody ?? raw);
    return http(path, {
      method: params === undefined ? "GET" : "POST",
      headers: {
        ...auth,
        "Howl-Nonce": challenge,
        "Howl-Signature": sig,
        "Content-Type": Buffer.isBuffer(params) ? "application/octet-stream" : "application/json",
      },
      ...(params === undefined ? {} : { body: raw }),
    });
  }

  const ownerHeaders = await owner(42);
  const anotherHeaders = await owner(43);
  assert.equal(revoked, 2);
  const alice = device();
  const bob = device();
  let bobLink;
  const stranger = device();

  await t.test(
    "real dashboard routes, scoped approvals and signed network enrollment",
    async () => {
      const home = await http("/devices");
      assert.match(await home.text(), /Pending requests/);
      assert.equal((await http("/assets/devices.js")).status, 200);
      const aliceLink = await link(alice, "Mac mini", ownerHeaders);
      bobLink = await link(bob, "Agentbox", ownerHeaders);
      const strangerLink = await link(stranger, "Outside network", anotherHeaders);
      await status(
        post("/api/device-links/view", { secret: aliceLink.secret }, anotherHeaders),
        404,
      );
      await status(
        post(
          "/api/devices/approve",
          { device: alice.id, fingerprint: alice.fingerprint },
          anotherHeaders,
        ),
        404,
      );
      await status(
        post(
          "/api/devices/approve",
          { device: alice.id, fingerprint: alice.fingerprint },
          { ...ownerHeaders, Origin: "https://other.test" },
        ),
        403,
      );
      assert.deepEqual(
        (await status(http("/api/devices", { headers: ownerHeaders }), 200)).pending
          .map((device) => device.name)
          .sort(),
        ["Agentbox", "Mac mini"],
      );
      await approve(alice, aliceLink, ownerHeaders);
      await approve(bob, bobLink, ownerHeaders);
      await approve(stranger, strangerLink, anotherHeaders);
      const { snapshot, network, device_names } = await status(
        signed(alice, "/v1/network", "network-read"),
        200,
      );
      assert.deepEqual(device_names, { [alice.id]: "Mac mini", [bob.id]: "Agentbox" });
      assert.equal(snapshot.devices.length, 2);
      assert.equal(snapshot.rosters.length, 2);
      assert.deepEqual(
        snapshot.devices.map((device) => device.peer),
        [alice.peer, bob.peer],
      );
      alice.network = { ...snapshot, channel: network };
      const details = await status(http("/api/devices/" + bob.id, { headers: ownerHeaders }), 200);
      assert.equal(details.endpoint_id, bob.peer.slice(130, 194));
      assert.equal(details.network_name, "owner-42");
      await status(http("/api/devices/" + bob.id, { headers: anotherHeaders }), 404);
      await status(
        post(
          "/api/devices/" + bob.id + "/name",
          { name: "Wrong", fingerprint: alice.fingerprint },
          ownerHeaders,
        ),
        404,
      );
      const renamed = await status(
        post(
          "/api/devices/" + bob.id + "/name",
          { name: "Linux device", fingerprint: bob.fingerprint },
          ownerHeaders,
        ),
        200,
      );
      assert.equal(renamed.name, "Linux device");
      const renamedView = await status(signed(alice, "/v1/network", "network-read"), 200);
      assert.equal(renamedView.device_names[bob.id], "Linux device");
      assert.deepEqual(renamedView.snapshot, snapshot);
      await db
        .prepare("UPDATE control_members SET name = NULL WHERE github_id = ? AND device = ?")
        .bind(43, stranger.id)
        .run();
      const unnamedView = await status(signed(stranger, "/v1/network", "network-read"), 200);
      assert.deepEqual(unnamedView.device_names, {});
      assert.equal(unnamedView.snapshot.devices[0].peer, stranger.peer);
      const unwanted = device();
      const rejected = await link(unwanted, "Declined", ownerHeaders);
      await status(
        post(
          "/api/devices/deny",
          { device: unwanted.id, fingerprint: unwanted.fingerprint },
          ownerHeaders,
        ),
        200,
      );
      await poll(unwanted, rejected, "denied");
      const retry = await link(unwanted, "Declined retry", ownerHeaders);
      await poll(unwanted, retry, "denied");
    },
  );

  await t.test(
    "iroh hints are signed, account-scoped and reported on the device page",
    async () => {
      const route = hint(alice, Date.now());
      const path = "/v1/discovery/hints";
      const forged = Buffer.from(route);
      forged[100] ^= 1;
      await status(
        signed(alice, path, "discovery-write", Buffer.concat([bytes(alice.peer), forged])),
        401,
      );
      await status(
        signed(alice, path, "discovery-write", Buffer.concat([bytes(alice.peer), route])),
        204,
      );
      const lookup = await signed(bob, path + "/" + alice.id, "discovery-read", undefined, {
        proofBody: bytes(alice.id),
      });
      assert.equal(lookup.status, 200);
      assert.deepEqual(Buffer.from(await lookup.arrayBuffer()), route);
      await status(
        signed(stranger, path + "/" + alice.id, "discovery-read", undefined, {
          proofBody: bytes(alice.id),
        }),
        401,
      );
      const v2 = "/v2/discovery/hints";
      const routes = routeSet(alice, route, "https://example.test/");
      const invalidRelay = routeSet(alice, route, "https://[broken/");
      await status(
        signed(alice, v2, "discovery-write", Buffer.concat([bytes(alice.peer), invalidRelay])),
        400,
      );
      const forgedSet = Buffer.from(routes);
      forgedSet[forgedSet.length - 1] ^= 1;
      await status(
        signed(alice, v2, "discovery-write", Buffer.concat([bytes(alice.peer), forgedSet])),
        401,
      );
      await status(
        signed(alice, v2, "discovery-write", Buffer.concat([bytes(alice.peer), routes])),
        204,
      );
      const found = await signed(bob, v2 + "/" + alice.id, "discovery-read", undefined, {
        proofBody: bytes(alice.id),
      });
      assert.equal(found.status, 200);
      assert.deepEqual(Buffer.from(await found.arrayBuffer()), routes);
      await status(
        signed(stranger, v2 + "/" + alice.id, "discovery-read", undefined, {
          proofBody: bytes(alice.id),
        }),
        401,
      );
      await status(
        signed(alice, "/v1/discovery/status", "mesh-status", [{ device: bob.id, kind: "direct" }]),
        204,
      );
      const view = await status(http("/api/devices/" + alice.id, { headers: ownerHeaders }), 200);
      assert.equal(view.online, true);
      assert.equal(view.route.port, 41019);
      assert.deepEqual(view.connections, [
        { device: bob.id, kind: "direct", name: "Linux device" },
      ]);
      assert.deepEqual(view.discovery.addresses, [
        { ip: "100.64.1.5", port: 41019 },
        { ip: "192.168.8.4", port: 41019 },
        { ip: "2001:db8::7", port: 55149 },
      ]);
      assert.equal(view.discovery.relay, "https://example.test/");
      const details = (device, headers = ownerHeaders) =>
        http("/api/devices/" + device.id, { headers });
      await status(details(alice, anotherHeaders), 404);

      const stats = {
        home_relay: "https://home.example.test/",
        paths: [
          {
            device: bob.id,
            kind: "direct",
            direct_rtt_us: 875,
            relay_rtt_us: 246000,
            relay: "https://peer.example.test/",
          },
        ],
      };
      const statusPath = "/v2/discovery/status";
      await status(
        signed(alice, statusPath, "mesh-status", {
          ...stats,
          home_relay: "http://example.test/",
        }),
        400,
      );
      await status(
        signed(alice, statusPath, "mesh-status", {
          ...stats,
          paths: [{ ...stats.paths[0], direct_rtt_us: -1 }],
        }),
        400,
      );
      await status(signed(alice, statusPath, "mesh-status", stats), 204);
      const measured = await status(details(alice), 200);
      assert.equal(measured.home_relay, stats.home_relay);
      assert.deepEqual(measured.connections, [{ ...stats.paths[0], name: "Linux device" }]);
      await db
        .prepare("UPDATE control_mesh_status SET seen_at = unixepoch() - 36 WHERE device = ?")
        .bind(alice.id)
        .run();
      const offline = await status(details(alice), 200);
      assert.equal(offline.home_relay, undefined);
      assert.deepEqual(offline.connections, []);
      assert.deepEqual(offline.discovery, view.discovery);

      const relayOnly = routeSet(bob, hint(bob, Date.now()), "https://only.example.test/", []);
      await status(
        signed(bob, v2, "discovery-write", Buffer.concat([bytes(bob.peer), relayOnly])),
        204,
      );
      const routeOnly = await status(details(bob), 200);
      assert.deepEqual(routeOnly.discovery.addresses, []);
      assert.equal(routeOnly.discovery.relay, "https://only.example.test/");

      await db
        .prepare("UPDATE control_route_sets SET expires_at = 0 WHERE device = ?")
        .bind(alice.id)
        .run();
      const legacy = await status(details(alice), 200);
      assert.deepEqual(legacy.discovery.addresses, [{ ip: "100.64.1.5", port: 41019 }]);
      await db
        .prepare("UPDATE control_route_hints SET expires_at = 0 WHERE device = ?")
        .bind(alice.id)
        .run();
      const expired = await status(details(alice), 200);
      assert.equal(expired.discovery, undefined);
      assert.ok(expired.last_route_at);
      assert.equal(
        await db.prepare("SELECT COUNT(*) AS n FROM control_mailbox_envelopes").first("n"),
        0,
      );
    },
  );

  await t.test("mailbox requires owner opt-in and acknowledges ciphertext once", async () => {
    const fetchPage = { after: 0, limit: 16 };
    const frame = signedFrame(alice, bob, alice.network);
    const deposit = { recipient: bob.id, ciphertext: frame.ciphertext };
    const endpoint = "/v1/mailbox/settings";
    await status(signed(alice, "/v1/mailbox/deposit", "mailbox-deposit", deposit), 403);
    await status(
      post(
        "/api/mailbox/settings",
        { enabled: true },
        { ...ownerHeaders, Origin: "https://other.test" },
      ),
      403,
    );
    await status(post("/api" + endpoint, { enabled: true }, ownerHeaders), 404);
    assert.deepEqual(
      await status(post("/api/mailbox/settings", { enabled: true }, ownerHeaders), 200),
      { enabled: true },
    );
    const deposits = await Promise.all([
      signed(alice, "/v1/mailbox/deposit", "mailbox-deposit", deposit),
      signed(alice, "/v1/mailbox/deposit", "mailbox-deposit", deposit),
    ]);
    assert.deepEqual(deposits.map(({ status }) => status).sort(), [201, 204]);
    const mailbox = await status(signed(bob, "/v1/mailbox/fetch", "mailbox-fetch", fetchPage), 200);
    assert.equal(mailbox.envelopes.length, 1);
    assert.equal(mailbox.envelopes[0].ciphertext, frame.ciphertext);
    const ack = { message: frame.message, digest: mailbox.envelopes[0].digest };
    await status(signed(alice, "/v1/mailbox/ack", "mailbox-ack", ack), 404);
    await status(signed(bob, "/v1/mailbox/ack", "mailbox-ack", ack), 204);
    assert.deepEqual(
      await status(signed(bob, "/v1/mailbox/fetch", "mailbox-fetch", fetchPage), 200),
      { envelopes: [], next: null },
    );
    assert.deepEqual(
      await status(post("/api/mailbox/settings", { enabled: false }, ownerHeaders), 200),
      { enabled: false },
    );
    await status(signed(bob, "/v1/mailbox/fetch", "mailbox-fetch", fetchPage), 403);
  });

  await t.test("native challenges are single-use and refresh rotates credentials", async () => {
    const credential = alice.credentials;
    const headers = { Authorization: "Bearer " + credential.access_token };
    const { nonce } = await status(
      post("/v1/auth/challenge", { operation: "session" }, headers),
      200,
    );
    const replays = await Promise.all([
      signed(alice, "/v1/auth/session", "session", undefined, { nonce }),
      signed(alice, "/v1/auth/session", "session", undefined, { nonce }),
    ]);
    assert.deepEqual(replays.map(({ status }) => status).sort(), [200, 401]);
    const refresh = async (token) => {
      const bearer = { Authorization: "Bearer " + token };
      const { nonce } = await status(
        post("/v1/auth/challenge", { operation: "refresh" }, bearer),
        200,
      );
      return post(
        "/v1/auth/refresh",
        {
          nonce,
          signature: proof(alice, credential.session.id, "refresh", nonce, token),
        },
        bearer,
      );
    };
    const fresh = await status(refresh(credential.refresh_token), 200);
    assert.notEqual(fresh.refresh_token, credential.refresh_token);
    await status(refresh(credential.refresh_token), 401);
    await status(
      post(
        "/v1/auth/challenge",
        { operation: "session" },
        { Authorization: "Bearer " + fresh.access_token },
      ),
      401,
    );
  });

  await t.test("owner revocation survives credential refresh and device reconnect", async () => {
    const keeper = device();
    await approve(keeper, await link(keeper, "Keeper", ownerHeaders), ownerHeaders);
    const pending = await link(bob, "Existing link", ownerHeaders);
    const route = "/api/devices/" + bob.id + "/revoke";
    const input = { fingerprint: bob.fingerprint };
    await status(post(route, input, anotherHeaders), 404);
    await status(post(route, input, { ...ownerHeaders, Origin: "https://other.test" }), 403);
    await status(post(route, { fingerprint: keeper.fingerprint }, ownerHeaders), 404);
    const before = (await status(signed(keeper, "/v1/network", "network-read"), 200)).snapshot;
    const access = { Authorization: "Bearer " + bob.credentials.access_token };
    const refresh = { Authorization: "Bearer " + bob.credentials.refresh_token };
    const { nonce } = await status(
      post("/v1/auth/challenge", { operation: "session" }, access),
      200,
    );
    await status(post("/api/mailbox/settings", { enabled: true }, ownerHeaders), 200);
    const outbound = signedFrame(bob, keeper, alice.network);
    const inbound = signedFrame(keeper, bob, alice.network);
    await status(
      signed(bob, "/v1/mailbox/deposit", "mailbox-deposit", {
        recipient: keeper.id,
        ciphertext: outbound.ciphertext,
      }),
      201,
    );
    await status(
      signed(keeper, "/v1/mailbox/deposit", "mailbox-deposit", {
        recipient: bob.id,
        ciphertext: inbound.ciphertext,
      }),
      201,
    );

    assert.deepEqual(await status(post(route, input, ownerHeaders), 200), { state: "revoked" });
    await status(post(route, input, ownerHeaders), 200);
    const detail = await status(http("/api/devices/" + bob.id, { headers: ownerHeaders }), 200);
    assert.equal(detail.state, "revoked");
    assert.equal(detail.discovery, undefined);
    assert.deepEqual(detail.connections, []);
    await status(signed(bob, "/v1/auth/session", "session", undefined, { nonce }), 401);
    await status(post("/v1/auth/challenge", { operation: "network-read" }, access), 401);
    await status(post("/v1/auth/challenge", { operation: "refresh" }, refresh), 401);
    await status(
      signed(keeper, "/v1/discovery/hints/" + bob.id, "discovery-read", undefined, {
        proofBody: bytes(bob.id),
      }),
      401,
    );
    bobLink.nonce = (
      await status(http("/v1/device-links/" + bobLink.id + "/challenge"), 200)
    ).nonce;
    await poll(bob, bobLink, "denied");
    await poll(bob, pending, "denied");
    await poll(bob, await link(bob, "Reconnect", ownerHeaders), "denied");
    await status(post("/api/devices/approve", { ...input, device: bob.id }, ownerHeaders), 409);
    assert.equal(
      await db.prepare("SELECT COUNT(*) AS count FROM control_mailbox_envelopes").first("count"),
      0,
    );

    const { snapshot: after, device_names } = await status(
      signed(keeper, "/v1/network", "network-read"),
      200,
    );
    assert.equal(device_names[bob.id], undefined);
    assert.ok(!after.devices.some((device) => device.peer === bob.peer));
    assert.deepEqual(after.rosters.slice(0, -1), before.rosters);
    const roster = bytes(after.rosters.at(-1));
    const epoch = Buffer.byteLength("howl/identity/v1/roster\0") + 128;
    assert.equal(roster.readBigUInt64BE(epoch), BigInt(after.rosters.length));
    const replacement = device();
    await approve(replacement, await link(replacement, "Replacement", ownerHeaders), ownerHeaders);
    const joined = (await status(signed(replacement, "/v1/network", "network-read"), 200)).snapshot;
    assert.deepEqual(joined.rosters.slice(0, -1), after.rosters);
    assert.ok(!joined.devices.some((device) => device.peer === bob.peer));
  });

  await t.test(
    "an owner can restore the designated signer after the Worker loses its state key",
    async () => {
      const headers = await owner(44);
      const established = device();
      await approve(established, await link(established, "Established", headers), headers);
      const before = await status(signed(established, "/v1/network", "network-read"), 200);
      const stored = async () =>
        (postgres ? db : await openDatabase())
          .prepare("SELECT signer, recovery, snapshot FROM control_networks WHERE github_id = 44")
          .first();
      const original = await stored();
      await db
        .prepare("UPDATE control_networks SET signer = ? WHERE github_id = 44")
        .bind(original.signer.split(".").at(-1))
        .run();

      const rotated = randomId();
      await runtime.setOptions({
        ...options,
        bindings: {
          ...options.bindings,
          CONTROL_STATE_KEY: rotated,
          CONTROL_STATE_PREVIOUS_KEY: options.bindings.CONTROL_STATE_KEY,
        },
      });
      const backup = "/api/network/recovery/backup";
      const restore = "/api/network/recovery/restore";
      const key = { recovery_key: randomId() };
      await status(post(backup, key, { Origin: origin }), 401);
      await status(post(backup, key, { ...headers, Origin: "https://other.test" }), 403);
      await status(post(restore, key, headers), 409);
      assert.deepEqual(await status(post(backup, key, headers), 201), { configured: true });
      await status(post(backup, key, headers), 200);
      await status(post(backup, { recovery_key: randomId() }, headers), 403);
      const saved = await stored();
      assert.match(saved.signer, /^v1\.[0-9a-f]{64}\.[0-9a-f]+$/);
      assert.notEqual(saved.signer.split(".")[1], original.signer.split(".")[1]);
      assert.match(saved.recovery, /^[0-9a-f]{120}$/);
      assert.equal(saved.snapshot, original.snapshot);
      assert.ok(!JSON.stringify(saved).includes(key.recovery_key));
      assert.equal((await status(http("/api/devices", { headers }), 200)).key_recovery, true);
      assert.equal(
        (await status(http("/api/devices", { headers: anotherHeaders }), 200)).key_recovery,
        false,
      );

      await runtime.setOptions({
        ...options,
        bindings: { ...options.bindings, CONTROL_STATE_KEY: randomId() },
      });
      const revoke = "/api/devices/" + established.id + "/revoke";
      const fingerprint = { fingerprint: established.fingerprint };
      await status(post(revoke, fingerprint, headers), 503);
      await status(post(restore, key, anotherHeaders), 409);
      await status(post(restore, { recovery_key: randomId() }, headers), 403);
      assert.deepEqual(await stored(), saved);
      assert.deepEqual(await status(post(restore, key, headers), 200), { configured: true });
      const recovered = await stored();
      assert.equal(recovered.recovery, saved.recovery);
      assert.equal(recovered.snapshot, saved.snapshot);
      assert.notEqual(recovered.signer.split(".")[1], saved.signer.split(".")[1]);
      const after = await status(signed(established, "/v1/network", "network-read"), 200);
      assert.deepEqual(after, before);

      const joined = device();
      await approve(joined, await link(joined, "After recovery", headers), headers);
      await status(post(revoke, fingerprint, headers), 200);
      const current = await status(signed(joined, "/v1/network", "network-read"), 200);
      assert.equal(current.founder, before.founder);
      assert.equal(current.network, before.network);
      assert.equal(current.snapshot.designation, before.snapshot.designation);
      assert.deepEqual(current.snapshot.rosters.slice(0, 1), before.snapshot.rosters);
      assert.deepEqual(
        current.snapshot.devices.map(({ peer }) => peer),
        [joined.peer],
      );
    },
  );
}

test("Native publishing Worker (D1)", (t) => verifyWorker(t));
const postgresUrl = process.env.HOWL_TEST_POSTGRES_URL;
if (postgresUrl) test("Native publishing Worker (Postgres)", (t) => verifyWorker(t, postgresUrl));
