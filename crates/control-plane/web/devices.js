import { deviceName, fillIdentity, resumeKey } from "./device-identity.js";
import { installMeshMap } from "./mesh-map.js";

const element = id => document.getElementById(id);
let busy = false;
let currentView = "";
let mailboxEnabled = false;
const linkPage = location.pathname === "/link";
const secretKey = "howl.deviceLink";
const boundKey = "howl.deviceLinkStarted";
const teamKey = "howl.deviceLinkTeam";
let linkSecret;
let linkBound = false;
let teamLink = false;

function showTeamForm(show) {
  element("join-paths").hidden = show;
  element("join-team-form").hidden = !show;
  element("back-to-join").hidden = teamLink;
  if (!show) element("join-code").value = "";
}

function clearLink() {
  sessionStorage.removeItem(secretKey);
  sessionStorage.removeItem(boundKey);
  sessionStorage.removeItem(teamKey);
  sessionStorage.removeItem(resumeKey);
  linkSecret = null;
  linkBound = false;
  teamLink = false;
  showTeamForm(false);
}

function finishLink(message, failed = false) {
  clearLink();
  element("dashboard").hidden = true;
  element("link-choice").hidden = true;
  element("login").hidden = true;
  element("retry").hidden = true;
  element("pending").replaceChildren();
  element("network").querySelector("code").textContent = "";
  element("status").textContent = failed ? "" : message;
  element("error").textContent = failed ? message : "";
  element("leave-link").textContent = "Return to devices";
}

function prepareLink() {
  const fragment = location.hash.slice(1);
  if (location.hash) {
    history.replaceState(null, "", "/link");
    clearLink();
    const match = /^(team\.)?([0-9a-f]{64})$/.exec(fragment);
    if (match) {
      sessionStorage.setItem(secretKey, match[2]);
      if (match[1]) sessionStorage.setItem(teamKey, "1");
    }
  }
  linkSecret = sessionStorage.getItem(secretKey);
  linkBound = sessionStorage.getItem(boundKey) === "1";
  teamLink = sessionStorage.getItem(teamKey) === "1";
  document.title = "Connect a device · Howl";
  document.querySelector("h1").textContent = teamLink ? "Join a team" : "Connect a device";
  document.querySelector("#login p").textContent = "Sign in with your GitHub account to connect this device.";
  document.querySelector("#requests h2").textContent = "Requesting device";
  element("members").hidden = true;
  element("leave-link").hidden = false;
  for (const link of document.querySelectorAll("#leave-link, .wordmark")) {
    link.addEventListener("click", clearLink);
  }
  element("login").querySelector("a").addEventListener("click", () => sessionStorage.setItem(resumeKey, "1"));
  if (!linkSecret) finishLink("Open the full device link printed by Howl on the requesting device.", true);
}

function signedOut() {
  currentView = "";
  element("network").querySelector("code").textContent = "";
  element("pending").replaceChildren();
  element("approved").replaceChildren();
  element("dashboard").hidden = true;
  element("mesh-map").open = false;
  element("link-choice").hidden = true;
  showTeamForm(false);
  element("logout").hidden = true;
  element("login").hidden = false;
  element("retry").hidden = true;
  element("status").textContent = "";
  element("error").textContent = "";
  element("invite-result").hidden = true;
  element("invite-code").value = "";
}

function deviceRow(device, decideRequest) {
  const row = element("device").content.firstElementChild.cloneNode(true);
  const name = row.querySelector(".device-name");
  name.textContent = deviceName(device);
  name.href = "/devices/" + device.id;
  if (device.github_login) row.querySelector(".github-login").textContent = "@" + device.github_login;
  fillIdentity(row, device);
  const actions = row.querySelector(".actions");
  if (decideRequest) {
    actions.setAttribute("aria-label", "Decision for device " + device.id);
    for (const button of actions.querySelectorAll("button")) {
      button.addEventListener("click", () => run(() => decideRequest(device, button.dataset.action)));
    }
  } else {
    actions.remove();
  }
  return row;
}

function render(view) {
  element("login").hidden = true;
  element("dashboard").hidden = false;
  element("logout").hidden = false;
  element("network").hidden = !view.network;
  element("mesh-map").hidden = !view.network;
  if (!view.network) element("mailbox").hidden = true;
  element("network").querySelector("code").textContent = view.network || "";
  element("transfer").hidden = view.account_managed;
  element("team").hidden = !view.account_managed;
  element("transfer").textContent = view.network
    ? 'To manage approvals here, run howl control transfer "$founder_state" once on the founding device.'
    : "This account uses a manually enrolled network. Manage its devices with the enrollment CLI.";
  element("requests").hidden = !view.account_managed;
  element("pending").replaceChildren(...view.pending.map(device => deviceRow(device, decide)));
  element("empty").hidden = view.pending.length !== 0;
  element("instructions").hidden = view.pending.length === 0;
  element("approved").replaceChildren(...view.approved.map(device => deviceRow(device)));
  element("members").hidden = view.approved.length === 0;
  element("members").querySelector("summary").textContent = "Approved devices (" + view.approved.length + ")";
}

async function request(path, options) {
  const response = await fetch(path, {
    credentials: "same-origin", mode: "same-origin", cache: "no-store",
    signal: AbortSignal.timeout(15000), ...options,
  });
  if (response.status === 401) signedOut();
  return response;
}

async function refresh() {
  if (linkPage) {
    if (linkBound) return loadLink();
    const response = await request("/api/session");
    if (response.status === 401) return;
    if (!response.ok) throw new Error("Could not verify your GitHub sign-in. Try again.");
    const session = await response.json();
    element("link-account").textContent = session.github_login ? "Signed in as @" + session.github_login : "Signed in with GitHub.";
    if (teamLink) showTeamForm(true);
    element("login").hidden = true;
    element("logout").hidden = false;
    element("link-choice").hidden = false;
    element("retry").hidden = true;
    return;
  }
  const response = await request("/api/devices");
  if (response.status === 401) return;
  if (!response.ok) throw new Error("Could not load your network. Try again.");
  const view = await response.json();
  const serialized = JSON.stringify(view);
  if (currentView === "" && view.network && !await mailboxSetting()) return;
  if (currentView !== serialized) {
    render(view);
    currentView = serialized;
  }
  element("retry").hidden = true;
}

async function mailboxSetting(enabled) {
  const options = enabled === undefined ? undefined : {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({enabled}),
  };
  const response = await request("/api/mailbox/settings", options);
  if (response.status === 401) return false;
  if (!response.ok) throw new Error("Could not load the offline mailbox setting.");
  mailboxEnabled = (await response.json()).enabled;
  const button = element("mailbox");
  button.hidden = false;
  button.textContent = mailboxEnabled ? "Disable offline mailbox" : "Enable offline mailbox";
  return true;
}

async function linkRequest(action, fields = {}) {
  const response = await request("/api/device-links/" + action, {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({secret: linkSecret, ...fields}),
  });
  if (response.status === 401) return null;
  if (response.status === 404 || response.status === 410) {
    if (fields.join === "team") {
      element("error").textContent = "This invite is unavailable. Check the code and the GitHub account you signed in with.";
      return null;
    }
    finishLink("This link has expired or is unavailable to this account. Request a new link on the device.", true);
    return null;
  }
  return response;
}

async function loadLink(fields = {}) {
  if (!linkSecret) return;
  const response = await linkRequest("view", fields);
  if (!response) return;
  if (response.status === 409 && fields.join) {
    element("error").textContent = "This device link could not join that network. Request a fresh link from Howl and try again.";
    return;
  }
  if (!response.ok) throw new Error("Could not load this device link. Try again.");
  const view = await response.json();
  element("login").hidden = true;
  element("logout").hidden = false;
  element("retry").hidden = true;
  if (view.state === "approved" || view.state === "denied") {
    finishLink("Device " + view.device.slice(0, 12) + "… " + view.state + ".");
    return;
  }
  if (view.state !== "pending") throw new Error("Could not read the state of this device link. Try again.");
  sessionStorage.setItem(boundKey, "1");
  linkBound = true;
  element("link-choice").hidden = true;
  showTeamForm(false);
  element("dashboard").hidden = false;
  element("empty").hidden = true;
  element("instructions").textContent = view.team
    ? "Waiting for " + (view.network_owner ? "@" + view.network_owner : "the network owner") + " to approve this device. Share the fingerprint with them."
    : "Match the full fingerprint with the one on the requesting device before approving it.";
  element("network").querySelector("code").textContent = view.network;
  const serialized = JSON.stringify(view);
  if (currentView !== serialized) {
    const row = deviceRow({id: view.device, name: view.name, fingerprint: view.fingerprint}, view.team ? null : decideLink);
    row.querySelector(".device-name").removeAttribute("href");
    element("pending").replaceChildren(row);
    currentView = serialized;
  }
}

async function createInvite() {
  element("invite-result").hidden = true;
  element("invite-code").value = "";
  const response = await request("/api/team/invites", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({github_login: element("invite-login").value}),
  });
  if (response.status === 401) return;
  if (!response.ok) {
    element("error").textContent = response.status === 400
      ? "Enter your teammate’s GitHub username."
      : "Could not create an invite. Try again.";
    return;
  }
  const invite = await response.json();
  element("invite-code").value = invite.code;
  element("invite-help").textContent = "Send this code to @" + invite.github_login + ". They open their device link, choose Join a team, and enter the code. It expires in 24 hours.";
  element("invite-result").hidden = false;
}

async function decideLink(device, decision) {
  const response = await linkRequest("decide", {device: device.id, fingerprint: device.fingerprint, decision});
  if (!response) return;
  if (response.status === 409) return loadLink();
  if (!response.ok) throw new Error("Could not save the decision. Try again to check the device link.");
  const result = decision === "approve" ? "approved" : "denied";
  finishLink("Device " + device.id.slice(0, 12) + "… " + result + ".");
}

async function decide(device, action) {
  const response = await request("/api/devices/" + action, {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({device: device.id, fingerprint: device.fingerprint}),
  });
  if (response.status === 401) return;
  if (response.ok) {
    const result = action === "approve" ? "approved" : "denied";
    element("status").textContent = "Device " + device.id.slice(0, 12) + "… " + result + ".";
  } else if ([404, 409].includes(response.status)) {
    element("error").textContent = "This request has changed. Review the latest list.";
  } else {
    throw new Error("Could not save the decision. Refresh to check the request.");
  }
  await refresh();
}

async function run(operation) {
  if (busy) return;
  busy = true;
  const controls = document.querySelectorAll("button");
  for (const button of controls) button.disabled = true;
  element("status").textContent = "";
  element("error").textContent = "";
  try {
    await operation();
  } catch (error) {
    element("error").textContent = error instanceof TypeError || error.name === "TimeoutError"
      ? "Could not reach the control plane. Check your connection and try again."
      : error.message;
    element("retry").hidden = false;
    element("dashboard").hidden = true;
    currentView = "";
  } finally {
    for (const button of controls) button.disabled = false;
    busy = false;
  }
}

element("logout").addEventListener("click", () => run(async () => {
  const response = await request("/logout", {method: "POST"});
  if (!response.ok && response.status !== 401) throw new Error("Could not sign out. Try again.");
  signedOut();
  if (linkPage) {
    clearLink();
    location.replace("/devices");
  }
}));
element("refresh").addEventListener("click", () => run(refresh));
element("join-own").addEventListener("click", () => run(() => loadLink({join: "own"})));
element("join-team").addEventListener("click", () => {
  element("error").textContent = "";
  showTeamForm(true);
  element("join-code").focus();
});
element("back-to-join").addEventListener("click", () => {
  element("error").textContent = "";
  showTeamForm(false);
  element("join-team").focus();
});
element("join-team-form").addEventListener("submit", event => {
  event.preventDefault();
  const code = element("join-code");
  const invite = code.value.trim();
  if (!invite) {
    code.value = "";
    code.reportValidity();
    return;
  }
  run(() => loadLink({join: "team", invite}));
});
element("invite-form").addEventListener("submit", event => {
  event.preventDefault();
  run(createInvite);
});
element("copy-invite").addEventListener("click", () => run(async () => {
  const input = element("invite-code");
  try {
    await navigator.clipboard.writeText(input.value);
    element("status").textContent = "Invite code copied.";
  } catch {
    input.focus();
    input.select();
    element("status").textContent = "Invite code selected for copying.";
  }
}));
element("mailbox").addEventListener("click", () => run(() => mailboxSetting(!mailboxEnabled)));
element("retry").addEventListener("click", () => run(refresh));
if (!linkPage) installMeshMap(request);
window.addEventListener("pageshow", event => {
  if (event.persisted) window.location.reload();
});
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && (!linkPage || linkSecret)) run(refresh);
});
setInterval(() => {
  if (!document.hidden && !element("dashboard").hidden) run(refresh);
}, 15000);
if (linkPage) {
  window.addEventListener("hashchange", () => {
    if (location.hash) location.reload();
  });
  prepareLink();
  if (linkSecret) run(refresh);
} else if (location.pathname === "/devices" && sessionStorage.getItem(resumeKey)) {
  const resume = sessionStorage.getItem(resumeKey);
  sessionStorage.removeItem(resumeKey);
  if (resume === "1" && sessionStorage.getItem(secretKey)) location.replace("/link");
  else if (/^[0-9a-f]{64}$/.test(resume)) location.replace("/devices/" + resume);
  else run(refresh);
} else {
  run(refresh);
}
