const svgNS = "http://www.w3.org/2000/svg";

function svg(tag, attributes) {
  const node = document.createElementNS(svgNS, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  return node;
}

function deviceURL(device) {
  return "/devices/" + encodeURIComponent(device.id);
}

function deviceLink(device) {
  const link = document.createElement("a");
  link.className = "device-name";
  link.href = deviceURL(device);
  link.dir = "auto";
  link.textContent = device.name;
  return link;
}

function presence(device) {
  if (device.online) return "Online";
  return device.last_seen_at ? "No recent report" : "Never reported";
}

function draw(diagram, devices) {
  const width = 640;
  const columns = 4;
  const height = Math.ceil(devices.length / columns) * 92;
  const positions = new Map(devices.map((device, index) => {
    const row = Math.floor(index / columns);
    const size = Math.min(columns, devices.length - row * columns);
    return [device.id, {x: width * (index % columns + 1) / (size + 1), y: row * 92 + 35}];
  }));
  const paths = new Map();
  for (const source of devices) {
    for (const path of source.connections) {
      const [first, second] = [source.id, path.device].sort();
      const key = [first, second, path.kind].join("/");
      if (!positions.has(second) || !positions.has(first) || paths.has(key)) continue;
      const a = positions.get(first);
      const b = positions.get(second);
      const length = Math.hypot(b.x - a.x, b.y - a.y);
      if (!length) continue;
      const offset = (path.kind === "direct" ? 1 : -1) * 12 / length;
      const midX = (a.x + b.x) / 2 + (b.y - a.y) * offset;
      const midY = (a.y + b.y) / 2 - (b.x - a.x) * offset;
      paths.set(key, svg("path", {
        d: `M ${a.x} ${a.y} Q ${midX} ${midY} ${b.x} ${b.y}`,
        class: "mesh-path mesh-path-" + path.kind,
      }));
    }
  }
  const nodes = devices.map(device => {
    const {x, y} = positions.get(device.id);
    const link = svg("a", {href: deviceURL(device), "aria-label": `${device.name}, ${presence(device)}`});
    const title = svg("title", {});
    title.textContent = `${device.name} · ${presence(device)}`;
    const dot = svg("circle", {cx: x, cy: y, r: 6, class: device.online ? "mesh-node online" : "mesh-node"});
    const label = svg("text", {x, y: y + 26, "text-anchor": "middle"});
    const letters = Array.from(device.name);
    label.textContent = letters.length > 16 ? letters.slice(0, 15).join("") + "…" : device.name;
    link.append(title, dot, label);
    return link;
  });
  diagram.setAttribute("viewBox", `0 0 ${width} ${height}`);
  diagram.replaceChildren(...paths.values(), ...nodes);
}

function renderList(list, devices) {
  const byID = new Map(devices.map(device => [device.id, device]));
  list.replaceChildren(...devices.map(device => {
    const item = document.createElement("li");
    const summary = document.createElement("div");
    summary.className = "mesh-device-summary";
    const status = document.createElement("span");
    status.dataset.state = device.online ? "online" : "unknown";
    status.textContent = presence(device);
    summary.append(deviceLink(device), status);
    if (device.last_seen_at) {
      const lastSeen = document.createElement("time");
      lastSeen.dateTime = device.last_seen_at;
      lastSeen.textContent = "Reported " + new Date(device.last_seen_at).toLocaleString();
      summary.append(lastSeen);
    }
    const links = document.createElement("ul");
    for (const connection of device.connections) {
      const peer = byID.get(connection.device);
      if (!peer) continue;
      const row = document.createElement("li");
      const metrics = document.createElement("span");
      const values = [["Direct", connection.direct_rtt_us], ["Relay", connection.relay_rtt_us]];
      const latency = values.filter(([, value]) => value != null)
        .map(([label, value]) => `${label} ${(value / 1000).toFixed(1)} ms`);
      metrics.textContent = [connection.kind === "direct" ? "Direct path" : "Relay path", ...latency].join(" · ");
      row.append(deviceLink(peer), metrics);
      links.append(row);
    }
    item.append(summary, links);
    return item;
  }));
}

export function installMeshMap(request) {
  const section = document.getElementById("mesh-map");
  const dashboard = document.getElementById("dashboard");
  const status = document.getElementById("mesh-map-status");
  const content = document.getElementById("mesh-map-content");
  const diagram = document.getElementById("mesh-map-diagram");
  const list = document.getElementById("mesh-map-devices");
  let loading = false;
  let rendered = "";

  async function refresh() {
    if (loading || !section.open || document.hidden || dashboard.hidden || content.contains(document.activeElement)) return;
    loading = true;
    if (!rendered) status.textContent = "Loading mesh reports…";
    try {
      const response = await request("/api/devices/mesh");
      if (!response.ok) throw new Error();
      const devices = await response.json();
      if (!section.open || dashboard.hidden) return;
      const next = JSON.stringify(devices);
      if (next !== rendered) {
        if (devices.length) draw(diagram, devices);
        renderList(list, devices);
        rendered = next;
      }
      content.hidden = !devices.length;
      status.textContent = devices.length ? "" : "Devices appear here after approval.";
    } catch {
      if (dashboard.hidden) return;
      content.hidden = true;
      status.textContent = "Could not load mesh reports. Howl will retry shortly.";
    } finally {
      loading = false;
    }
  }

  section.addEventListener("toggle", () => {
    if (section.open) refresh();
    else {
      rendered = "";
      content.hidden = true;
      diagram.replaceChildren();
      list.replaceChildren();
    }
  });
  document.addEventListener("visibilitychange", refresh);
  setInterval(refresh, 10000);
}
