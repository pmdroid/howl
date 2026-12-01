import SwiftUI

private func reportDate(_ value: String) -> String {
    (try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(value))?.formatted(date: .abbreviated, time: .standard) ?? value
}

private func presence(_ online: Bool?, _ lastSeen: String?) -> String {
    if online == true { return "Online" }
    return lastSeen == nil ? "Never reported" : "No recent report"
}

struct NetworkDeviceDetails: View {
    let client: DashboardClient
    let device: ManagedDevice
    let changed: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var details: ManagedDeviceDetails?
    @State private var issue: String?
    @State private var name = ""
    @State private var renaming = false
    @State private var saving = false

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(details?.name ?? device.label).font(.title2.bold())
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }.padding(18)
            rule()
            ScrollView {
                VStack(alignment: .leading, spacing: 13) {
                    if let issue { Text(issue).foregroundStyle(Theme.warning) }
                    if let details { display(details) }
                    else if issue == nil { ProgressView("Loading device…") }
                    else { Button("Try again") { Task { await load() } } }
                }.padding(18).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .frame(minWidth: 500, idealWidth: 560, minHeight: 450, idealHeight: 625)
        .task {
            while !Task.isCancelled {
                await load()
                try? await Task.sleep(for: .seconds(12))
            }
        }
    }

    private func display(_ view: ManagedDeviceDetails) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if renaming {
                HStack {
                    TextField("Device name", text: $name).textFieldStyle(.roundedBorder)
                    Button("Save name") { rename(view) }.buttonStyle(HowlButton(primary: true))
                        .disabled(saving || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    Button("Cancel") { renaming = false }.disabled(saving)
                }
            } else {
                Button("Rename device", systemImage: "pencil") { name = view.name; renaming = true }
                    .buttonStyle(HowlButton())
            }
            LabeledContent("Membership", value: view.state.capitalized)
            LabeledContent("Mesh status", value: presence(view.online, view.last_seen_at))
            if let seen = view.last_seen_at { LabeledContent("Last seen", value: reportDate(seen)) }
            if let date = view.requested_at { LabeledContent("Requested", value: reportDate(date)) }
            if let date = view.approved_at { LabeledContent("Approved", value: reportDate(date)) }
            DeviceValue(label: "Fingerprint", value: view.fingerprint)
            DeviceValue(label: "Device ID", value: view.id)
            if let name = view.network_name { LabeledContent("Network name", value: name) }
            DeviceValue(label: "Network ID", value: view.network_id)
            Divider()
            Text("Iroh connection").font(.headline)
            DeviceValue(label: "Endpoint ID", value: view.endpoint_id)
            if let relay = view.home_relay { DeviceValue(label: "Connected relay", value: relay) }
            if let discovery = view.discovery {
                if !discovery.addresses.isEmpty { DeviceValue(label: "Advertised addresses", value: discovery.addresses.joined(separator: "\n")) }
                if let relay = discovery.relay { DeviceValue(label: "Advertised relay", value: relay) }
                LabeledContent("Addresses expire", value: reportDate(discovery.expires_at))
            } else if let route = view.route {
                DeviceValue(label: "Advertised IP", value: route.ip)
                LabeledContent("UDP port", value: String(route.port))
                LabeledContent("Address expires", value: reportDate(route.expires_at))
            } else {
                LabeledContent("Discovery address", value: view.last_route_at == nil ? "No address published" : "Address expired")
            }
            if let updated = view.last_route_at { LabeledContent("Last address update", value: reportDate(updated)) }
            Text("Peer connections").font(.headline)
            if view.connections.isEmpty { Text("No recent peer links.").foregroundStyle(Theme.muted) }
            ForEach(Array(view.connections.enumerated()), id: \.offset) { _, path in
                VStack(alignment: .leading, spacing: 3) {
                    LabeledContent(path.name ?? String(path.device.prefix(12)), value: path.summary)
                    if let relay = path.relay { DeviceValue(label: "Relay", value: relay) }
                }
            }
        }
    }

    private var path: String { "api/devices/\(device.id)" }

    private func load() async {
        guard !saving else { return }
        do {
            let loaded: ManagedDeviceDetails = try await client.get(path)
            if !Task.isCancelled, !saving { details = loaded; issue = nil }
        } catch { if !Task.isCancelled, !saving { issue = error.localizedDescription } }
    }

    private func rename(_ view: ManagedDeviceDetails) {
        saving = true
        Task {
            defer { saving = false }
            do {
                details = try await client.post(path + "/name", ["fingerprint": view.fingerprint, "name": name])
                renaming = false
                issue = nil
                changed()
            } catch { issue = error.localizedDescription }
        }
    }
}

struct MeshMap: View {
    let client: DashboardClient
    let refresh: Int
    let select: (String) -> Void
    @State private var expanded = false
    @State private var devices: [MeshDevice]?
    @State private var issue: String?

    var body: some View {
        DisclosureGroup("Mesh map", isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 10) {
                if let issue { Text(issue).foregroundStyle(Theme.warning) }
                if let devices, issue == nil {
                    if devices.isEmpty { Text("No approved devices to map.").foregroundStyle(Theme.muted) }
                    else { topology(devices) }
                } else if issue == nil {
                    ProgressView("Loading mesh reports…")
                }
            }.padding(.top, 10)
        }
        .font(.headline)
        .task(id: expanded ? refresh : nil) {
            guard expanded else { return }
            while !Task.isCancelled {
                do {
                    let latest: [MeshDevice] = try await client.get("api/devices/mesh")
                    if !Task.isCancelled { devices = latest; issue = nil }
                } catch { if !Task.isCancelled { issue = error.localizedDescription } }
                try? await Task.sleep(for: .seconds(10))
            }
        }
    }

    private func topology(_ devices: [MeshDevice]) -> some View {
        let names = Dictionary(uniqueKeysWithValues: devices.map { ($0.id, $0.name) })
        return VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 14) {
                Label("Direct", systemImage: "minus").foregroundStyle(Theme.green)
                Label("Relay", systemImage: "ellipsis").foregroundStyle(Theme.purple)
                Text("Recent peer reports").foregroundStyle(Theme.muted)
            }.font(.caption)
            diagram(devices)
            ForEach(devices) { device in
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Button(device.name) { select(device.id) }.buttonStyle(.link)
                        Text(presence(device.online, device.last_seen_at))
                            .foregroundStyle(device.online == true ? Theme.green : Theme.muted)
                        if let stamp = device.last_seen_at { Text(reportDate(stamp)).foregroundStyle(Theme.muted) }
                    }
                    ForEach(Array(device.connections.enumerated()), id: \.offset) { _, link in
                        if let name = names[link.device] {
                            HStack {
                                Button(name) { select(link.device) }.buttonStyle(.link)
                                Text(link.summary).foregroundStyle(Theme.muted)
                            }.padding(.leading, 12)
                        }
                    }
                }.font(.callout)
            }
        }
    }

    private func diagram(_ devices: [MeshDevice]) -> some View {
        let columns = 4
        return GeometryReader { proxy in
            let positions = Dictionary(uniqueKeysWithValues: devices.enumerated().map { index, device in
                let row = index / columns
                let count = min(columns, devices.count - row * columns)
                return (device.id, CGPoint(x: proxy.size.width * CGFloat(index % columns + 1) / CGFloat(count + 1), y: CGFloat(row * 64 + 20)))
            })
            Canvas { context, _ in
                var drawn = Set<String>()
                for device in devices {
                    for connection in device.connections {
                        let pair = [device.id, connection.device].sorted()
                        guard let source = positions[pair[0]], let target = positions[pair[1]], source != target,
                              drawn.insert(pair.joined(separator: "/") + connection.kind).inserted else { continue }
                        let direct = connection.kind == "direct"
                        let distance = hypot(target.x - source.x, target.y - source.y)
                        let offset = (direct ? 12.0 : -12.0) / distance
                        let middle = CGPoint(x: (source.x + target.x) / 2 + (target.y - source.y) * offset,
                                             y: (source.y + target.y) / 2 - (target.x - source.x) * offset)
                        let path = Path { path in path.move(to: source); path.addQuadCurve(to: target, control: middle) }
                        context.stroke(path, with: .color(direct ? Theme.green : Theme.purple),
                                       style: StrokeStyle(lineWidth: 1.5, dash: direct ? [] : [4, 3]))
                    }
                }
            }.accessibilityHidden(true)
            ForEach(devices) { device in
                if let at = positions[device.id] {
                    Button { select(device.id) } label: {
                        VStack(spacing: 6) {
                            Circle().fill(device.online == true ? Theme.green : Theme.panel)
                                .strokeBorder(device.online == true ? Theme.panel : Theme.muted, lineWidth: 1.5)
                                .frame(width: 11, height: 11)
                            Text(device.name).font(.caption).lineLimit(1)
                        }
                        .frame(width: proxy.size.width / 5, height: 40, alignment: .top)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).help(device.name)
                    .position(x: at.x, y: at.y + 14.5)
                }
            }
        }
        .frame(height: CGFloat((devices.count + columns - 1) / columns * 64))
        .background(Theme.panel, in: RoundedRectangle(cornerRadius: 7))
    }
}
