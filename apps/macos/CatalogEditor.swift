import SwiftUI

private struct CatalogEntry: Codable, Identifiable {
    var name = ""
    var kind = "mcp"
    var agents: Set<String>?
    var channels: Set<String>?
    var id: String { name }
}

private struct CatalogResponse: Decodable {
    struct Published: Decodable {
        let entry: CatalogEntry
    }
    let entries: [Published]
}

struct CatalogEditor: View {
    let state: WorkspaceState
    @Environment(\.dismiss) private var dismiss
    @State private var channel = ""
    @State private var entries: [CatalogEntry] = []
    @State private var draft = CatalogEntry()
    @State private var originalName: String?
    @State private var loaded = false
    @State private var busy = false
    @State private var status: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Agent catalog").font(.title2.bold())
            Text("Share which tools and skills each agent may use. An operator approves each entry on the agent’s host.")
                .foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
            Picker("Catalog channel", selection: $channel) {
                Text("Choose a channel").tag("")
                ForEach(state.overview?.channels ?? []) { channel in Text("#\(channel.name)").tag(channel.id) }
            }
            if let publisher = state.overview?.device, !channel.isEmpty {
                DisclosureGroup("Host approval details") {
                    Text("Channel  \(channel)\nPublisher  \(publisher)")
                        .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                }
            }
            if loaded {
                ScrollView {
                    VStack(alignment: .leading, spacing: 7) {
                        ForEach(entries) { entry in
                            HStack {
                                Button(entry.name) { draft = entry; originalName = entry.name }
                                    .buttonStyle(.plain).fontWeight(.semibold)
                                Text(entry.kind == "mcp" ? "MCP server" : "Skill").foregroundStyle(Theme.muted)
                                Spacer()
                                Button("Remove \(entry.name)", systemImage: "minus.circle") {
                                    entries.removeAll { $0.id == entry.id }
                                    if originalName == entry.name { reset() }
                                }
                                .labelStyle(.iconOnly).buttonStyle(.borderless)
                            }
                            rule()
                        }
                    }
                }
                .frame(maxHeight: 125)
                VStack(alignment: .leading, spacing: 9) {
                    HStack {
                        TextField("Entry name", text: $draft.name)
                        Picker("Type", selection: $draft.kind) {
                            Text("MCP server").tag("mcp")
                            Text("Skill").tag("skill")
                        }
                        .labelsHidden()
                    }
                    HStack {
                        scope("Agents", selection: $draft.agents, options: state.peers.filter { $0.can_respond == true }.map { ($0.id, $0.label) })
                        scope("Channels", selection: $draft.channels, options: (state.overview?.channels ?? []).map { ($0.id, "#" + $0.name) })
                        Spacer()
                        Button(originalName == nil ? "Add entry" : "Save entry") {
                            entries.removeAll { $0.name == (originalName ?? draft.name) || $0.name == draft.name }
                            entries.append(draft)
                            entries.sort { $0.name < $1.name }
                            reset()
                        }
                        .buttonStyle(HowlButton())
                        .disabled(!validName || draft.channels?.isEmpty == true || draft.agents?.isEmpty == true)
                    }
                }
            }
            if let status { Text(status).font(.callout).foregroundStyle(Theme.muted) }
            HStack {
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("Publish catalog") { Task { await publish() } }
                    .buttonStyle(HowlButton(primary: true))
                    .disabled(!loaded || busy || !draft.name.isEmpty)
            }
        }
        .padding(22).frame(width: 515)
        .task(id: channel) { await load(channel) }
    }

    private var validName: Bool {
        !draft.name.isEmpty && draft.name.utf8.count <= 60 && draft.name != "howl_repository"
            && draft.name.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0)
                || (97...122).contains($0) || $0 == 45 || $0 == 95 }
    }

    private func scope(_ title: String, selection: Binding<Set<String>?>, options: [(String, String)]) -> some View {
        Menu(selection.wrappedValue.map { "\(title) · \($0.count)" } ?? "All \(title.lowercased())") {
            Button("All \(title.lowercased())") { selection.wrappedValue = nil }
            ForEach(options, id: \.0) { id, name in
                let selected = selection.wrappedValue?.contains(id) == true
                Button(name, systemImage: selected ? "checkmark.circle.fill" : "circle") {
                    var values = selection.wrappedValue ?? []
                    if selected { values.remove(id) } else { values.insert(id) }
                    selection.wrappedValue = values
                }
            }
        }
        .menuStyle(.borderlessButton).fixedSize()
    }

    private func reset() {
        draft = CatalogEntry()
        originalName = nil
    }

    private func load(_ selected: String) async {
        loaded = false
        status = nil
        reset()
        guard !selected.isEmpty, let api = state.api, let publisher = state.overview?.device else { return }
        do {
            let response: CatalogResponse = try await api.call("catalog_show", ["channel": selected, "publisher": publisher])
            guard !Task.isCancelled, channel == selected else { return }
            entries = response.entries.map(\.entry)
            loaded = true
        } catch {
            if !Task.isCancelled { status = error.localizedDescription }
        }
    }

    private func publish() async {
        guard let api = state.api, !channel.isEmpty else { return }
        busy = true
        defer { busy = false }
        let selected = channel
        do {
            let items = try JSONSerialization.jsonObject(with: JSONEncoder().encode(entries))
            let _: EmptyResponse = try await api.call("catalog_publish", ["channel": selected, "catalog": ["entries": items]])
            if channel == selected { status = "Catalog queued for encrypted delivery." }
        } catch {
            if channel == selected { status = error.localizedDescription }
        }
    }
}
