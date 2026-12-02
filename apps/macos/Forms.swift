import AppKit
import SwiftUI

struct ProfileSettings: View {
    let state: WorkspaceState
    @Environment(\.dismiss) private var dismiss
    @State private var profile = ""
    @State private var control = ""

    var body: some View {
        Form {
            HStack {
                TextField("Howl profile", text: $profile)
                Button("Choose…") {
                    let picker = NSOpenPanel()
                    picker.canChooseDirectories = true
                    picker.canChooseFiles = false
                    if picker.runModal() == .OK, let url = picker.url { profile = url.path }
                }
            }
            TextField("Control plane HTTPS URL", text: $control)
            if let origin = state.controlOrigin {
                LabeledContent("Network dashboard", value: origin.host ?? origin.absoluteString)
            }
            if state.overview?.enrolled == true {
                Button(state.startingMesh ? "Connecting…" : state.meshConnected ? "Device mesh connected" : "Connect this device") {
                    Task { await state.startMesh() }
                }
                .disabled(state.meshConnected || state.startingMesh)
            }
            HStack {
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("Open profile") {
                    let selected = profile
                    let origin = control
                    dismiss()
                    Task { await state.connect(profile: selected, origin: origin) }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(profile.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(22).frame(width: 510)
        .onAppear { profile = state.profile; control = state.configuredOrigin }
    }
}

struct NewChannel: View {
    let state: WorkspaceState
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var peers = Set<String>()
    @State private var busy = false
    @State private var nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "")

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            Text("New channel").font(.title3.bold())
            TextField("Channel name", text: $name)
            Text("Choose members").font(.caption).foregroundStyle(Theme.muted)
            ScrollView {
                ForEach(state.overview?.invite_source?.peers ?? []) { peer in
                    Toggle(peer.label, isOn: selected(peer.id))
                }
            }
            .frame(maxHeight: 170)
            HStack {
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction).disabled(busy)
                Spacer()
                Button("Create channel") {
                    busy = true
                    Task {
                        if await state.createChannel(name: name, peers: peers, nonce: nonce) { dismiss() }
                        busy = false
                    }
                }
                .buttonStyle(HowlButton(primary: true))
                .disabled(busy || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(22).frame(width: 400)
        .onChange(of: name) { _, _ in nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "") }
        .onChange(of: peers) { _, _ in nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "") }
    }

    private func selected(_ id: String) -> Binding<Bool> {
        Binding(get: { peers.contains(id) }, set: { selection in
            if selection { peers.insert(id) } else { peers.remove(id) }
        })
    }
}

struct NewTask: View {
    let state: WorkspaceState
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var pickup = "any"
    @State private var prerequisites = Set<String>()
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Assign a task").font(.title3.bold())
            TextField("What should the agent do?", text: $text, axis: .vertical).lineLimit(3...7)
            Picker("Assignee", selection: $pickup) {
                Text("Any enabled agent").tag("any")
                Text("Manual pickup").tag("")
                ForEach(state.channel?.peers.filter { $0.can_respond == true } ?? []) { peer in
                    Text(peer.label).tag(peer.id)
                }
            }
            if !state.tasks.isEmpty {
                DisclosureGroup("Prerequisites") {
                    ScrollView {
                        ForEach(state.tasks) { item in
                            Toggle(item.title, isOn: Binding(get: { prerequisites.contains(item.id) }, set: { checked in
                                if checked { prerequisites.insert(item.id) } else { prerequisites.remove(item.id) }
                            }))
                            .disabled(prerequisites.count == 8 && !prerequisites.contains(item.id))
                        }
                    }
                    .frame(maxHeight: 150)
                }
            }
            HStack {
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction).disabled(busy)
                Spacer()
                Button("Create task") {
                    busy = true
                    Task {
                        if await state.createTask(text: text, pickup: pickup.isEmpty ? nil : pickup, prerequisites: prerequisites) {
                            dismiss()
                        }
                        busy = false
                    }
                }
                .buttonStyle(HowlButton(primary: true))
                .disabled(busy || text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(22).frame(width: 420)
    }
}
