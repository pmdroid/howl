import AppKit
import SwiftUI

@main
struct HowlApp: App {
    var body: some Scene {
        WindowGroup("Howl") {
            Workspace()
                .frame(minWidth: 900, minHeight: 600)
                .preferredColorScheme(.dark)
                .tint(Theme.green)
        }
        .defaultSize(width: 1250, height: 780)
        .windowResizability(.contentMinSize)
    }
}

enum Theme {
    static let background = Color(red: 0.066, green: 0.079, blue: 0.063)
    static let sidebar = Color(red: 0.082, green: 0.097, blue: 0.077)
    static let panel = Color(red: 0.097, green: 0.112, blue: 0.089)
    static let raised = Color(red: 0.129, green: 0.15, blue: 0.115)
    static let border = Color(red: 0.206, green: 0.242, blue: 0.187)
    static let text = Color(red: 0.93, green: 0.95, blue: 0.91)
    static let muted = Color(red: 0.66, green: 0.72, blue: 0.63)
    static let green = Color(red: 0.76, green: 0.96, blue: 0.47)
    static let warning = Color(red: 0.98, green: 0.78, blue: 0.49)
    static let purple = Color(red: 0.82, green: 0.73, blue: 0.95)
}

enum Surface: Hashable {
    case chat, network, approvals, web
}

enum Pane: Hashable {
    case message(String), tasks, task(String)
}

struct Workspace: View {
    @State private var state = WorkspaceState()
    @State private var surface: Surface = .chat
    @State private var pane: Pane?
    @State private var drafts: [Destination: String] = [:]
    @State private var threadDrafts: [String: String] = [:]
    @State private var settings = false
    @State private var newChannel = false
    @State private var newTask = false
    @State private var agentCatalog = false
    @State private var dashboardFailure: String?
    @State private var reloadDashboard = 0

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 194)
            rule(vertical: true)
            if surface == .chat {
                channel.frame(minWidth: 350, maxWidth: .infinity)
                if let pane, state.destination != nil {
                    rule(vertical: true)
                    ThreadPane(state: state, pane: pane, drafts: $threadDrafts, choose: { self.pane = $0 })
                        .frame(width: 345)
                }
            } else {
                management
            }
        }
        .background(Theme.background)
        .foregroundStyle(Theme.text)
        .task {
            await state.connect(profile: state.profile, origin: state.configuredOrigin)
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(4))
                    try await state.refreshOverview()
                    await state.startMesh()
                }
                catch { if !Task.isCancelled { state.connectionNotice = error.localizedDescription } }
            }
        }
        .task(id: state.destination.map { PollTarget(destination: $0, active: surface == .chat) }) {
            guard let selected = state.destination, surface == .chat else { return }
            while !Task.isCancelled {
                do {
                    try await state.refreshMessages(selected, markRead: NSApplication.shared.isActive)
                    try await state.refreshTasks(selected)
                    if !Task.isCancelled, state.meshConnected { state.connectionNotice = nil }
                } catch {
                    if !Task.isCancelled { state.connectionNotice = error.localizedDescription }
                }
                try? await Task.sleep(for: .seconds(1.5))
            }
        }
        .onChange(of: state.destination) { _, _ in pane = nil }
        .onChange(of: surface) { _, _ in dashboardFailure = nil; reloadDashboard = 0 }
        .onDisappear { state.disconnect() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
            state.disconnect()
        }
        .sheet(isPresented: $settings) { ProfileSettings(state: state) }
        .sheet(isPresented: $newChannel) { NewChannel(state: state) }
        .sheet(isPresented: $newTask) { NewTask(state: state) }
        .sheet(isPresented: $agentCatalog) { CatalogEditor(state: state) }
        .alert("Howl", isPresented: Binding(get: { state.error != nil }, set: { if !$0 { state.error = nil } })) {
            Button("OK") { state.error = nil }
        } message: {
            Text(state.error ?? "")
        }
    }

    private struct PollTarget: Hashable {
        let destination: Destination
        let active: Bool
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 9) {
                Image(systemName: "waveform.path").foregroundStyle(Theme.green)
                Text("howl").font(.system(size: 23, weight: .bold, design: .monospaced))
            }
            .padding(.horizontal, 18).frame(height: 64)
            rule()
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            sectionTitle("Channels")
                            Spacer()
                            Button("Create channel", systemImage: "plus") { newChannel = true }
                                .labelStyle(.iconOnly).buttonStyle(.borderless)
                                .disabled(state.overview?.invite_source == nil)
                                .help("Create channel")
                        }
                        .padding(.horizontal, 8)
                        ForEach(state.overview?.channels ?? []) { channel in
                            let destination = Destination(channel: channel.id)
                            nav(channel.name, icon: "number", selected: surface == .chat && state.destination == destination,
                                count: channel.unread ?? 0) {
                                surface = .chat
                                if state.destination != destination { state.select(destination) }
                            }
                        }
                    }
                    if !state.peers.isEmpty {
                        VStack(alignment: .leading, spacing: 3) {
                            sectionTitle("Direct messages").padding(.horizontal, 8)
                            ForEach(state.peers) { peer in
                                nav(peer.label, icon: peer.can_respond == true ? "terminal" : "person",
                                    selected: surface == .chat && state.destination?.peer == peer.id) {
                                    surface = .chat
                                    let destination = state.directDestination(peer)
                                    if state.destination != destination { state.select(destination) }
                                }
                            }
                        }
                    }
                }
                .padding(10).padding(.top, 8)
            }
            rule()
            VStack(alignment: .leading, spacing: 3) {
                nav("Agent catalog", icon: "square.stack.3d.up", selected: false) { agentCatalog = true }
                nav("Devices & network", icon: "network", selected: surface == .network || surface == .approvals) {
                    surface = .network
                }
                nav("Workspace settings", icon: "gearshape", selected: false) { settings = true }
            }
            .padding(10)
        }
        .background(Theme.sidebar)
    }

    private func sectionTitle(_ value: String) -> some View {
        Text(value).font(.system(size: 11, weight: .semibold, design: .monospaced))
            .foregroundStyle(Theme.muted).padding(.bottom, 5)
    }

    private func nav(_ name: String, icon: String, selected: Bool, count: Int = 0, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: icon).frame(width: 16).foregroundStyle(selected ? Theme.green : Theme.muted)
                Text(name).lineLimit(1)
                Spacer(minLength: 2)
                if count > 0 {
                    Text(count > 99 ? "99+" : "\(count)").font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(Theme.green).accessibilityLabel("\(count) unread")
                }
            }
            .font(.system(size: 13, weight: selected ? .semibold : .regular))
            .padding(.horizontal, 8).frame(height: 32)
        }
        .buttonStyle(RowStyle(selected: selected))
        .accessibilityAddTraits(selected ? .isSelected : [])
        .help(name)
    }

    private var channel: some View {
        VStack(spacing: 0) {
            if let destination = state.destination, let channel = state.channel {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(destination.peer.map { "@\(state.name($0))" } ?? "#\(channel.name)")
                            .font(.system(size: 20, weight: .semibold, design: .monospaced)).lineLimit(1)
                        Text(destination.peer == nil ? "Encrypted channel" : "Encrypted direct message")
                            .font(.system(size: 12)).foregroundStyle(Theme.muted)
                    }
                    Spacer()
                    if destination.peer == nil {
                        Button("Tasks", systemImage: "checklist") { pane = pane == .tasks ? nil : .tasks }
                            .buttonStyle(HowlButton())
                    }
                    Button("Open web workspace", systemImage: "rectangle.on.rectangle") { surface = .web }
                        .labelStyle(.iconOnly).buttonStyle(HowlButton())
                        .help("Open the full web workspace")
                }
                .padding(.horizontal, 21).frame(height: 64)
                rule()
                timeline
                rule()
                VStack(alignment: .leading, spacing: 7) {
                    if destination.peer == nil {
                        Button("Assign a task", systemImage: "plus") { newTask = true }
                            .buttonStyle(HowlButton())
                    }
                    Composer(placeholder: destination.peer == nil ? "Message #\(channel.name)" : "Write a direct message",
                             text: Binding(get: { drafts[destination, default: ""] }, set: { drafts[destination] = $0 }),
                             busy: state.sending) { text in
                        Task { if await state.send(text), drafts[destination] == text { drafts[destination] = "" } }
                    }
                }
                .padding(13)
            } else {
                VStack(spacing: 12) {
                    if state.connecting {
                        ProgressView("Opening workspace…")
                    } else if state.overview?.enrolled == false {
                        Text("Join your Howl network").font(.title2.bold())
                        Text("Sign in with GitHub to enroll this Mac or join a team.").foregroundStyle(Theme.muted)
                        Button(state.signingIn ? "Waiting for approval…" : "Sign in with GitHub") {
                            Task { await state.signIn() }
                        }
                        .buttonStyle(HowlButton(primary: true)).disabled(state.signingIn || state.controlOrigin == nil)
                        if state.controlOrigin == nil {
                            Button("Choose control plane") { settings = true }.buttonStyle(HowlButton())
                        }
                    } else {
                        Text(state.api == nil ? "Open a Howl profile" : "No channels yet").font(.title2.bold())
                        Button(state.api == nil ? "Workspace settings" : "Devices & network") {
                            if state.api == nil { settings = true } else { surface = .network }
                        }
                        .buttonStyle(HowlButton(primary: true))
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private var timeline: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 17) {
                    if state.gap {
                        Text("Some earlier messages are unavailable on this device.")
                            .font(.caption).foregroundStyle(Theme.muted)
                    }
                    if state.messages.isEmpty {
                        Text("This conversation is empty.").foregroundStyle(Theme.muted).padding(.top, 14)
                    }
                    if let notice = state.connectionNotice {
                        Text(notice).font(.caption).foregroundStyle(Theme.warning)
                    }
                    let visible = Set(state.messages.map(\.id))
                    ForEach(state.messages.filter { $0.in_reply_to.map { !visible.contains($0) } ?? true }) { message in
                        VStack(alignment: .leading, spacing: 6) {
                            MessageRow(message: message, state: state)
                            HStack {
                                let task = state.tasks.first { $0.id == message.id }
                                Button(task == nil ? "Thread" : "Task thread", systemImage: "bubble.left") {
                                    pane = task.map { .task($0.id) } ?? .message(message.id)
                                }
                                .buttonStyle(HowlButton())
                                let people = state.working.filter { $0.message == message.id }.map { state.name($0.device) }
                                if !people.isEmpty {
                                    Text("\(people.joined(separator: ", ")) working")
                                        .foregroundStyle(Theme.green).font(.caption)
                                }
                            }
                            .padding(.leading, 42)
                        }
                    }
                    if state.directWorking {
                        Label("Agent is working", systemImage: "ellipsis.circle")
                            .font(.caption).foregroundStyle(Theme.green)
                    }
                    Color.clear.frame(height: 1).id("end")
                }
                .padding(20).frame(maxWidth: 780, alignment: .leading)
                .frame(maxWidth: .infinity, alignment: .center)
            }
            .defaultScrollAnchor(.bottom)
            .id(state.destination)
            .onChange(of: state.messages.last?.id) { previous, _ in
                if previous == nil { proxy.scrollTo("end", anchor: .bottom) }
            }
        }
    }

    private var management: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Text(surface == .web ? "Web workspace" : "Devices & network").font(.headline)
                Spacer()
                if surface != .web {
                    Button("Network") { surface = .network }.buttonStyle(HowlButton(primary: surface == .network))
                    if state.api != nil {
                        Button("Local approvals") { surface = .approvals }.buttonStyle(HowlButton(primary: surface == .approvals))
                    }
                }
                Button("Reload", systemImage: "arrow.clockwise") { reloadDashboard += 1 }
                    .labelStyle(.iconOnly).buttonStyle(HowlButton())
                Button("Back to chat", systemImage: "bubble.left") { surface = .chat }
                    .buttonStyle(HowlButton())
            }
            .padding(.horizontal, 17).frame(height: 64)
            rule()
            let url = surface == .network
                ? state.controlOrigin?.appendingPathComponent("devices")
                : state.api?.browserURL(approvals: surface == .approvals)
            if let url {
                if let dashboardFailure {
                    Text(dashboardFailure).font(.callout).foregroundStyle(Theme.warning).padding(10)
                }
                EmbeddedHowl(url: url, allowGitHub: surface == .network, reload: reloadDashboard) { problem in
                    dashboardFailure = problem
                }
                .id(url)
            } else {
                VStack(spacing: 12) {
                    Text("Choose your control plane").font(.title2.bold())
                    Button("Workspace settings") { settings = true }.buttonStyle(HowlButton(primary: true))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }
}

func rule(vertical: Bool = false) -> some View {
    Rectangle().fill(Theme.border)
        .frame(width: vertical ? 1 : nil, height: vertical ? nil : 1)
        .accessibilityHidden(true)
}

struct HowlButton: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    @State private var hovering = false
    var primary = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(primary && enabled ? Theme.background : hovering && enabled ? Theme.text : Theme.muted)
            .padding(.horizontal, 9).frame(minHeight: 29)
            .background(primary && enabled ? Theme.green : Theme.raised, in: RoundedRectangle(cornerRadius: 5))
            .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(primary && enabled ? .clear : Theme.border))
            .opacity(configuration.isPressed ? 0.72 : 1)
            .onHover { hovering = $0 }
    }
}

private struct RowStyle: ButtonStyle {
    let selected: Bool
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(selected || hovering || configuration.isPressed ? Theme.raised : .clear, in: RoundedRectangle(cornerRadius: 6))
            .contentShape(Rectangle())
            .onHover { hovering = $0 }
    }
}

struct Composer: View {
    let placeholder: String
    @Binding var text: String
    var busy: Bool
    let post: (String) -> Void

    private var ready: Bool { !busy && !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var body: some View {
        HStack(spacing: 9) {
            TextField(placeholder, text: $text, axis: .vertical)
                .textFieldStyle(.plain).lineLimit(1...5)
                .onKeyPress(.return, phases: .down) { key in
                    guard key.modifiers.contains(.command), ready else { return .ignored }
                    post(text)
                    return .handled
                }
            Button("Send", systemImage: "arrow.up") { post(text) }
                .buttonStyle(HowlButton(primary: true)).disabled(!ready)
        }
        .padding(8).padding(.leading, 4)
        .background(Theme.background, in: RoundedRectangle(cornerRadius: 7))
        .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(Theme.border))
    }
}
