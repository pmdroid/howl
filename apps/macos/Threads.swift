import AppKit
import SwiftUI

struct MessageRow: View {
    let message: Message
    let state: WorkspaceState

    private var label: String { message.integration == nil ? state.name(message.sender) : "Integration" }
    private var agent: Bool { message.role == "agent" || state.peers.contains { $0.id == message.sender && $0.can_respond == true } }
    private var color: Color { message.integration != nil ? Theme.purple : agent ? Theme.green : Theme.text }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Group {
                if message.integration != nil { Image(systemName: "bolt") }
                else if agent { Image(systemName: "terminal") }
                else { Text(label.prefix(1)) }
            }
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(color).frame(width: 32, height: 32)
            .background(color.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
            .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 7) {
                    Text(label).font(.system(size: 13, weight: .semibold))
                    if agent {
                        Text("Agent").font(.system(size: 10, weight: .medium)).foregroundStyle(Theme.green)
                    } else if message.role == "task" {
                        Text("Task").font(.system(size: 10, weight: .medium)).foregroundStyle(Theme.muted)
                    }
                    Text(message.date, style: .time).font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(Theme.muted)
                }
                MessageText(text: message.text)
                if let name = message.attachment?.name {
                    Button(name, systemImage: "arrow.down.doc") { Task { await saveAttachment(name) } }
                        .buttonStyle(HowlButton())
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func saveAttachment(_ name: String) async {
        guard let api = state.api, let destination = state.destination else { return }
        do {
            let bytes = try await api.attachment(message, in: destination)
            let panel = NSSavePanel()
            panel.nameFieldStringValue = name
            if await panel.begin() == .OK, let url = panel.url {
                try bytes.write(to: url, options: .atomic)
            }
        } catch {
            state.error = error.localizedDescription
        }
    }
}

struct MessageText: View {
    let text: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            let blocks = text.components(separatedBy: "```")
            ForEach(Array(blocks.enumerated()), id: \.offset) { index, block in
                if index.isMultiple(of: 2) {
                    if !block.isEmpty {
                        let options = AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
                        Text((try? AttributedString(markdown: block, options: options)) ?? AttributedString(block))
                            .lineSpacing(3).fixedSize(horizontal: false, vertical: true)
                    }
                } else {
                    ScrollView(.horizontal) {
                        Text(block.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).last ?? "")
                            .font(.system(size: 12, design: .monospaced))
                    }
                    .padding(8).background(Theme.raised, in: RoundedRectangle(cornerRadius: 5))
                }
            }
        }
        .font(.system(size: 13))
        .textSelection(.enabled)
        .environment(\.openURL, OpenURLAction { url in
            url.scheme == "https" || url.scheme == "http" ? .systemAction : .discarded
        })
    }
}

struct ThreadPane: View {
    let state: WorkspaceState
    let pane: Pane
    @Binding var drafts: [String: String]
    let choose: (Pane?) -> Void
    @State private var task: WorkItem?
    @State private var loadError: String?
    @State private var noteAction: String?
    @State private var note = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(pane == .tasks ? "Tasks" : "Thread").font(.headline)
                Spacer()
                if case .task = pane {
                    Button("All tasks") { choose(.tasks) }.buttonStyle(HowlButton())
                }
                Button("Close thread", systemImage: "xmark") { choose(nil) }
                    .labelStyle(.iconOnly).buttonStyle(HowlButton())
            }
            .padding(.horizontal, 15).frame(height: 64)
            rule()
            switch pane {
            case .tasks: taskList
            case .task(let id): taskDetails(id)
            case .message(let id): messageThread(id)
            }
        }
        .background(Theme.panel)
        .task(id: pane) {
            task = nil
            loadError = nil
            guard case .task(let id) = pane, let api = state.api, let channel = state.destination?.channel else { return }
            while !Task.isCancelled {
                do {
                    let response: WorkThread = try await api.call("task_thread", ["channel": channel, "task": id])
                    if !Task.isCancelled { task = response.thread; loadError = nil }
                } catch {
                    if !Task.isCancelled { loadError = error.localizedDescription }
                }
                try? await Task.sleep(for: .seconds(2))
            }
        }
        .sheet(isPresented: Binding(get: { noteAction != nil }, set: { if !$0 { noteAction = nil } })) {
            VStack(alignment: .leading, spacing: 12) {
                Text(noteAction == "cancel" ? "Cancel task" : "Hold task").font(.headline)
                TextField("Reason", text: $note, axis: .vertical).lineLimit(2...5)
                HStack {
                    Button("Back") { noteAction = nil }
                    Spacer()
                    Button("Confirm") {
                        if let task, let noteAction {
                            let detail = note.trimmingCharacters(in: .whitespacesAndNewlines)
                            Task { await state.changeTask(task, action: noteAction, note: detail) }
                        }
                        noteAction = nil
                    }
                    .buttonStyle(HowlButton(primary: true))
                    .disabled(note.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .padding(20).frame(width: 330)
        }
    }

    private var taskList: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 8) {
                if state.tasks.isEmpty { Text("No tasks in this channel.").foregroundStyle(Theme.muted) }
                ForEach(state.tasks) { item in
                    Button { choose(.task(item.id)) } label: {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(item.title).lineLimit(2).foregroundStyle(Theme.text)
                            Text(item.status).font(.caption).foregroundStyle(Theme.muted)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10).background(Theme.raised, in: RoundedRectangle(cornerRadius: 6))
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(15)
        }
    }

    private func taskDetails(_ id: String) -> some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 13) {
                    if let loadError {
                        Text(loadError).font(.caption).foregroundStyle(Theme.warning)
                    }
                    if let item = task ?? state.tasks.first(where: { $0.id == id }) {
                        Text(item.title).font(.system(size: 19, weight: .semibold)).fixedSize(horizontal: false, vertical: true)
                        Label(item.status, systemImage: item.state.status == "completed" ? "checkmark.circle" : "clock")
                            .foregroundStyle(item.state.status == "completed" ? Theme.green : Theme.warning)
                            .font(.system(size: 12, weight: .semibold))
                        if let holder = item.state.holder ?? item.pickup, holder != "any" {
                            Text(state.name(holder)).font(.callout).foregroundStyle(Theme.muted)
                        }
                        if item.owner == state.overview?.device { taskActions(item) }
                        if item.title != item.text {
                            rule()
                            DisclosureGroup("Task brief") { MessageText(text: item.text) }
                        }
                        if let waits = item.waiting_for, !waits.isEmpty {
                            VStack(alignment: .leading, spacing: 5) {
                                Text("Waiting on").font(.caption).foregroundStyle(Theme.muted)
                                ForEach(waits, id: \.self) { id in
                                    Button(state.tasks.first { $0.id == id }?.title ?? String(id.prefix(8))) { choose(.task(id)) }
                                        .buttonStyle(HowlButton())
                                }
                            }
                        }
                        ForEach(item.updates ?? []) { update in
                            if let text = update.text {
                                rule()
                                VStack(alignment: .leading, spacing: 5) {
                                    Text(state.name(update.actor)).font(.callout.bold())
                                    MessageText(text: text)
                                }
                            }
                        }
                        ForEach(state.messages.filter { $0.in_reply_to == id && $0.role != "task_update" }) { message in
                            rule()
                            MessageRow(message: message, state: state)
                        }
                    } else {
                        ProgressView("Loading task…")
                    }
                }
                .padding(15).frame(maxWidth: .infinity, alignment: .leading)
            }
            if let root = state.messages.first(where: { $0.id == id }) {
                rule()
                reply(to: root)
            }
        }
    }

    private func taskActions(_ item: WorkItem) -> some View {
        Menu("Task actions") {
            if item.state.status == "failed" {
                Button("Retry") { Task { await state.changeTask(item, action: "retry") } }
            }
            if item.state.status == "held" {
                Button("Resume") { Task { await state.changeTask(item, action: "resume") } }
            } else if ["ready", "claimed"].contains(item.state.status) {
                Button("Hold") { note = ""; noteAction = "hold" }
            }
            if !["cancelled", "completed"].contains(item.state.status) {
                Menu("Reassign") {
                    Button("Any enabled agent") { Task { await state.changeTask(item, action: "reassign", pickup: "any") } }
                    ForEach(state.channel?.peers.filter { $0.can_respond == true } ?? []) { peer in
                        Button(peer.label) { Task { await state.changeTask(item, action: "reassign", pickup: peer.id) } }
                    }
                }
                Button("Cancel task", role: .destructive) { note = ""; noteAction = "cancel" }
            }
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
    }

    private func messageThread(_ id: String) -> some View {
        let root = state.messages.first { $0.id == id }
        var related = Set([id])
        let messages = state.messages.filter {
            if let parent = $0.in_reply_to, related.contains(parent) {
                related.insert($0.id)
                return true
            }
            return $0.id == id
        }
        return VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 13) {
                    ForEach(messages) { message in MessageRow(message: message, state: state) }
                    if messages.isEmpty { Text("This thread is outside the recent history.").foregroundStyle(Theme.muted) }
                }
                .padding(15)
            }
            if let root {
                rule()
                reply(to: root)
            }
        }
    }

    private func reply(to root: Message) -> some View {
        Composer(placeholder: "Reply in thread",
                 text: Binding(get: { drafts[root.id, default: ""] }, set: { drafts[root.id] = $0 }),
                 busy: state.sending) { text in
            Task { if await state.send(text, replyingTo: root), drafts[root.id] == text { drafts[root.id] = "" } }
        }
        .padding(12)
    }
}
