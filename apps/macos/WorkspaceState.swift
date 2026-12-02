import AppKit
import Observation

@MainActor
@Observable
final class WorkspaceState {
    var profile: String
    var configuredOrigin: String
    var api: LocalHowl?
    var overview: Overview?
    var destination: Destination?
    var messages: [Message] = []
    var tasks: [WorkItem] = []
    var working: [Events.Activity] = []
    var directWorking = false
    var gap = false
    var error: String?
    var connectionNotice: String?
    var connecting = false
    var signingIn = false
    var sending = false
    var meshConnected = false
    var startingMesh = false
    private var web: HowlProcess?
    private var login: HowlProcess?
    private var mesh: HowlProcess?
    private var generation = UUID()
    private var cursor: UInt64 = 0
    private var readThrough: UInt64 = 0

    init() {
        let environment = ProcessInfo.processInfo.environment
        let defaultProfile = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".local/share/howl/team").path
        profile = environment["HOWL_MAC_PROFILE"] ?? UserDefaults.standard.string(forKey: "profile") ?? defaultProfile
        configuredOrigin = environment["HOWL_CONTROL_URL"] ?? UserDefaults.standard.string(forKey: "controlOrigin") ?? ""
    }

    var controlOrigin: URL? {
        overview?.control_origin.flatMap { managementOrigin($0.absoluteString) }
            ?? managementOrigin(configuredOrigin)
    }

    var channel: Channel? { overview?.channels.first { $0.id == destination?.channel } }

    var peers: [Peer] {
        var found = Set<String>()
        return (overview?.channels ?? []).flatMap(\.peers).filter {
            $0.id != overview?.device && found.insert($0.id).inserted
        }
        .sorted { $0.label.localizedStandardCompare($1.label) == .orderedAscending }
    }

    func name(_ id: String) -> String {
        if id == overview?.device { return "You" }
        return peers.first { $0.id == id }?.label ?? "Device \(id.prefix(8))"
    }

    func directDestination(_ peer: Peer) -> Destination? {
        let shared = overview?.channels.filter { $0.peers.contains { $0.id == peer.id } } ?? []
        let channel = shared.first { $0.id == destination?.channel } ?? shared.first
        return channel.map { Destination(channel: $0.id, peer: peer.id) }
    }

    func connect(profile newProfile: String, origin: String) async {
        let folder = NSString(string: newProfile).expandingTildeInPath
        guard folder.hasPrefix("/") else {
            error = "Choose an absolute path for the Howl profile."
            return
        }
        let origin = origin.trimmingCharacters(in: .whitespacesAndNewlines)
        guard origin.isEmpty || managementOrigin(origin) != nil else {
            error = "Enter an HTTPS control-plane origin with no path."
            return
        }
        disconnect()
        profile = folder
        configuredOrigin = origin
        let attempt = generation
        connecting = true
        error = nil
        connectionNotice = nil
        defer { if attempt == generation { connecting = false } }
        do {
            try FileManager.default.createDirectory(
                at: URL(fileURLWithPath: folder).deletingLastPathComponent(),
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let process = try HowlProcess(executable: executable(), arguments: ["web", folder, "0"])
            web = process
            let next = try await LocalHowl(link: process.link())
            guard generation == attempt else { return }
            api = next
            try await refreshOverview()
            UserDefaults.standard.set(folder, forKey: "profile")
            UserDefaults.standard.set(origin, forKey: "controlOrigin")
            if overview?.enrolled == true { await startMesh() }
        } catch {
            guard generation == attempt else { return }
            web?.stop()
            web = nil
            api = nil
            self.error = error.localizedDescription
        }
    }

    func disconnect() {
        generation = UUID()
        web?.stop()
        mesh?.stop()
        login?.stop()
        web = nil
        mesh = nil
        login = nil
        api = nil
        overview = nil
        select(nil)
        meshConnected = false
        startingMesh = false
        signingIn = false
        sending = false
    }

    func signIn() async {
        guard !signingIn, let origin = controlOrigin else {
            error = "Choose your control plane in Workspace Settings before signing in."
            return
        }
        let attempt = generation
        signingIn = true
        defer {
            if generation == attempt {
                signingIn = false
                login = nil
            }
        }
        do {
            let child = try HowlProcess(executable: executable(), arguments: ["control", "login", profile], origin: origin)
            login = child
            let link = try await child.link()
            guard generation == attempt else { return }
            guard link.scheme == "https", link.host == origin.host, link.port == origin.port,
                  link.user == nil, link.password == nil, link.path == "/link" else {
                throw HowlFailure("The control plane did not return a matching device link.")
            }
            NSWorkspace.shared.open(link)
            guard await child.wait(), generation == attempt else {
                if generation == attempt { error = "Device enrollment did not finish. Start a fresh link to try again." }
                return
            }
            try await refreshOverview()
            await startMesh()
        } catch {
            guard generation == attempt else { return }
            login?.stop()
            self.error = error.localizedDescription
        }
    }

    func startMesh() async {
        guard let api, overview?.enrolled == true, !startingMesh else { return }
        let attempt = generation
        startingMesh = true
        defer { if attempt == generation { startingMesh = false } }
        do {
            let status: MeshStatus = try await api.call("mesh_status")
            guard attempt == generation, !Task.isCancelled else { return }
            if status.running {
                meshConnected = true
                connectionNotice = nil
                return
            }
            meshConnected = false
            if mesh?.running != true {
                mesh = try HowlProcess(
                    executable: executable(),
                    arguments: ["mesh", "run", "--client-only", profile, "-"],
                    capturesLink: false
                )
            }
            for _ in 0..<24 {
                try await Task.sleep(for: .milliseconds(200))
                guard attempt == generation else { return }
                let check: MeshStatus = try await api.call("mesh_status")
                guard attempt == generation, !Task.isCancelled else { return }
                if check.running {
                    meshConnected = true
                    connectionNotice = nil
                    return
                }
                if mesh?.running != true { break }
            }
            connectionNotice = "Couldn’t connect this device to the mesh. Try again in Workspace settings."
        } catch {
            if attempt == generation, !Task.isCancelled { connectionNotice = error.localizedDescription }
        }
    }

    func select(_ value: Destination?) {
        destination = value
        messages = []
        tasks = []
        directWorking = false
        working = []
        gap = false
        cursor = 0
        readThrough = 0
    }

    func refreshOverview() async throws {
        guard let api else { return }
        let attempt = generation
        let updated: Overview = try await api.call("chat_overview")
        guard attempt == generation else { return }
        overview = updated
        if let destination, updated.channels.contains(where: { channel in
            channel.id == destination.channel && (destination.peer == nil || channel.peers.contains { $0.id == destination.peer })
        }) {
            return
        }
        let first = updated.channels.first { $0.name == "triage" } ?? updated.channels.first
        select(first.map { Destination(channel: $0.id) })
    }

    func refreshMessages(_ selected: Destination, markRead: Bool) async throws {
        guard let api, destination == selected else { return }
        let attempt = generation
        repeat {
            let after = cursor
            var fields = selected.fields
            fields["after"] = after
            let page: Events = try await api.call("chat_events", fields)
            guard generation == attempt, destination == selected, !Task.isCancelled else { return }
            let existing = Set(messages.map(\.id))
            messages = Array((messages + page.events.filter { !existing.contains($0.id) }).suffix(240))
            cursor = max(cursor, page.cursor)
            gap = gap || page.gap
            directWorking = (page.reply_activity_until ?? 0) > Date().timeIntervalSince1970
            working = page.channel_reply_activity ?? []
            if markRead, selected.peer == nil, cursor > readThrough {
                let through = cursor
                let _: EmptyResponse = try await api.call("chat_read", ["channel": selected.channel, "through": through])
                guard destination == selected, generation == attempt, !Task.isCancelled else { return }
                readThrough = max(readThrough, through)
            }
            if !page.more || page.cursor <= after { return }
        } while !Task.isCancelled
    }

    func refreshTasks(_ selected: Destination) async throws {
        guard let api else { return }
        let attempt = generation
        let list: WorkList = try await api.call("channel_tasks", ["channel": selected.channel])
        if attempt == generation, selected == destination, !Task.isCancelled {
            tasks = list.tasks
        }
    }

    func send(_ text: String, replyingTo parent: Message? = nil) async -> Bool {
        guard let api, let destination, !sending else { return false }
        let attempt = generation
        sending = true
        defer { if attempt == generation { sending = false } }
        var fields = destination.fields
        fields["text"] = text
        if let parent {
            fields["cursor"] = parent.cursor
            fields["parent"] = parent.id
        }
        do {
            let _: EmptyResponse = try await api.call(parent == nil ? "chat_send" : "chat_reply", fields)
        } catch {
            if attempt == generation { self.error = error.localizedDescription }
            return false
        }
        return true
    }

    func createChannel(name: String, peers: Set<String>, nonce: String) async -> Bool {
        guard let api, let source = overview?.invite_source else { return false }
        do {
            let channel: Receipt = try await api.call("chat_create", [
                "name": name, "peers": peers.sorted(), "source": source.id, "nonce": nonce
            ])
            try await refreshOverview()
            select(Destination(channel: channel.id))
            return true
        } catch {
            self.error = error.localizedDescription
            return false
        }
    }

    func createTask(text: String, pickup: String?, prerequisites: Set<String>) async -> Bool {
        guard let api, let channel else { return false }
        var fields: [String: Any] = ["channel": channel.id, "text": text, "needs": prerequisites.sorted()]
        fields["pickup"] = pickup
        do {
            let _: EmptyResponse = try await api.call("create_task", fields)
            return true
        } catch {
            self.error = error.localizedDescription
            return false
        }
    }

    func changeTask(_ item: WorkItem, action: String, note: String? = nil, pickup: String? = nil) async {
        guard let api, let destination else { return }
        var command = ["action": action, "task": item.id]
        command["text"] = note
        command["pickup"] = pickup
        do {
            let _: EmptyResponse = try await api.call("manage_task", ["channel": destination.channel, "command": command])
            try await refreshTasks(destination)
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func executable() throws -> URL {
        if let supplied = ProcessInfo.processInfo.environment["HOWL_MAC_BINARY"],
           FileManager.default.isExecutableFile(atPath: supplied) {
            return URL(fileURLWithPath: supplied)
        }
        guard let bundled = Bundle.main.url(forAuxiliaryExecutable: "howl-cli") else {
            throw HowlFailure("The app is missing its Howl executable. Rebuild the application bundle.")
        }
        return bundled
    }
}
