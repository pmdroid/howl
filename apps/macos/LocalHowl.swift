import Foundation

struct Peer: Decodable, Identifiable {
    let id: String
    let name: String?
    let can_respond: Bool?
    var label: String { name ?? "Device \(id.prefix(8))" }
}

struct Channel: Decodable, Identifiable {
    let id: String
    let name: String
    let peers: [Peer]
    let unread: Int?
    let can_set_responder: Bool?
}

struct Overview: Decodable {
    struct Invitation: Decodable {
        let id: String
        let peers: [Peer]
    }

    let device: String
    let enrolled: Bool
    let channels: [Channel]
    let invite_source: Invitation?
    let control_origin: URL?
}

struct Destination: Hashable, Identifiable {
    let channel: String
    var peer: String?
    var id: Self { self }

    var fields: [String: Any] {
        var fields: [String: Any] = ["channel": channel]
        fields["peer"] = peer
        return fields
    }
}

struct Message: Decodable, Identifiable {
    struct Attachment: Decodable {
        let name: String
    }

    let cursor: UInt64
    let message: String
    let sender: String
    let text: String
    let time: Double
    let role: String?
    let in_reply_to: String?
    let integration: String?
    let attachment: Attachment?
    var id: String { message }
    var date: Date { Date(timeIntervalSince1970: time) }
}

struct Events: Decodable {
    struct Activity: Decodable, Hashable {
        let message: String
        let device: String
    }

    let events: [Message]
    let cursor: UInt64
    let more: Bool
    let gap: Bool
    let reply_activity_until: Double?
    let channel_reply_activity: [Activity]?
}

struct WorkItem: Decodable, Identifiable {
    struct State: Decodable {
        let status: String
        let holder: String?
    }

    struct Update: Decodable, Identifiable {
        let action: String
        let actor: String
        let request: String
        let text: String?
        var id: String { request }
    }

    let task: String
    let owner: String
    let text: String
    let state: State
    let pickup: String?
    let waiting_for: [String]?
    let updates: [Update]?
    var id: String { task }
    var title: String { text.components(separatedBy: "\n").first ?? text }
    var status: String {
        switch state.status {
        case "ready": waiting_for?.isEmpty == false ? "Waiting on tasks" : "Ready"
        case "claimed": "Working"
        case "held": "On hold"
        case "completed": "Done"
        default: state.status.capitalized
        }
    }
}

struct WorkList: Decodable { let tasks: [WorkItem] }
struct WorkThread: Decodable { let thread: WorkItem }
struct Receipt: Decodable { let id: String }
struct EmptyResponse: Decodable {}
struct MeshStatus: Decodable { let running: Bool }

struct HowlFailure: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

struct LocalHowl {
    private static let transport = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)
    let origin: URL
    private let token: String

    init(link: URL) throws {
        guard var url = URLComponents(url: link, resolvingAgainstBaseURL: false),
              url.scheme == "http", url.host == "127.0.0.1", url.port.map({ $0 > 0 }) == true,
              url.user == nil, url.password == nil, url.path == "/", url.query == nil,
              let token = url.fragment, token.utf8.count == 64,
              token.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw HowlFailure("Howl did not return a valid local workspace URL.")
        }
        url.fragment = nil
        guard let origin = url.url else { throw HowlFailure("The local workspace URL is invalid.") }
        self.origin = origin
        self.token = token
    }

    func browserURL(approvals: Bool = false) -> URL {
        var components = URLComponents()
        components.scheme = origin.scheme
        components.host = origin.host
        components.port = origin.port
        components.path = approvals ? "/devices" : "/"
        components.fragment = token
        return components.url ?? origin
    }

    func call<Response: Decodable>(_ action: String, _ fields: [String: Any] = [:]) async throws -> Response {
        var body = fields
        body["action"] = action
        let (data, _) = try await post("api", body: JSONSerialization.data(withJSONObject: body))
        return try JSONDecoder().decode(Response.self, from: data)
    }

    func attachment(_ message: Message, in destination: Destination) async throws -> Data {
        var body = destination.fields
        body["cursor"] = message.cursor
        body["message"] = message.id
        let (data, code) = try await post("api/files/read", body: JSONSerialization.data(withJSONObject: body))
        guard code == 200 else { throw HowlFailure("The attachment is still arriving. Try again shortly.") }
        return data
    }

    private func post(_ endpoint: String, body: Data) async throws -> (Data, Int) {
        var request = URLRequest(url: origin.appendingPathComponent(endpoint), timeoutInterval: 25)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue(origin.absoluteString.dropLast().description, forHTTPHeaderField: "Origin")
        let (data, response) = try await Self.transport.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            struct Failure: Decodable { let error: String }
            let description = try? JSONDecoder().decode(Failure.self, from: data).error
            throw HowlFailure(description ?? "Howl’s local workspace returned HTTP \(status).")
        }
        return (data, status)
    }
}

@MainActor
final class HowlProcess {
    private let process = Process()
    private let output = Pipe()

    var running: Bool { process.isRunning }

    init(executable: URL, arguments: [String], origin: URL? = nil, capturesLink: Bool = true) throws {
        process.executableURL = executable
        process.arguments = arguments
        var environment = ProcessInfo.processInfo.environment
        environment.removeValue(forKey: "HOWL_WEB_APPROVAL_ORIGIN")
        if let origin { environment["HOWL_CONTROL_URL"] = origin.absoluteString }
        process.environment = environment
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = capturesLink ? output : FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
    }

    func link() async throws -> URL {
        let output = output.fileHandleForReading
        return try await Task.detached {
            var buffer = Data()
            while buffer.count < 4096, let byte = try output.read(upToCount: 1), !byte.isEmpty {
                if byte.first == 10 {
                    let line = String(decoding: buffer, as: UTF8.self)
                    if line.hasPrefix("Open "), let link = URL(string: String(line.dropFirst(5))) {
                        return link
                    }
                    buffer.removeAll(keepingCapacity: true)
                } else {
                    buffer.append(byte)
                }
            }
            throw HowlFailure("Howl could not open the profile. Check that the binary and state directory are valid.")
        }.value
    }

    func wait() async -> Bool {
        while process.isRunning {
            do { try await Task.sleep(for: .milliseconds(250)) }
            catch { return false }
        }
        return process.terminationStatus == 0
    }

    func stop() {
        if process.isRunning { process.terminate() }
    }
}

func managementOrigin(_ input: String) -> URL? {
    guard let parts = URLComponents(string: input.trimmingCharacters(in: .whitespacesAndNewlines)),
          parts.scheme == "https", let host = parts.host, !host.isEmpty,
          parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
          parts.path == "" || parts.path == "/" else { return nil }
    return parts.url
}
