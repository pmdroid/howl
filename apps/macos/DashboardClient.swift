import AppKit
import AuthenticationServices
import CryptoKit
import Foundation
import os

struct ManagedDevice: Decodable, Identifiable {
    let id: String
    let fingerprint: String
    let name: String?
    let github_login: String?

    var label: String { name ?? "Device \(id.prefix(12))" }
    var decision: [String: String] { ["device": id, "fingerprint": fingerprint] }
}

struct ManagedNetwork: Decodable {
    let network: String?
    let account_managed: Bool
    let pending: [ManagedDevice]
    let approved: [ManagedDevice]
}

struct LocalDeviceRequests: Decodable {
    let membership: String
    let local: ManagedDevice
    let pending: [ManagedDevice]
}

struct MeshConnection: Decodable {
    let device: String
    let name: String?
    let kind: String
    let direct_rtt_us: Double?
    let relay_rtt_us: Double?
    let relay: String?

    var summary: String {
        var parts = [kind == "direct" ? "Direct path" : "Relay path"]
        if let direct_rtt_us { parts.append("Direct " + (direct_rtt_us / 1000).formatted(.number.precision(.fractionLength(1))) + " ms") }
        if let relay_rtt_us { parts.append("Relay " + (relay_rtt_us / 1000).formatted(.number.precision(.fractionLength(1))) + " ms") }
        return parts.joined(separator: " · ")
    }
}

struct MeshDevice: Decodable, Identifiable {
    let id: String
    let name: String
    let online: Bool?
    let last_seen_at: String?
    let connections: [MeshConnection]
}

struct ManagedDeviceDetails: Decodable {
    struct Route: Decodable {
        let ip: String
        let port: UInt16
        let expires_at: String
    }

    struct Discovery: Decodable {
        let addresses: [String]
        let relay: String?
        let expires_at: String
    }

    let id: String
    let name: String
    let fingerprint: String
    let state: String
    let network_id: String
    let network_name: String?
    let endpoint_id: String
    let online: Bool?
    let last_seen_at: String?
    let requested_at: String?
    let approved_at: String?
    let last_route_at: String?
    let home_relay: String?
    let route: Route?
    let discovery: Discovery?
    let connections: [MeshConnection]
}

struct MailboxSetting: Codable { let enabled: Bool }
struct TeamInvite: Decodable { let code: String; let github_login: String }

struct DashboardFailure: LocalizedError {
    let status: Int

    var errorDescription: String? {
        switch status {
        case 400: "Check the information and try again."
        case 401: "Sign in with the GitHub account that owns this network."
        case 404: "Howl couldn’t find this item. Refresh the dashboard and try again."
        case 409: "The network has changed. Refresh the dashboard and try again."
        case 429: "Howl couldn’t complete the request yet. Try again shortly."
        default: "Couldn’t reach network management. Try again."
        }
    }
}

struct DashboardClient {
    private struct Session: Decodable { let token: String; let github_login: String? }
    private static let transport = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)
    let origin: URL
    let login: String?
    private let token: String

    static func exchange(origin: URL, code: String, verifier: String) async throws -> DashboardClient {
        let body = try JSONEncoder().encode(["code": code, "verifier": verifier])
        let data = try await request(origin, "api/native/session", token: nil, body: body)
        let session = try JSONDecoder().decode(Session.self, from: data)
        guard digestText(session.token) else { throw HowlFailure("The control plane returned an invalid session.") }
        return DashboardClient(origin: origin, login: session.github_login, token: session.token)
    }

    func get<Value: Decodable>(_ path: String) async throws -> Value {
        try await decode(path, body: nil)
    }

    func post<Value: Decodable>(_ path: String, _ fields: some Encodable) async throws -> Value {
        try await decode(path, body: JSONEncoder().encode(fields))
    }

    func submit(_ path: String, _ fields: some Encodable) async throws {
        _ = try await Self.request(origin, path, token: token, body: JSONEncoder().encode(fields))
    }

    private func decode<Value: Decodable>(_ path: String, body: Data?) async throws -> Value {
        let data = try await Self.request(origin, path, token: token, body: body)
        return try JSONDecoder().decode(Value.self, from: data)
    }

    private static func request(_ origin: URL, _ path: String, token: String?, body: Data?) async throws -> Data {
        var request = URLRequest(url: origin.appendingPathComponent(path), timeoutInterval: 20)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let body {
            request.httpMethod = "POST"
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(origin.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")), forHTTPHeaderField: "Origin")
        }
        let (data, response) = try await transport.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else { throw DashboardFailure(status: status) }
        return data
    }
}

private func digestText(_ text: String) -> Bool {
    text.utf8.count == 64 && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
}

@MainActor
final class DashboardLogin: NSObject, ASWebAuthenticationPresentationContextProviding {
    private let scheme = "howl-workspace"
    private var browser: ASWebAuthenticationSession?
    private var window: NSWindow?

    func signIn(to origin: URL) async throws -> DashboardClient {
        guard let window = NSApp.keyWindow else { throw HowlFailure("Open the Howl window before signing in.") }
        self.window = window
        defer { browser = nil; self.window = nil }

        let secret = Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
        let verifier = secret.map { String(format: "%02x", $0) }.joined()
        let challenge = SHA256.hash(data: secret).map { String(format: "%02x", $0) }.joined()
        var start = URLComponents(url: origin.appendingPathComponent("login/native"), resolvingAgainstBaseURL: false)
        start?.queryItems = [URLQueryItem(name: "challenge", value: challenge)]
        guard let url = start?.url else { throw HowlFailure("The control plane URL is invalid.") }

        let callback: URL = try await withCheckedThrowingContinuation { continuation in
            let pending = OSAllocatedUnfairLock(initialState: Optional(continuation))
            let finish: ASWebAuthenticationSession.CompletionHandler = { url, error in
                let continuation = pending.withLock { value in
                    defer { value = nil }
                    return value
                }
                guard let continuation else { return }
                if let url { continuation.resume(returning: url) }
                else { continuation.resume(throwing: error ?? CancellationError()) }
            }
            let session: ASWebAuthenticationSession
            if #available(macOS 14.4, *) {
                session = ASWebAuthenticationSession(url: url, callback: .customScheme(scheme), completionHandler: finish)
            } else {
                session = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme, completionHandler: finish)
            }
            session.presentationContextProvider = self
            browser = session
            if !session.start() { finish(nil, HowlFailure("Couldn’t open the sign-in browser.")) }
        }
        guard let parts = URLComponents(url: callback, resolvingAgainstBaseURL: false),
              parts.scheme == scheme, parts.host == "signin", parts.path.isEmpty,
              parts.user == nil, parts.password == nil, parts.port == nil, parts.fragment == nil else {
            throw HowlFailure("Howl received an invalid sign-in response.")
        }
        if parts.queryItems?.contains(URLQueryItem(name: "error", value: "cancelled")) == true { throw CancellationError() }
        guard let items = parts.queryItems, items.count == 1, items.first?.name == "code",
              let code = items.first?.value, digestText(code) else {
            throw HowlFailure("Howl received an invalid sign-in code.")
        }
        return try await DashboardClient.exchange(origin: origin, code: code, verifier: verifier)
    }

    func cancel() { browser?.cancel() }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        window ?? ASPresentationAnchor()
    }
}
