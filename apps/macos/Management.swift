import AppKit
import AuthenticationServices
import SwiftUI

struct NetworkManagement: View {
    let state: WorkspaceState
    @Binding var client: DashboardClient?
    let openSettings: () -> Void
    @State private var browser = DashboardLogin()
    @State private var network: ManagedNetwork?
    @State private var mailbox: MailboxSetting?
    @State private var device: ManagedDevice?
    @State private var confirmation: (ManagedDevice, String)?
    @State private var issue: String?
    @State private var signingIn = false
    @State private var saving = false
    @State private var refresh = 0
    @State private var inviteLogin = ""
    @State private var invite: TeamInvite?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                if let issue { Text(issue).foregroundStyle(Theme.warning).textSelection(.enabled) }
                if let client, client.origin == state.controlOrigin {
                    if let network {
                        dashboard(network, client: client)
                    } else if issue == nil {
                        ProgressView("Loading your network…")
                    } else {
                        Button("Try again") { refresh += 1 }
                    }
                } else {
                    signIn
                }
            }
            .padding(22).frame(maxWidth: 1100, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .center)
        }
        .task(id: refresh) {
            guard let client, client.origin == state.controlOrigin else { return }
            while !Task.isCancelled {
                await load(client)
                try? await Task.sleep(for: .seconds(12))
            }
        }
        .onDisappear { browser.cancel() }
        .sheet(item: $device) { device in
            if let client { NetworkDeviceDetails(client: client, device: device) { refresh += 1 } }
        }
        .confirmationDialog("Review device fingerprint", isPresented: Binding(
            get: { confirmation != nil }, set: { if !$0 { confirmation = nil } }
        ), titleVisibility: .visible, presenting: confirmation) { (device, action) in
            Button(action == "approve" ? "Approve device" : "Deny request", role: action == "deny" ? .destructive : nil) {
                guard let client else { return }
                run(client) { try await client.submit("api/devices/\(action)", device.decision) }
            }
        } message: { (device, _) in
            Text("\(device.label)\n\(device.fingerprint)")
        }
    }

    private var signIn: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Manage your network").font(.title2.bold())
            Text("Sign in with the GitHub account that owns this network.").foregroundStyle(Theme.muted)
            if let origin = state.controlOrigin {
                Button(signingIn ? "Signing in…" : "Sign in with GitHub", systemImage: "person.crop.circle") {
                    signingIn = true
                    issue = nil
                    let profile = state.profile
                    Task {
                        defer { signingIn = false }
                        do {
                            let signedIn = try await browser.signIn(to: origin)
                            guard state.profile == profile, state.controlOrigin == origin else { return }
                            client = signedIn
                            refresh += 1
                        } catch is CancellationError {
                        } catch let error as ASWebAuthenticationSessionError where error.code == .canceledLogin {
                        } catch {
                            issue = error.localizedDescription
                        }
                    }
                }
                .buttonStyle(HowlButton(primary: true)).disabled(signingIn)
            } else {
                Button("Choose control plane", action: openSettings).buttonStyle(HowlButton(primary: true))
            }
        }
    }

    private func dashboard(_ network: ManagedNetwork, client: DashboardClient) -> some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 5) {
                    Text(client.login.map { "@\($0)" } ?? "Your Howl network").font(.title2.bold())
                    if let id = network.network { DeviceValue(label: "Network ID", value: id) }
                }
                Spacer()
                Button("Reload", systemImage: "arrow.clockwise") { refresh += 1 }
                    .labelStyle(.iconOnly).help("Reload network").buttonStyle(HowlButton())
                Button("Sign out") {
                    run(client, reload: false) {
                        try await client.submit("logout", [String: String]())
                        clearSession()
                    }
                }.buttonStyle(HowlButton()).disabled(saving)
            }
            if network.account_managed {
                pending(network.pending)
            }
            Text("Approved devices").font(.headline)
            if network.approved.isEmpty {
                Text("Approved devices appear here after enrollment.").foregroundStyle(Theme.muted)
            } else {
                VStack(spacing: 0) {
                    ForEach(network.approved) { item in
                        Button { device = item } label: {
                            HStack(spacing: 10) {
                                Image(systemName: "desktopcomputer").foregroundStyle(Theme.green)
                                Text(item.label).fontWeight(.medium)
                                if let login = item.github_login { Text("@\(login)").foregroundStyle(Theme.muted) }
                                if item.id == state.overview?.device { Text("This Mac").foregroundStyle(Theme.muted) }
                                Spacer()
                                Image(systemName: "chevron.right").foregroundStyle(Theme.muted)
                            }
                            .padding(10).contentShape(Rectangle())
                        }.buttonStyle(.plain)
                        if item.id != network.approved.last?.id { rule() }
                    }
                }
                .background(Theme.panel, in: RoundedRectangle(cornerRadius: 7))
                MeshMap(client: client, refresh: refresh) { id in device = network.approved.first { $0.id == id } }
            }
            if network.account_managed { inviteForm(client) }
            if let mailbox, network.network != nil {
                Toggle("Encrypted offline mailbox", isOn: Binding(get: { mailbox.enabled }, set: { enabled in
                    run(client) {
                        self.mailbox = try await client.post("api/mailbox/settings", MailboxSetting(enabled: enabled))
                    }
                }))
                .toggleStyle(.switch).disabled(saving)
            }
        }
    }

    private func pending(_ devices: [ManagedDevice]) -> some View {
        VStack(alignment: .leading, spacing: 9) {
            Text("Pending requests").font(.headline)
            if devices.isEmpty {
                Text("No devices are waiting for approval.").foregroundStyle(Theme.muted)
            } else {
                Text("Match the fingerprint on the requesting device before you approve it.").foregroundStyle(Theme.muted)
                ForEach(devices) { item in
                    VStack(alignment: .leading, spacing: 7) {
                        Button(item.label) { device = item }.buttonStyle(.link)
                        if let login = item.github_login { Text("@\(login)").foregroundStyle(Theme.muted) }
                        DeviceValue(label: "Fingerprint", value: item.fingerprint)
                        HStack {
                            Button("Approve") { confirmation = (item, "approve") }.buttonStyle(HowlButton(primary: true))
                            Button("Deny", role: .destructive) { confirmation = (item, "deny") }.buttonStyle(HowlButton())
                        }.disabled(saving)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10).background(Theme.panel, in: RoundedRectangle(cornerRadius: 7))
                }
            }
        }
    }

    private func inviteForm(_ client: DashboardClient) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Invite a teammate").font(.headline)
            HStack {
                TextField("GitHub username", text: $inviteLogin).textFieldStyle(.roundedBorder).frame(maxWidth: 300)
                Button("Create invite code") {
                    run(client, reload: false) {
                        invite = try await client.post("api/team/invites", ["github_login": inviteLogin])
                        inviteLogin = ""
                    }
                }.disabled(saving || inviteLogin.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            if let invite {
                Text("Invite for @\(invite.github_login) · Expires after 24 hours").foregroundStyle(Theme.muted)
                DeviceValue(label: "Invite code", value: invite.code)
                Button("Copy invite code", systemImage: "doc.on.doc") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(invite.code, forType: .string)
                }.buttonStyle(HowlButton())
            }
        }
    }

    private func load(_ active: DashboardClient) async {
        guard !saving else { return }
        do {
            let latest: ManagedNetwork = try await active.get("api/devices")
            let setting: MailboxSetting? = if latest.network != nil { try await active.get("api/mailbox/settings") } else { nil }
            guard !Task.isCancelled, active.origin == state.controlOrigin, !saving else { return }
            network = latest
            mailbox = setting
            issue = nil
        } catch {
            if !Task.isCancelled, !saving { failed(error) }
        }
    }

    private func run(_ active: DashboardClient, reload: Bool = true, action: @escaping @MainActor () async throws -> Void) {
        saving = true
        issue = nil
        Task {
            defer { saving = false }
            do {
                try await action()
                if reload, client?.origin == active.origin { refresh += 1 }
            } catch { failed(error) }
        }
    }

    private func failed(_ error: any Error) {
        if (error as? DashboardFailure)?.status == 401 { clearSession() }
        issue = error.localizedDescription
    }

    private func clearSession() {
        client = nil
        network = nil
        device = nil
        mailbox = nil
        invite = nil
        refresh += 1
    }
}

struct DeviceValue: View {
    let label: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label).font(.caption).foregroundStyle(Theme.muted)
            Text(value).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
        }
    }
}

struct LocalApprovals: View {
    let api: LocalHowl
    @State private var requests: LocalDeviceRequests?
    @State private var issue: String?
    @State private var decision: (ManagedDevice, String)?
    @State private var busy = false
    @State private var refresh = 0

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("This device").font(.title2.bold())
                    Spacer()
                    Button("Reload", systemImage: "arrow.clockwise") { refresh += 1 }
                        .labelStyle(.iconOnly).buttonStyle(HowlButton()).help("Reload device requests")
                }
                if let issue { Text(issue).foregroundStyle(Theme.warning) }
                if let requests {
                    Text(requests.membership.capitalized).foregroundStyle(Theme.muted)
                    if requests.membership == "pending" {
                        Text("Ask the network owner to match this fingerprint and approve your device.").foregroundStyle(Theme.muted)
                    }
                    DeviceValue(label: "Fingerprint", value: requests.local.fingerprint)
                    DeviceValue(label: "Device ID", value: requests.local.id)
                    if requests.membership == "founder" {
                        Text("Pending requests").font(.headline)
                        if requests.pending.isEmpty { Text("No devices are waiting for approval.").foregroundStyle(Theme.muted) }
                        else { Text("Match each fingerprint on the requesting device before approving it.").foregroundStyle(Theme.muted) }
                        ForEach(requests.pending) { device in
                            VStack(alignment: .leading, spacing: 8) {
                                DeviceValue(label: "Fingerprint", value: device.fingerprint)
                                DeviceValue(label: "Device ID", value: device.id)
                                HStack {
                                    Button("Approve") { decision = (device, "approve_device") }.buttonStyle(HowlButton(primary: true))
                                    Button("Deny", role: .destructive) { decision = (device, "deny_device") }.buttonStyle(HowlButton())
                                }.disabled(busy)
                            }
                        }
                    }
                } else if issue == nil {
                    ProgressView("Loading device requests…")
                }
            }
            .padding(22).frame(maxWidth: 1100, alignment: .leading).frame(maxWidth: .infinity)
        }
        .task(id: refresh) {
            while !Task.isCancelled {
                if !busy {
                    do {
                        let latest: LocalDeviceRequests = try await api.call("device_requests")
                        if !Task.isCancelled, !busy { requests = latest; issue = nil }
                    } catch { if !Task.isCancelled, !busy { issue = error.localizedDescription } }
                }
                try? await Task.sleep(for: .seconds(10))
            }
        }
        .confirmationDialog("Review device fingerprint", isPresented: Binding(
            get: { decision != nil }, set: { if !$0 { decision = nil } }
        ), titleVisibility: .visible, presenting: decision) { (device, action) in
            Button(action == "approve_device" ? "Approve device" : "Deny request", role: action == "deny_device" ? .destructive : nil) {
                busy = true
                Task {
                    defer { busy = false }
                    do {
                        let _: EmptyResponse = try await api.call(action, device.decision)
                        refresh += 1
                    } catch { issue = error.localizedDescription }
                }
            }
        } message: { (device, _) in Text(device.fingerprint) }
    }
}
