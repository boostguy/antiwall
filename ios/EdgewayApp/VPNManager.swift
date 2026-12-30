import Combine
import Edgeway
import Foundation
import NetworkExtension

@MainActor
final class VPNManager: ObservableObject {
    @Published var status: NEVPNStatus = .disconnected
    @Published var errorMessage: String?
    @Published var webReloadToken: Int = 0
    @Published var isPreviewServerRunning: Bool = false

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?

    init() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] note in
            guard let self, let conn = note.object as? NEVPNConnection else { return }
            Task { @MainActor in
                self.handleStatusChange(conn.status)
            }
        }
        Task {
            await loadManager()
        }
    }

    deinit {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
    }

    var isConnected: Bool { status == .connected }
    var isTransitioning: Bool { status == .connecting || status == .disconnecting || status == .reasserting }

    var statusLabel: String {
        switch status {
        case .connected: return "Connected"
        case .connecting: return "Connecting..."
        case .disconnecting: return "Disconnecting..."
        case .reasserting: return "Reconnecting..."
        case .disconnected: return "Disconnected"
        case .invalid: return "Not Configured"
        @unknown default: return "Unknown"
        }
    }

    /// URL of the live embedded edgeway Web UI:
    /// - When VPN is connected, talks directly to the PacketTunnel extension on 127.0.0.1:1080.
    /// - When VPN is disconnected, talks to the lightweight local preview server on 127.0.0.1:1081
    ///   sharing the exact same App Group state.json so settings/SS/logs remain editable offline.
    func dashboardURL(logs: Bool = false) -> URL? {
        let base: String
        if status == .connected {
            base = "http://\(SharedConfig.tunnelAddr)"
        } else if isPreviewServerRunning {
            base = "http://\(SharedConfig.previewAddr)"
        } else {
            return nil
        }
        return URL(string: logs ? "\(base)/logs" : "\(base)/")
    }

    func loadManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == SharedConfig.tunnelBundleID
            }) ?? managers.first {
                manager = existing
                handleStatusChange(existing.connection.status)
            } else {
                status = .disconnected
                ensurePreviewServerIfNeeded()
            }
        } catch {
            // Expected on unsigned / Simulator builds without NetworkExtension entitlement.
            status = .disconnected
            ensurePreviewServerIfNeeded()
        }
    }

    func toggleVPN() {
        errorMessage = nil
        if status == .connected || status == .connecting || status == .reasserting {
            stopVPN()
        } else {
            Task { await startVPN() }
        }
    }

    func startVPN() async {
        errorMessage = nil
        stopPreviewServer()

        do {
            let mgr = try await ensureConfiguredManager()
            try mgr.connection.startVPNTunnel()
        } catch {
            errorMessage = friendlyVPNError(error)
            ensurePreviewServerIfNeeded()
        }
    }

    func stopVPN() {
        errorMessage = nil
        manager?.connection.stopVPNTunnel()
    }

    func reloadWeb() {
        webReloadToken &+= 1
    }

    func handleScenePhaseActive(_ active: Bool) {
        if active {
            ensurePreviewServerIfNeeded()
            reloadWeb()
        } else if status == .disconnected || status == .invalid {
            stopPreviewServer()
        }
    }

    private func handleStatusChange(_ newStatus: NEVPNStatus) {
        let changed = (status != newStatus)
        status = newStatus
        if newStatus == .connected {
            stopPreviewServer()
            if changed {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
                    self?.reloadWeb()
                }
            }
        } else if newStatus == .disconnected || newStatus == .invalid {
            ensurePreviewServerIfNeeded()
            if changed {
                reloadWeb()
            }
        }
    }

    private func ensureConfiguredManager() async throws -> NETunnelProviderManager {
        let mgr = manager ?? NETunnelProviderManager()
        let proto = (mgr.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = SharedConfig.tunnelBundleID
        proto.serverAddress = "edgeway"
        proto.disconnectOnSleep = false
        mgr.protocolConfiguration = proto
        mgr.localizedDescription = "edgeway"
        mgr.isEnabled = true

        try await mgr.saveToPreferences()
        try await mgr.loadFromPreferences()
        manager = mgr
        return mgr
    }

    private func ensurePreviewServerIfNeeded() {
        guard status == .disconnected || status == .invalid else { return }
        if MobileRunning() {
            isPreviewServerRunning = true
            return
        }
        var err: NSError?
        let ok = MobileStart(SharedConfig.previewAddr, SharedConfig.stateFilePath, &err)
        if ok {
            isPreviewServerRunning = true
            reloadWeb()
        } else if let err {
            errorMessage = err.localizedDescription
        }
    }

    private func stopPreviewServer() {
        if isPreviewServerRunning || MobileRunning() {
            MobileStop()
            isPreviewServerRunning = false
        }
    }

    private func friendlyVPNError(_ error: Error) -> String {
        let ns = error as NSError
        if ns.domain == NEVPNErrorDomain && ns.code == NEVPNError.configurationReadWriteFailed.rawValue {
            return "Unable to save VPN profile. Make sure the app is signed with a paid Apple Developer account with the Network Extensions entitlement."
        }
        return error.localizedDescription
    }
}
