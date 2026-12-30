import Foundation

enum SharedConfig {
    static let tunnelAddr = "127.0.0.1:1080"
    static let previewAddr = "127.0.0.1:1081"
    static let tunnelIPv4Address = "10.233.233.1"
    static let tunnelIPv4Mask = "255.255.255.252"
    static let tunnelDNSAddress = "10.233.233.2"
    static let tunnelIPv6Address = "fd00:e9e::1"
    static let tunnelIPv6PrefixLength: NSNumber = 126
    static let tunnelMTU: NSNumber = 1500

    static var appGroupID: String {
        if let val = Bundle.main.object(forInfoDictionaryKey: "EdgewayAppGroup") as? String,
           !val.isEmpty, !val.contains("$(") {
            return val
        }
        return "group.v.edgeway"
    }

    static var tunnelBundleID: String {
        if let val = Bundle.main.object(forInfoDictionaryKey: "EdgewayTunnelBundleID") as? String,
           !val.isEmpty, !val.contains("$(") {
            return val
        }
        return "v.edgeway.tunnel"
    }

    /// Shared directory readable & writable by both EdgewayApp and PacketTunnel.
    /// Falls back to Application Support on Simulator / unsigned builds where the
    /// App Group entitlement is unavailable.
    static var sharedDirectoryURL: URL {
        let fm = FileManager.default
        if let groupURL = fm.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
            return groupURL
        }
        let fallback = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        try? fm.createDirectory(at: fallback, withIntermediateDirectories: true)
        return fallback
    }

    static var stateFilePath: String {
        sharedDirectoryURL.appendingPathComponent("state.json").path
    }
}
