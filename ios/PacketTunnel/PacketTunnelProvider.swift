import Foundation
import NetworkExtension
import Edgeway
import os.log

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "v.edgeway.tunnel", category: "PacketTunnel")
    private var running = false

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let settings = buildNetworkSettings()
        setTunnelNetworkSettings(settings) { [weak self] settingsError in
            guard let self else {
                completionHandler(settingsError)
                return
            }
            if let settingsError {
                self.logger.error("setTunnelNetworkSettings failed: \(settingsError.localizedDescription, privacy: .public)")
                completionHandler(settingsError)
                return
            }

            let writer = TunnelPacketWriter(packetFlow: self.packetFlow)
            var goErr: NSError?
            let ok = MobileStartPacketTunnel(
                writer,
                SharedConfig.tunnelMTU.intValue,
                SharedConfig.tunnelAddr,
                SharedConfig.stateFilePath,
                &goErr
            )
            if !ok {
                let err = goErr ?? NSError(
                    domain: "v.edgeway.tunnel",
                    code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "edgeway tunnel failed to start"]
                )
                self.logger.error("MobileStartPacketTunnel failed: \(err.localizedDescription, privacy: .public)")
                completionHandler(err)
                return
            }

            self.running = true
            self.logger.info("edgeway packet tunnel active on \(SharedConfig.tunnelAddr, privacy: .public)")
            self.readPacketsLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("stopping edgeway packet tunnel (reason=\(reason.rawValue))")
        running = false
        MobileStop()
        completionHandler()
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let cmd = String(data: messageData, encoding: .utf8) else {
            completionHandler?(nil)
            return
        }
        switch cmd {
        case "status":
            let info: [String: Any] = [
                "running": MobileRunning(),
                "vpn": MobileVPNRunning(),
                "addr": MobileAddr(),
                "upstream": MobileUpstream(),
            ]
            completionHandler?(try? JSONSerialization.data(withJSONObject: info))
        case "logs":
            completionHandler?(MobileLogs().data(using: .utf8))
        default:
            completionHandler?(nil)
        }
    }

    private func readPacketsLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.running else { return }
            for pkt in packets {
                _ = MobileWritePacket(pkt)
            }
            self.readPacketsLoop()
        }
    }

    private func buildNetworkSettings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.233.233.2")
        settings.mtu = SharedConfig.tunnelMTU

        let ipv4 = NEIPv4Settings(
            addresses: [SharedConfig.tunnelIPv4Address],
            subnetMasks: [SharedConfig.tunnelIPv4Mask]
        )
        ipv4.includedRoutes = [NEIPv4Route.default()]
        // Keep loopback, link-local, RFC1918 LANs (172.16/12, 192.168/16), and multicast
        // direct so local LAN / AirDrop / CarPlay keep working while 10.233.233.2 DNS
        // stays routed into the tunnel.
        ipv4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0"),
            NEIPv4Route(destinationAddress: "255.255.255.255", subnetMask: "255.255.255.255"),
        ]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(
            addresses: [SharedConfig.tunnelIPv6Address],
            networkPrefixLengths: [SharedConfig.tunnelIPv6PrefixLength]
        )
        ipv6.includedRoutes = [NEIPv6Route.default()]
        ipv6.excludedRoutes = [
            NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
            NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
            NEIPv6Route(destinationAddress: "ff00::", networkPrefixLength: 8),
        ]
        settings.ipv6Settings = ipv6

        // Empty matchDomains routes ALL system DNS queries through 10.233.233.2,
        // where edgeway's DoH/DoQ/evasion DNS responder answers them cleanly.
        let dns = NEDNSSettings(servers: [SharedConfig.tunnelDNSAddress])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        return settings
    }
}

/// Bridges outbound IPv4/IPv6 packets from Go tun2socks back to NEPacketTunnelFlow.
final class TunnelPacketWriter: NSObject, MobilePacketWriterProtocol {
    private let packetFlow: NEPacketTunnelFlow

    init(packetFlow: NEPacketTunnelFlow) {
        self.packetFlow = packetFlow
    }

    func writePacket(_ pkt: Data?, proto: Int) throws {
        guard let pkt, !pkt.isEmpty else { return }
        let family: NSNumber = (proto == 6) ? NSNumber(value: AF_INET6) : NSNumber(value: AF_INET)
        packetFlow.writePackets([pkt], withProtocols: [family])
    }
}
