import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.scenePhase) private var scenePhase
    @State private var selectedTab: WebTab = .dashboard

    enum WebTab: String, CaseIterable, Identifiable {
        case dashboard = "Dashboard"
        case logs = "Logs"
        var id: String { rawValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            if let err = vpn.errorMessage, !err.isEmpty {
                errorBanner(err)
            }
            Divider()
            webPanel
        }
        .background(Color(.systemBackground))
        .onChange(of: scenePhase) { newPhase in
            vpn.handleScenePhaseActive(newPhase == .active)
        }
    }

    private var headerBar: some View {
        VStack(spacing: 10) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 7) {
                        Circle()
                            .fill(statusColor)
                            .frame(width: 9, height: 9)
                        Text("edgeway")
                            .font(.headline.weight(.semibold))
                    }
                    Text(subtitleText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer()

                Button {
                    vpn.reloadWeb()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.body.weight(.medium))
                        .frame(width: 34, height: 34)
                }
                .buttonStyle(.bordered)
                .accessibilityLabel("Refresh")

                Button {
                    vpn.toggleVPN()
                } label: {
                    HStack(spacing: 6) {
                        if vpn.isTransitioning {
                            ProgressView()
                                .controlSize(.small)
                                .tint(.white)
                        }
                        Text(vpn.isConnected ? "Stop VPN" : (vpn.isTransitioning ? vpn.statusLabel : "Start VPN"))
                            .font(.subheadline.weight(.semibold))
                    }
                    .padding(.horizontal, 14)
                    .frame(height: 36)
                }
                .buttonStyle(.borderedProminent)
                .tint(vpn.isConnected ? .red : .accentColor)
                .disabled(vpn.isTransitioning)
            }

            Picker("View", selection: $selectedTab) {
                ForEach(WebTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(Color(.secondarySystemBackground))
    }

    private func errorBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            Text(message)
                .font(.caption)
                .foregroundStyle(.primary)
            Spacer()
            Button {
                vpn.errorMessage = nil
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(Color.orange.opacity(0.12))
    }

    @ViewBuilder
    private var webPanel: some View {
        if let url = vpn.dashboardURL(logs: selectedTab == .logs) {
            EdgewayWebView(url: url, reloadToken: vpn.webReloadToken)
                .ignoresSafeArea(edges: .bottom)
        } else {
            VStack(spacing: 12) {
                ProgressView()
                Text("Starting local edgeway UI...")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var statusColor: Color {
        switch vpn.status {
        case .connected: return .green
        case .connecting, .reasserting, .disconnecting: return .orange
        default: return .gray
        }
    }

    private var subtitleText: String {
        if vpn.isConnected {
            return "VPN active · \(SharedConfig.tunnelAddr)"
        }
        return "\(vpn.statusLabel) · Settings ready offline"
    }
}
