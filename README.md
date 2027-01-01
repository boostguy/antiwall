# edgeway

[![CodeQL](https://github.com/boostguy/edgeway/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/boostguy/edgeway/actions/workflows/github-code-scanning/codeql)
[![Release](https://img.shields.io/github/v/release/boostguy/edgeway?style=flat-square&color=58a6ff)](https://github.com/boostguy/edgeway/releases)
[![Build & Release](https://img.shields.io/github/actions/workflow/status/boostguy/edgeway/release.yml?branch=master&style=flat-square)](https://github.com/boostguy/edgeway/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/boostguy/edgeway/badge)](https://scorecard.dev/viewer/?uri=github.com/boostguy/edgeway)

A local proxy and Android/iOS VPN with two deployment regions:

- **Inside China (`-region china`, default)** — Breaks through DPI censorship directly (Google, YouTube, X, Facebook, GitHub, and most HTTPS sites) without needing a VPS, with optional Shadowsocks fallback for hard-blocked or geo-restricted domains and direct bypass for domestic traffic.
- **Overseas (`-region overseas`)** — Accelerates China websites from outside mainland China using multi-resolver GeoDNS racing and parallel/hedged CDN edge selection (unmodified TLS/HTTP, zero VPS required), bypassing global sites directly, with optional China/CN2 upstream fallback for mainland-geo-locked apps (e.g. NetEase Music, QQ Music, iQIYI). In GitHub Actions overseas benchmarks (`linux/amd64`, 12 major China sites), warm connections were faster on **11/12 domains** (**-19% median**, `685ms → 555ms`, up to **-98%** on `www.aliyun.com`).

> [!WARNING]
> **Privacy & Leak Disclaimer:** Direct DPI evasion (`Break` mode) sends crafted/fragmented DNS and TLS packets directly from your network without an outer encrypted tunnel. Destination IPs, traffic patterns, or reconstructed handshakes may still be observed or logged. **Do not rely on `edgeway` for anonymity or high-risk threat models.** Use at your own risk.

## Supported OS

- **Android** — System-wide `VpnService` APK (`v.edgeway`) with per-app split tunneling, embedded Web UI, and optional Wi-Fi LAN proxy sharing.
- **iOS** — SwiftUI + `WKWebView` app and `NEPacketTunnelProvider` extension (`ios/Edgeway.xcodeproj`) backed by `Edgeway.xcframework` (`gomobile bind`) and `tun2socks` (requires a paid Apple Developer account for the Network Extensions entitlement on physical devices).
- **macOS** — CLI binary or `.dmg` menu bar app with automatic Wi-Fi HTTP/HTTPS proxy setup and cleanup on exit.
- **Windows** — Single `.exe` with system tray icon and zero-UAC `HKCU` system proxy integration.

## How It Works

Traffic on a single port (`127.0.0.1:1080`, multiplexing HTTP, HTTPS CONNECT, SOCKS5, and the Web UI) flows through 3 tiers:

1. **Bypass** — Domestic / LAN traffic (and excluded Android apps) connects directly with zero overhead.
2. **Break** — Based on **CircumVolve** ([GFW Report — ACM CCS '26](https://gfw.report/publications/ccs26/en/)) plus modern encrypted DNS / ECH:
   - **Encrypted DNS (DoH / DoQ) & DNS evasion**: queries DoH/DoQ via reachable edge IPs (with CircumVolve forward-pointer DNS evasion fallback) to fetch unpoisoned `A`/`AAAA` and `HTTPS` (TYPE 65) records, plus **Update Edge IPs** for grouped cached/failed domains.
   - **Encrypted ClientHello (ECH) & TLS record-framing evasion**: serves stripped-`h3` `HTTPS` records with `ech=` configs so browsers encrypt SNI natively, detects client ECH (`0xfe0d`), uses Go native ECH for probes, and races TLS 1.3 outer version (`0x0304`) and SNI-aware record fragmentation without altering `ClientHello` payload bytes.
   - **HTTP `Host:` splitting** for plaintext foreign HTTP requests.
3. **Fallback** — Hard-blocked IPs and forced-fallback domains (AI services, Proton Mail, Telegram, Discord, plus custom domains) route through an embedded official [`shadowsocks/go-shadowsocks2`](https://github.com/shadowsocks/go-shadowsocks2) client when configured and started.

Android & iOS VPN tunneling is powered by [`xjasonlyu/tun2socks/v2`](https://github.com/xjasonlyu/tun2socks).

## Using

Download prebuilt Android `.apk` and Windows `.exe` binaries from **[GitHub Releases](https://github.com/boostguy/edgeway/releases)**, or run from CLI:

```bash
# Direct breakthrough mode inside China (no server required)
./edgeway

# Overseas mode: accelerate China websites from abroad (no server required)
./edgeway -region overseas

# With Shadowsocks fallback (SIP002 base64 app export or plaintext)
./edgeway -ss "ss://BASE64@host:port#tag"
```

Open `http://127.0.0.1:1080/` (or **Stats & Web UI** on Android) to switch **Region** (`Inside China` / `Overseas`), view stats/logs, save or empty your **SS Link**, toggle **Start/Stop Shadowsocks**, add **Forced fallback** domains, or click **Update Edge IPs**.

Key flags: `-region` (`china` | `overseas`), `-policy` (`work` | `none`), `-ss` (fallback proxy URI), `-addr` (`127.0.0.1:1080`), `-state` (`state.json`, `0600`), `-update` (`true`, auto OS proxy), `-tray` (`true`), `-log` (`500`), `-version`.

## Building

Requires Go 1.26+ (and Android SDK/NDK, JDK, `gomobile` for `make apk`). Versions come from git tags (`vMAJOR.MINOR.PATCH`):

```bash
make          # macOS binary -> ./edgeway
make dmg      # macOS menu bar app -> ./edgeway.dmg
make win      # Windows amd64 binary -> ./edgeway.exe
make apk      # Android arm64 APK -> ./app/edgeway.apk
make ios      # iOS XCFramework + Edgeway.app / PacketTunnel.appex (open ios/Edgeway.xcodeproj to sign & run)
make ios-sim  # iOS Simulator build (no signing required)
make test     # Run unit & anti-leak tests with -race
make release  # Bump git tag and push to trigger GitHub Release
```

For physical iPhone/iPad deployment, set `DEVELOPMENT_TEAM` and a unique `BUNDLE_ID` in [ios/Config.xcconfig](ios/Config.xcconfig), run `make xcframework`, and open `ios/Edgeway.xcodeproj` in Xcode.

## Patches Welcome

Issues, bug reports, edge IP findings, and pull requests are welcome! Please run `make test` before opening a PR.
