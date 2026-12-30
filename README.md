# antiwall

[![Release](https://img.shields.io/github/v/release/boostguy/antiwall?style=flat-square&color=58a6ff)](https://github.com/boostguy/antiwall/releases)
[![Build & Release](https://img.shields.io/github/actions/workflow/status/boostguy/antiwall/release.yml?branch=master&style=flat-square)](https://github.com/boostguy/antiwall/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)

A local proxy and Android VPN that breaks through DPI censorship directly (Google, YouTube, X, Facebook, GitHub, and most HTTPS sites) without needing a VPS, with optional Shadowsocks fallback for hard-blocked or geo-restricted domains and direct bypass for domestic traffic.

> [!WARNING]
> **Privacy & Leak Disclaimer:** Direct DPI evasion (`Break` mode) sends crafted/fragmented DNS and TLS packets directly from your network without an outer encrypted tunnel. Destination IPs, traffic patterns, or reconstructed handshakes may still be observed or logged. **Do not rely on `antiwall` for anonymity or high-risk threat models.** Use at your own risk.

## Supported OS

- **Android** — System-wide `VpnService` APK (`v.antiwall`) with embedded Web UI and optional Wi-Fi LAN proxy sharing.
- **macOS** — CLI binary or `.dmg` menu bar app with automatic Wi-Fi HTTP/HTTPS proxy setup and cleanup on exit.
- **Windows** — Single `.exe` with system tray icon and zero-UAC `HKCU` system proxy integration.

## How It Works

Traffic on a single port (`127.0.0.1:1080`, multiplexing HTTP, HTTPS CONNECT, SOCKS5, and the Web UI) flows through 3 tiers:

1. **Bypass** — Domestic / LAN traffic connects directly with zero overhead.
2. **Break** — Based on **CircumVolve** ([GFW Report — ACM CCS '26](https://gfw.report/publications/ccs26/en/)):
   - **DNS evasion**: forward compression pointer chains and multi-question queries to bypass DNS injection, plus **Update Edge IPs** to probe and cache reachable edge IPs for grouped cached/failed domains.
   - **TLS record-framing evasion**: races TLS 1.3 outer version (`0x0304`) and SNI-aware record fragmentation without altering `ClientHello` payload bytes.
   - **HTTP `Host:` splitting** for plaintext foreign HTTP requests.
3. **Fallback** — Hard-blocked IPs and forced-fallback domains (AI services, Proton Mail, Telegram, Discord, plus custom domains) route through an embedded official [`shadowsocks/go-shadowsocks2`](https://github.com/shadowsocks/go-shadowsocks2) client when configured and started.

Android VPN tunneling is powered by [`xjasonlyu/tun2socks/v2`](https://github.com/xjasonlyu/tun2socks).

## Using

Download prebuilt Android `.apk` and Windows `.exe` binaries from **[GitHub Releases](https://github.com/boostguy/antiwall/releases)**, or run from CLI:

```bash
# Direct breakthrough mode (no server required)
./antiwall

# With Shadowsocks fallback
./antiwall -ss "ss://method:password@host:port"
```

Open `http://127.0.0.1:1080/` (or **Stats & Test UI** on Android) to view stats/logs, save or empty your **SS Link**, toggle **Start/Stop Shadowsocks**, add **Forced fallback** domains, or click **Update Edge IPs**.

Key flags: `-ss` (fallback proxy URI), `-addr` (`127.0.0.1:1080`), `-state` (`state.json`, `0600`), `-update` (`true`, auto OS proxy), `-tray` (`true`), `-log` (`500`), `-version`.

## Building

Requires Go 1.26+ (and Android SDK/NDK, JDK, `gomobile` for `make apk`). Versions come from git tags (`vMAJOR.MINOR.PATCH`):

```bash
make          # macOS binary -> ./antiwall
make dmg      # macOS menu bar app -> ./antiwall.dmg
make win      # Windows amd64 binary -> ./antiwall.exe
make apk      # Android arm64 APK -> ./app/antiwall.apk
make test     # Run unit & anti-leak tests with -race
make release  # Bump git tag and push to trigger GitHub Release
```

## Patches Welcome

Issues, bug reports, edge IP findings, and pull requests are welcome! Please run `make test` before opening a PR.
