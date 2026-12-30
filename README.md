# antiwall

[![Release](https://img.shields.io/github/v/release/boostguy/antiwall?style=flat-square&color=58a6ff)](https://github.com/boostguy/antiwall/releases)
[![Build & Release](https://img.shields.io/github/actions/workflow/status/boostguy/antiwall/release.yml?branch=master&style=flat-square)](https://github.com/boostguy/antiwall/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Platforms](https://img.shields.io/badge/Platforms-Android%20%7C%20macOS%20%7C%20Windows-2ea043?style=flat-square)](#quick-start)

**Break through DPI censorship directly — no VPS required for Google, YouTube, X, and most HTTPS sites.**  
When a destination IP is hard-blocked, `antiwall` seamlessly falls back to an embedded official **Shadowsocks** client — all while keeping domestic traffic at full native speed.

> [!WARNING]
> **Privacy & Leak Disclaimer:** We **do not know for certain** whether or how much metadata or traffic may still leak to the GFW or intermediate network observers. Direct DPI evasion (`Break` mode) sends crafted/fragmented DNS and TLS packets directly to destination IPs from your network — destination IPs, traffic patterns, or reconstructed handshakes may still be observed, fingerprinted, or logged as DPI systems evolve. **Do not rely on `antiwall` for anonymity or high-risk threat models.** Use at your own risk.

---

## Highlights

- **Direct Censorship Breakthrough (Zero Server Needed)**  
  Implements packet-level DNS and TLS record-framing evasion from academic censorship-circumvention research so Google Search, YouTube (`googlevideo.com` video streams), X / Twitter, and general HTTPS sites work directly without paying for or routing through a relay.
- **Smart 3-Tier Routing (`Bypass` → `Break` → `Fallback`)**
  1. **Bypass** — Domestic / China domains and private networks go straight out with zero overhead.
  2. **Break** — Unblocked foreign IPs are reached directly by racing transparent TLS/DNS evasion strategies and caching the winning edge IP.
  3. **Fallback** — Hard-blocked IPs (and optional forced-fallback domains under `-policy work`) fail over automatically to Shadowsocks AEAD or SOCKS5.
- **One App, Every Device**
  - **Android VPN (`v.antiwall`)** — System-wide `VpnService` powered by official [`xjasonlyu/tun2socks/v2`](https://github.com/xjasonlyu/tun2socks), with in-TUN DNS evasion, QUIC suppression (forcing clean TCP/TLS fallback), live policy & Shadowsocks controls, and embedded Web UI.
  - **macOS** — Single binary or `.dmg` menu bar app (`Open Setting`, `Log`, `Quit`) with automatic Wi-Fi HTTP/HTTPS proxy setup and clean restore on exit.
  - **Windows** — Single `.exe` with a system tray icon (`Open Setting`, `Log`, `Quit`) and zero-UAC system proxy integration via `HKCU` Internet Settings + `wininet.dll`.
- **Single-Port Multiplexing & Dark Mobile Web UI**  
  One port (`127.0.0.1:1080`) speaks **HTTP proxy**, **HTTPS CONNECT**, **SOCKS5**, and serves a **responsive dark-mode Web UI** (`/` for live stats, settings, dynamic policy & Shadowsocks start/stop, and SOCKS5 curl test; `/logs` for bounded in-memory logs).
- **Automated Anti-Leak Checks**  
  `leak_audit_test.go` checks for common implementation leaks (unsplit plaintext `ClientHello`, accidental system DNS lookups for foreign domains, unsplit HTTP `Host:` headers, and fail-closed TLS evasion), though automated tests cannot rule out all network-level leakage.

---

## Research & Techniques

`antiwall` turns peer-reviewed censorship-evasion research and battle-tested open-source networking stacks into a practical everyday tool:

### 1. CircumVolve — ACM CCS '26 / GFW Report
Based on the censorship evasion findings published in **[GFW Report — CCS '26](https://gfw.report/publications/ccs26/en/)**:

- **DNS Censorship Evasion (`dns.go`, `dns_responder.go`)**  
  Bypasses DNS injection without requiring DoH/DoT relays by crafting RFC-compliant queries that confuse stateless/bounded DPI parsers:
  - `single-fwd-ptr` — Single question with deep forward compression pointer chain placed after the question section.
  - `pointer-chain` — Multi-question query combining `A` with a deep (`>20` hops) compression pointer chain.
  - `multi-q-ptr-aaaa` / `multi-q-ptr-a` — Multi-question queries with randomized label casing (`0x20` bit encoding) and compressed pointers.
  - `multi-q-qclass` — Multi-question queries mixing `IN` / `CH` / `HS` classes.
  - **Edge IP Filtering & Validation** — Rejects known GFW-poisoned responses by validating returned IPs against Google/GGC and Cloudflare edge ranges, probing reachability concurrently, and persisting healthy IPs in `state.json` (`0600`).
  - **Android TUN `HTTPS/SVCB` (`QTYPE 65`) Suppression** — Returns empty `NOERROR` for foreign `HTTPS` records and drops UDP/443 QUIC so mobile browsers and apps stay on TCP/TLS where record-layer evasion applies.

- **Transparent TLS Record-Framing Evasion (`tls.go`)**  
  Modifies *only* outer TLS record framing — never the `ClientHello` handshake payload — so TLS 1.2 / 1.3 transcript hashes remain 100% valid end-to-end. Strategies are raced concurrently per target:
  - **TLS 1.3 Outer Record Version (`0x0304`)**: `tls-ver-0304`, `tls-ver0304-sni`, `tls-ver0304-sub`, `tls-ver0304-scatter`.
  - **SNI-Aware Record Fragmentation**: `tls-frag-sni` (splits inside the SNI hostname), `tls-frag-preext` (splits right before `extensions_length`), `tls-frag-3way` (3-record split), `tls-frag-sni-micro` (1-byte TLS records across the SNI hostname).

- **Plaintext HTTP `Host:` Splitting (`httpproxy.go`)**  
  Splits outbound plaintext HTTP requests across the `Host:` header for foreign destinations to avoid keyword triggers.

### 2. Battle-Tested Upstream Components
- **[`shadowsocks/go-shadowsocks2`](https://github.com/shadowsocks/go-shadowsocks2)** — Official Go implementation of Shadowsocks `method` for reliable, audited fallback tunneling.
- **[`xjasonlyu/tun2socks/v2`](https://github.com/xjasonlyu/tun2socks)** — Official gVisor netstack TUN-to-SOCKS5 engine powering the Android `VpnService` app (`v.antiwall`).

---

## Architecture

```text
App / Browser / Android TUN (tun2socks/v2)
                  │
                  ▼
     antiwall (127.0.0.1:1080)
     HTTP · HTTPS · SOCKS5 · Web UI
                  │
      ┌───────────┼───────────┐
      ▼           ▼           ▼
  1. Bypass    2. Break   3. Fallback
 (China/LAN)  (CircumVolve (Shadowsocks AEAD
   Direct     DNS + TLS)    / SOCKS5)
```

---

## Quick Start

> [!NOTE]
> **First-Time Site Access:** The very first request to a newly visited blocked site (not yet in `state.json`) may fail or time out once while `antiwall` runs cold DNS evasion, probes candidate IPs, and races TLS record-framing strategies. **Simply refresh/retry once** — once the winning IP and TLS strategy are cached, subsequent loads connect quickly.

### Download Prebuilt Binaries (Android & Windows)
Every push to `master` automatically builds and publishes signed releases on **[GitHub Releases](https://github.com/boostguy/antiwall/releases)**:

- **Android**: Download `antiwall-v1.0.<N>.apk`, install, grant VPN permission, and tap **Start VPN**. Open **Stats & Test UI** (`http://127.0.0.1:1080/`) anytime to inspect stats, manage your **SS Link**, start/stop Shadowsocks, or add forced-fallback domains.
- **Windows**: Download `antiwall-windows-amd64-v1.0.<N>.exe` and double-click it (or run it from PowerShell). It starts quietly in the Windows system tray (**Open Setting** / **Log** / **Quit**), automatically configures Windows User HTTP/HTTPS proxy (no UAC prompt required), and restores it cleanly when you click **Quit**, log off, or press `Ctrl+C`. Pass `-tray=false` to run headless without a tray icon.

### macOS / CLI Usage
```bash
# Direct breakthrough mode (no VPS required)
./antiwall

# With Shadowsocks AEAD fallback for hard-blocked IPs & forced-fallback domains
./antiwall -ss "ss://method:your-password@your-server:8388"

# Check version
./antiwall -version
```

### CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-ss` | `""` | Set stored fallback proxy URI (`ss://method:pass@host:port`, base64 `ss://...`, or `socks5://host:port`). Shadowsocks is enabled by default whenever an SS link is set and can be saved, started, stopped (retaining the link), or emptied live in the Web UI. |
| `-update` | `true` | Auto-configure OS HTTP/HTTPS proxy (macOS Wi-Fi / Windows Internet Settings) on startup and disable on exit. |
| `-tray` | `true` (Windows & macOS) | Show Windows system tray / macOS menu bar icon with **Open Setting**, **Log**, and **Quit** menu items (`-tray=false` disables). |
| `-addr` | `127.0.0.1:1080` | Shared listen address for HTTP, HTTPS, SOCKS5, and Web UI (`/` and `/logs`). |
| `-state` | `state.json` | Unified `0600` state file persisting settings (SS link, enabled state, forced-fallback domains, listen addr), verified IP cache, and traffic/latency statistics. |
| `-log` | `500` | Maximum log lines buffered in memory for `/logs` (`0` disables buffering). |
| `-version` | `false` | Print version (`antiwall <version>`) and exit. |

### Web UI (`http://127.0.0.1:1080/`)
- **Stats & Telemetry**: Visits, success/failure counts, request/response bytes, and average latency grouped by **Mode** (`bypass`, `break`, `fallback`), **Domain**, **Policy**, **IP**, **Strategy**, and **Upstream**.
- **Live Controls**: Save/empty **SS Link**, toggle **Start/Stop Shadowsocks** (retaining the saved link), add/remove custom **Forced fallback** domains, click **Update Edge IPs** to discover and cache reachable edge IPs, toggle OS proxy, clear stats or IP cache, and run a built-in SOCKS5 connectivity test.
- **Logs (`/logs`)**: View and clear the bounded in-memory log buffer on desktop or mobile.

---

## Building from Source

Versions are derived from git tags (`vMAJOR.MINOR.PATCH`, e.g. `v1.0.86`) and embedded into desktop binaries (`-version`) and Android `versionName` / `versionCode` (`MAJOR*1000000 + MINOR*1000 + PATCH`).

```bash
# macOS CLI binary (default target) -> ./antiwall
make

# macOS menu bar app disk image -> ./antiwall.dmg
make dmg

# Windows amd64 binary -> ./antiwall.exe
make win

# Android VPN APK (package: v.antiwall) -> ./app/antiwall.apk
# Requires Android SDK/NDK, JDK, and gomobile
make apk

# Build all targets
make all

# Tag HEAD and push the tag to trigger a GitHub Release (or TAG=v1.1.0 make release)
make release

# Run full unit & anti-leak test suite with race detector
make test
```

> `make apk` is incremental: `gomobile bind` (`app/libs/antiwall.aar`) only runs when Go/HTML files change, and `javac`/`d8` only runs when Java sources or the AAR change. Pass `VERSION=1.0.99 make apk` to pin a specific version locally.

---

## Security & Privacy

> [!WARNING]
> **No Guarantee Against GFW Data Leakage:** DPI evasion techniques are best-effort and are **not** an anonymity or privacy tool. Because `Break` mode connects directly to remote servers without an outer encrypted tunnel, we cannot guarantee that DNS queries, SNI/fragmented handshake bytes, destination IPs, or traffic metadata will not leak to or be reconstructed by the GFW or your ISP. For sensitive traffic, route everything through a trusted full-tunnel encrypted proxy or VPN.

- All local state (cached IPs and statistics) is stored in a single `0600` file via atomic rename (`state.json`).
- Shadowsocks passwords are redacted in logs, stats, and Web UI responses.
- Run `go test -race -v -run TestAudit ./...` to run the local anti-leak audit tests.
