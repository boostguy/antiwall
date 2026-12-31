// Package mobile exposes the edgeway SOCKS5 + tun2socks VPN engine to Android
// and iOS. It is built with `gomobile bind` and driven by app/ (Android) and
// ios/ (iOS SwiftUI + NEPacketTunnelProvider).
package mobile

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/boostguy/edgeway"
)

const (
	defaultAddr = "127.0.0.1:1080"
	logLines    = 300
)

var (
	mu         sync.Mutex
	server     *edgeway.SOCKSServer
	webSrv     *edgeway.WebServer
	listener   net.Listener
	state      *edgeway.StateStore
	vpnEng     *tunBridge
	activeFlow atomic.Pointer[packetFlowDevice]
	logs       = edgeway.NewMemLog(logLines, nil)
)

// Start launches the local SOCKS5/HTTP/web relay on addr without attaching a
// TUN interface, loading saved SS link, enabled state, and forced-fallback
// domains from stateFile.
func Start(addr, stateFile string) error {
	return startCore(addr, stateFile)
}

// StartVPN launches the local edgeway relay on addr and attaches
// xjasonlyu/tun2socks to the Android VpnService TUN file descriptor tunFd.
// Saved SS link, ss_enabled, and forced-fallback domains are loaded from stateFile.
// Ownership of tunFd transfers to tun2socks (which closes it on Stop).
func StartVPN(tunFd int, mtu int, addr, stateFile string) error {
	if tunFd < 0 {
		return fmt.Errorf("edgeway: invalid TUN fd %d", tunFd)
	}
	if mtu <= 0 {
		mtu = 1500
	}

	if err := startCore(addr, stateFile); err != nil {
		closeFD(tunFd)
		return err
	}

	listenAddr := Addr()
	dialAddr := edgeway.LocalDialAddr(listenAddr)
	eng, err := startTunBridge(tunFd, mtu, dialAddr)
	if err != nil {
		Stop()
		return fmt.Errorf("tun2socks: %w", err)
	}

	mu.Lock()
	vpnEng = eng
	mu.Unlock()
	_, _ = fmt.Fprintf(logs, "vpn: tun2socks active (fd=%d, mtu=%d) -> socks5://%s (listen=%s)\n", tunFd, mtu, dialAddr, listenAddr)
	return nil
}

// StartPacketTunnel launches the local edgeway relay on addr and attaches
// tun2socks to an iOS NEPacketTunnelFlow via callback-based packet I/O.
// Outbound packets are delivered to writer.WritePacket; inbound packets from
// iOS packetFlow.readPackets should be pushed via WritePacket.
func StartPacketTunnel(writer PacketWriter, mtu int, addr, stateFile string) error {
	if writer == nil {
		return errors.New("edgeway: packet writer is nil")
	}
	if mtu <= 0 {
		mtu = 1500
	}
	applyPlatformTuning()

	if err := startCore(addr, stateFile); err != nil {
		return err
	}

	listenAddr := Addr()
	dialAddr := edgeway.LocalDialAddr(listenAddr)
	eng, err := startPacketFlowBridge(writer, mtu, dialAddr)
	if err != nil {
		Stop()
		return fmt.Errorf("tun2socks: %w", err)
	}

	mu.Lock()
	vpnEng = eng
	activeFlow.Store(eng.flow)
	mu.Unlock()
	_, _ = fmt.Fprintf(logs, "vpn: tun2socks packet-flow active (mtu=%d) -> socks5://%s (listen=%s)\n", mtu, dialAddr, listenAddr)
	return nil
}

// WritePacket injects a raw IPv4 or IPv6 packet from iOS NEPacketTunnelFlow
// into the running tun2socks stack. Returns false if the tunnel is stopped or
// the packet is invalid.
func WritePacket(pkt []byte) bool {
	flow := activeFlow.Load()
	if flow == nil {
		return false
	}
	return flow.PushPacket(pkt)
}

func startCore(addr, stateFile string) error {
	if addr == "" {
		addr = defaultAddr
	}
	if stateFile == "" {
		stateFile = edgeway.DefaultStatePath
	}

	mu.Lock()
	defer mu.Unlock()
	if server != nil {
		return errors.New("edgeway: already running")
	}

	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return err
	}
	edgeway.SetStats(st.Stats())
	saved := st.Settings()

	ssLink := strings.TrimSpace(saved.SS)
	ssEnabled := saved.IsSSEnabled()
	upstream, err := edgeway.ParseUpstreamProxy(ssLink)
	if err != nil {
		_, _ = fmt.Fprintf(logs, "ignoring invalid saved ss link: %v\n", err)
		ssLink = ""
		upstream = nil
		ssEnabled = true
	}

	const cacheTTL = 10 * time.Minute
	rc, err := edgeway.OpenResolverCache(edgeway.CacheConfig{
		Cache:          st.Cache(),
		DNSServers:     edgeway.DefaultDNSServers,
		Port:           443,
		ConnectTimeout: 1500 * time.Millisecond,
		DNSTimeout:     800 * time.Millisecond,
		Concurrency:    16,
		TTL:            cacheTTL,
	})
	if err != nil {
		return err
	}

	host, port, err := edgeway.SplitHostPortDefault(addr, 1080)
	if err != nil {
		return err
	}

	activeUpstream := "direct"
	if upstream != nil && ssEnabled {
		activeUpstream = upstream.String()
	}

	region, err := edgeway.ParseRegion(saved.Region)
	if err != nil {
		region = edgeway.RegionChina
	}
	w := edgeway.NewWebServer(edgeway.WebConfig{
		State:           st,
		Resolver:        rc,
		Stats:           st.Stats(),
		Logs:            logs,
		Region:          region,
		PolicyMode:      edgeway.PolicyWork,
		Upstream:        activeUpstream,
		StateFile:       stateFile,
		AutoUpdate:      false,
		HideSystemProxy: true,
		HideCurlTest:    true,
		CacheTTL:        cacheTTL,
		DNSServers:      edgeway.DefaultDNSServers,
		SOCKSHost:       host,
		SOCKSPort:       port,
	})

	s := edgeway.NewSOCKSServer(edgeway.SOCKSConfig{
		Addr:                 addr,
		Resolver:             rc,
		Seeds:                edgeway.DefaultGoogleSeeds,
		FocusDomains:         edgeway.DefaultFocusDomains(),
		Region:               region,
		PolicyMode:           edgeway.PolicyWork,
		CustomForcedFallback: saved.ForcedFallback,
		DialTimeout:          5 * time.Second,
		HelloTimeout:         3 * time.Second,
		TLSRaceTimeout:       2500 * time.Millisecond,
		CacheTTL:             cacheTTL,
		DNSServers:           edgeway.DefaultDNSServers,
		DNSTimeout:           800 * time.Millisecond,
		UpstreamProxy:        ssLink,
		UpstreamEnabled:      edgeway.BoolPtr(ssEnabled),
		WebHandler:           w.Handler(),
		LogWriter:            logs,
	})
	w.SetProxy(s)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	server = s
	webSrv = w
	listener = ln
	state = st
	persistLocked()
	go func() {
		_ = s.Serve(ln)
	}()
	return nil
}

func persistLocked() {
	if state == nil || server == nil {
		return
	}
	cfg := edgeway.AppSettings{
		SS:             server.UpstreamSpec(),
		SSEnabled:      edgeway.BoolPtr(server.SSEnabledSetting()),
		Addr:           server.ListenAddr(),
		ForcedFallback: server.CustomForcedFallbackDomains(),
	}
	if server.Region() != edgeway.RegionChina {
		cfg.Region = string(server.Region())
	}
	state.SetSettings(cfg)
	_ = state.Save()
}

// Stop tears down tun2socks (closing the TUN fd or packet flow), stops the
// local relay, and persists state.json.
func Stop() {
	mu.Lock()
	persistLocked()
	activeFlow.Store(nil)
	eng := vpnEng
	vpnEng = nil
	srv := server
	server = nil
	webSrv = nil
	listener = nil
	st := state
	state = nil
	mu.Unlock()

	if eng != nil {
		eng.Close()
		_, _ = fmt.Fprintln(logs, "vpn: tun2socks stopped")
	}
	if srv != nil {
		_ = srv.Close()
	}
	if st != nil {
		_ = st.Save()
	}
}

// Running reports whether the local relay is currently listening.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return server != nil
}

// VPNRunning reports whether tun2socks is currently attached to a TUN fd.
func VPNRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return vpnEng != nil
}

// Addr returns the address the relay is listening on, or "" when stopped.
func Addr() string {
	mu.Lock()
	srv := server
	ln := listener
	mu.Unlock()
	if srv != nil {
		return srv.ListenAddr()
	}
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

// LocalAddr returns the loopback address (e.g. "127.0.0.1:1080") for opening
// the embedded Web UI or local connections even when listening on 0.0.0.0:1080.
func LocalAddr() string {
	a := Addr()
	if a == "" {
		return defaultAddr
	}
	return edgeway.LocalDialAddr(a)
}

// AllowLAN reports whether the relay is listening on all Wi-Fi/LAN interfaces
// (0.0.0.0:port).
func AllowLAN() bool {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv == nil {
		return false
	}
	return srv.AllowLAN()
}

// LANProxyAddrs returns comma-separated Wi-Fi/LAN proxy addresses (e.g.
// "192.168.1.190:1080") when listening on 0.0.0.0, or "" otherwise.
func LANProxyAddrs() string {
	a := Addr()
	if a == "" {
		return ""
	}
	return strings.Join(edgeway.LANProxyAddrs(a), ", ")
}

// SetListenAddr live-rebinds the proxy listener (e.g. "127.0.0.1:1080" <->
// "0.0.0.0:1080") without interrupting the running VPN.
func SetListenAddr(addr string) error {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv == nil {
		return errors.New("edgeway: not running")
	}
	if err := srv.SetListenAddr(addr); err != nil {
		return err
	}
	mu.Lock()
	persistLocked()
	mu.Unlock()
	return nil
}

// Upstream returns the credential-redacted active fallback upstream ("direct" when off).
func Upstream() string {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv == nil {
		return "direct"
	}
	return srv.UpstreamLabel()
}

func activeRegion() edgeway.Region {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		return srv.Region()
	}
	return edgeway.RegionChina
}

// Region returns the active deployment region ("china" or "overseas"),
// reading from stateFile when stopped.
func Region(stateFile string) string {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		return string(srv.Region())
	}
	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return string(edgeway.RegionChina)
	}
	reg, err := edgeway.ParseRegion(st.Settings().Region)
	if err != nil {
		return string(edgeway.RegionChina)
	}
	return string(reg)
}

// SetRegion switches between "china" (break DPI for foreign sites) and
// "overseas" (accelerate China sites from abroad), applying live if running
// and persisting to stateFile.
func SetRegion(stateFile, region string) (string, error) {
	reg, err := edgeway.ParseRegion(region)
	if err != nil {
		return "", err
	}
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		if err := srv.SetRegion(reg); err != nil {
			return "", err
		}
		mu.Lock()
		persistLocked()
		mu.Unlock()
		return string(reg), nil
	}
	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return "", err
	}
	cfg := st.Settings()
	if reg == edgeway.RegionChina {
		cfg.Region = ""
	} else {
		cfg.Region = string(reg)
	}
	st.SetSettings(cfg)
	if err := st.Save(); err != nil {
		return "", err
	}
	return string(reg), nil
}

// HasSSLink reports whether an SS link is stored (live if running, or from stateFile).
func HasSSLink(stateFile string) bool {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		return srv.HasStoredUpstream()
	}
	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return false
	}
	return strings.TrimSpace(st.Settings().SS) != ""
}

// SSRunning reports whether Shadowsocks is enabled & has a stored SS link
// (live if running, or from stateFile when stopped).
func SSRunning(stateFile string) bool {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		return srv.UpstreamEnabled()
	}
	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return false
	}
	cfg := st.Settings()
	return strings.TrimSpace(cfg.SS) != "" && cfg.IsSSEnabled()
}

// SSLabel returns the credential-redacted stored SS link, or "" when empty.
func SSLabel(stateFile string) string {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		return srv.StoredUpstreamLabel()
	}
	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return ""
	}
	raw := strings.TrimSpace(st.Settings().SS)
	if raw == "" {
		return ""
	}
	up, err := edgeway.ParseUpstreamProxy(raw)
	if err != nil {
		return ""
	}
	return up.String()
}

// SetSSLink validates and saves the SS link (applying live if running, and
// always persisting to stateFile). Returns the redacted SS label.
func SetSSLink(stateFile, link string) (string, error) {
	link = strings.TrimSpace(link)
	if link == "" {
		return "", errors.New("SS link is empty")
	}
	up, err := edgeway.ParseUpstreamProxy(link)
	if err != nil {
		return "", err
	}
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		if err := srv.SetUpstreamLink(link); err != nil {
			return "", err
		}
		mu.Lock()
		persistLocked()
		mu.Unlock()
		return up.String(), nil
	}
	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return "", err
	}
	cfg := st.Settings()
	cfg.SS = link
	if cfg.SSEnabled == nil {
		cfg.SSEnabled = edgeway.BoolPtr(true)
	}
	st.SetSettings(cfg)
	if err := st.Save(); err != nil {
		return "", err
	}
	return up.String(), nil
}

// StartSS enables Shadowsocks using the stored SS link (live if running, and
// persisted to stateFile). Fails if no SS link is stored.
func StartSS(stateFile string) error {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		if err := srv.StartUpstream(); err != nil {
			return err
		}
		mu.Lock()
		persistLocked()
		mu.Unlock()
		return nil
	}
	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return err
	}
	cfg := st.Settings()
	if strings.TrimSpace(cfg.SS) == "" {
		return errors.New("no SS link configured")
	}
	cfg.SSEnabled = edgeway.BoolPtr(true)
	st.SetSettings(cfg)
	return st.Save()
}

// StopSS stops Shadowsocks while keeping the stored SS link intact.
func StopSS(stateFile string) error {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		srv.StopUpstream()
		mu.Lock()
		persistLocked()
		mu.Unlock()
		return nil
	}
	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return err
	}
	cfg := st.Settings()
	cfg.SSEnabled = edgeway.BoolPtr(false)
	st.SetSettings(cfg)
	return st.Save()
}

// ClearSS stops Shadowsocks and erases the stored SS link.
func ClearSS(stateFile string) error {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		srv.ClearUpstream()
		mu.Lock()
		persistLocked()
		mu.Unlock()
		return nil
	}
	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return err
	}
	cfg := st.Settings()
	cfg.SS = ""
	cfg.SSEnabled = edgeway.BoolPtr(true)
	st.SetSettings(cfg)
	return st.Save()
}

// AddForcedFallback adds a domain to the custom forced-fallback list, applying
// immediately if running and persisting to stateFile.
func AddForcedFallback(stateFile, domain string) (string, error) {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv != nil {
		d, err := srv.AddForcedFallbackDomain(domain)
		if err != nil {
			return "", err
		}
		mu.Lock()
		persistLocked()
		mu.Unlock()
		return d, nil
	}
	d, err := edgeway.NormalizeDomainInput(domain)
	if err != nil {
		return "", err
	}
	st, err := edgeway.OpenState(stateFile)
	if err != nil {
		return "", err
	}
	cfg := st.Settings()
	for _, existing := range cfg.ForcedFallback {
		if existing == d {
			return d, fmt.Errorf("%s is already in the forced-fallback list", d)
		}
	}
	cfg.ForcedFallback = append(cfg.ForcedFallback, d)
	st.SetSettings(cfg)
	if err := st.Save(); err != nil {
		return "", err
	}
	return d, nil
}

// UpdateEdgeIPs discovers and caches reachable IPv4/IPv6 edge IPs across all
// grouped domains in the IP cache and failed domains recorded in stats (plus
// Facebook/Meta by default), writes the detailed report to the in-memory log,
// and returns a concise summary line for UI display.
func UpdateEdgeIPs(stateFile string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	opts := edgeway.DefaultEdgeUpdateOptions()
	opts.LogWriter = logs

	mu.Lock()
	srv := server
	st := state
	mu.Unlock()

	if st != nil {
		opts.Cache = st.Cache()
		opts.Stats = st.Stats()
	} else if stateFile != "" {
		if st2, err := edgeway.OpenState(stateFile); err == nil {
			opts.Cache = st2.Cache()
			opts.Stats = st2.Stats()
			if extra := st2.Settings().ForcedFallback; len(extra) > 0 {
				opts.ForcedFallback = append(opts.ForcedFallback, extra...)
			}
		}
	}
	if srv != nil {
		opts.ForcedFallback = srv.ForcedFallbackDomains()
	}

	rep := edgeway.UpdateEdgeIPs(ctx, opts)
	return rep.ShortSummary()
}

// FetchFacebookEdges is kept as a compatibility alias for UpdateEdgeIPs.
func FetchFacebookEdges(stateFile string) string {
	return UpdateEdgeIPs(stateFile)
}

// Logs returns the most recent relay and VPN log lines.
func Logs() string { return logs.String() }

// ClearLogs clears the in-memory log buffer.
func ClearLogs() { logs.Clear() }
