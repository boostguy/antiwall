// Package mobile exposes the antiwall SOCKS5 + tun2socks VPN engine to Android.
// It is built with `gomobile bind` and driven by the Android VPN UI in app/.
package mobile

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	aaw "github.com/boostguy/antiwall"
)

const (
	defaultAddr = "127.0.0.1:1080"
	logLines    = 300
)

var (
	mu       sync.Mutex
	server   *aaw.SOCKSServer
	webSrv   *aaw.WebServer
	listener net.Listener
	state    *aaw.StateStore
	vpnEng   *tunBridge
	logs     = aaw.NewMemLog(logLines, nil)
)

// Start launches the local SOCKS5/HTTP/web relay on addr without attaching a
// TUN interface.
func Start(addr, stateFile string) error {
	return startCore(addr, stateFile, string(aaw.PolicyWork), "")
}

// StartVPN launches the local antiwall relay on addr and attaches
// xjasonlyu/tun2socks to the Android VpnService TUN file descriptor tunFd.
// Ownership of tunFd transfers to tun2socks (which closes it on Stop).
func StartVPN(tunFd int, mtu int, addr, stateFile, policy, ssLink string) error {
	if tunFd < 0 {
		return fmt.Errorf("antiwall: invalid TUN fd %d", tunFd)
	}
	if mtu <= 0 {
		mtu = 1500
	}

	if err := startCore(addr, stateFile, policy, ssLink); err != nil {
		closeFD(tunFd)
		return err
	}

	listenAddr := Addr()
	dialAddr := aaw.LocalDialAddr(listenAddr)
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

func startCore(addr, stateFile, policyStr, ssLink string) error {
	if addr == "" {
		addr = defaultAddr
	}
	if stateFile == "" {
		stateFile = aaw.DefaultStatePath
	}

	policyMode, err := aaw.ParsePolicyMode(policyStr)
	if err != nil {
		return err
	}
	ssLink = strings.TrimSpace(ssLink)
	upstream, err := aaw.ParseUpstreamProxy(ssLink)
	if err != nil {
		return err
	}

	mu.Lock()
	defer mu.Unlock()
	if server != nil {
		return errors.New("antiwall: already running")
	}

	st, err := aaw.OpenState(stateFile)
	if err != nil {
		return err
	}
	aaw.SetStats(st.Stats())

	const cacheTTL = 10 * time.Minute
	rc, err := aaw.OpenResolverCache(aaw.CacheConfig{
		Cache:          st.Cache(),
		DNSServers:     aaw.DefaultDNSServers,
		Port:           443,
		ConnectTimeout: 1500 * time.Millisecond,
		DNSTimeout:     800 * time.Millisecond,
		Concurrency:    16,
		TTL:            cacheTTL,
	})
	if err != nil {
		return err
	}

	host, port, err := aaw.SplitHostPortDefault(addr, 1080)
	if err != nil {
		return err
	}

	w := aaw.NewWebServer(aaw.WebConfig{
		Resolver:   rc,
		Stats:      st.Stats(),
		Logs:       logs,
		PolicyMode: policyMode,
		Upstream:   upstream.String(),
		StateFile:       stateFile,
		AutoUpdate:      false,
		HideSystemProxy: true,
		CacheTTL:        cacheTTL,
		DNSServers: aaw.DefaultDNSServers,
		SOCKSHost:  host,
		SOCKSPort:  port,
	})

	s := aaw.NewSOCKSServer(aaw.SOCKSConfig{
		Addr:           addr,
		Resolver:       rc,
		Seeds:          aaw.DefaultGoogleSeeds,
		FocusDomains:   aaw.DefaultFocusDomains(),
		PolicyMode:     policyMode,
		DialTimeout:    5 * time.Second,
		HelloTimeout:   3 * time.Second,
		TLSRaceTimeout: 2500 * time.Millisecond,
		CacheTTL:       cacheTTL,
		DNSServers:     aaw.DefaultDNSServers,
		DNSTimeout:     800 * time.Millisecond,
		UpstreamProxy:  ssLink,
		WebHandler:     w.Handler(),
		LogWriter:      logs,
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
	go func() {
		_ = s.Serve(ln)
	}()
	return nil
}

// Stop tears down tun2socks (closing the TUN fd), stops the local relay, and
// persists state.json.
func Stop() {
	mu.Lock()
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
	return aaw.LocalDialAddr(a)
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
	return strings.Join(aaw.LANProxyAddrs(a), ", ")
}

// SetListenAddr live-rebinds the proxy listener (e.g. "127.0.0.1:1080" <->
// "0.0.0.0:1080") without interrupting the running VPN.
func SetListenAddr(addr string) error {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv == nil {
		return errors.New("antiwall: not running")
	}
	return srv.SetListenAddr(addr)
}

// Policy returns the active routing policy ("work" or "none").
func Policy() string {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv == nil {
		return string(aaw.PolicyWork)
	}
	return string(srv.PolicyMode())
}

// SetPolicy switches the active routing policy immediately ("1"/"work" or "2"/"none").
func SetPolicy(mode string) error {
	pm, err := aaw.ParsePolicyMode(mode)
	if err != nil {
		return err
	}
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv == nil {
		return errors.New("antiwall: not running")
	}
	return srv.SetPolicyMode(pm)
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

// SetSS dynamically starts, updates, or stops (empty string) the Shadowsocks
// fallback client while the VPN is running.
func SetSS(link string) error {
	mu.Lock()
	srv := server
	mu.Unlock()
	if srv == nil {
		return errors.New("antiwall: not running")
	}
	return srv.SetUpstream(link)
}

// Logs returns the most recent relay and VPN log lines.
func Logs() string { return logs.String() }

// ClearLogs clears the in-memory log buffer.
func ClearLogs() { logs.Clear() }
