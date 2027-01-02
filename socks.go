package edgeway

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SOCKS5 protocol constants (RFC 1928).
const (
	socksVersion   = 0x05
	socksNoAuth    = 0x00
	socksNoMethods = 0xff

	socksCmdConnect = 0x01

	socksAtypIPv4   = 0x01
	socksAtypDomain = 0x03
	socksAtypIPv6   = 0x04

	socksRepSuccess       = 0x00
	socksRepGeneralFail   = 0x01
	socksRepHostUnreach   = 0x04
	socksRepConnRefused   = 0x05
	socksRepCmdNotSupport = 0x07
)

// DomainGroup names a group of domains that share transparent TLS
// record-framing strategies and telemetry bucketing. Only TLS record
// framing/outer version changes, never the ClientHello handshake bytes, so
// client certificate verification stays valid.
type DomainGroup struct {
	Name       string
	Strategies []TLSStrategy
}

var (
	// X / Twitter + twimg assets (Cloudflare): 0x0304 outer record version
	// bypasses active SNI reset while preserving the ClientHello transcript hash.
	groupX = DomainGroup{"x-web", []TLSStrategy{
		TLSVer0304, TLSVer0304Sub, TLSVer0304SNI, TLSVer0304Scatter,
		TLSSNIFrag, TLSSNIPreExt,
	}}
	// Google web: record fragmentation and 0x0304 record-version framing.
	groupGoogle = DomainGroup{"google-web", []TLSStrategy{
		TLSSNIFrag, TLSSNIPreExt, TLSVer0304, TLSVer0304Sub,
		TLSSNIFrag3, TLSSNIMicro,
	}}
	// YouTube video streaming (*.googlevideo.com / *.c.youtube.com on GVS/GGC):
	// subheader/scatter 0x0304 framing bypasses GFW SNI reset on both IPv6
	// (2404:6800::/32) and IPv4 GGC nodes without tripping single-record RSTs.
	groupGoogleVideo = DomainGroup{"youtube-video", []TLSStrategy{
		TLSVer0304Sub, TLSVer0304Scatter, TLSVer0304SNI, TLSVer0304,
		TLSSNIMicro, TLSSNIFrag3, TLSSNIFrag, TLSSNIPreExt,
	}}
	// YouTube web + static assets.
	groupYouTube = DomainGroup{"youtube-web", []TLSStrategy{
		TLSVer0304Sub, TLSVer0304Scatter, TLSVer0304, TLSVer0304SNI,
		TLSSNIMicro, TLSSNIFrag3, TLSSNIPreExt, TLSSNIFrag,
	}}
	// GitHub web, API, assets, and raw.githubusercontent.com:
	// Split inside SNI with 0x0304 outer version first. Single-record 0x0304
	// triggers 100% GFW RST on raw.githubusercontent.com and intermittent SNI
	// drops on github.com/collector.github.com, whereas SNI-split framing stays
	// fast and reliable across both Azure (20.x/140.82.x) and Fastly (185.199.x).
	groupGitHub = DomainGroup{"github-web", []TLSStrategy{
		TLSVer0304SNI, TLSSNIFrag, TLSVer0304Sub, TLSSNIFrag3,
		TLSSNIPreExt, TLSVer0304,
	}}
	// General foreign / default TLS hosts: try zero-overhead 0x0304 first, then
	// SNI record fragmentation for servers that reject 0x0304 outer version.
	groupForeign = DomainGroup{"foreign-frag", []TLSStrategy{
		TLSVer0304, TLSSNIFrag, TLSSNIPreExt, TLSVer0304Sub, TLSSNIFrag3, TLSSNIMicro,
	}}
	groupForcedFallback = DomainGroup{Name: "forced-fallback"}
)

// isTLSPort reports whether port is a known client-speaks-first TLS port that
// should go through relayTLS (SNI inspection + record-framing evasion).
func isTLSPort(port int) bool {
	switch port {
	case 443, 8443, 4443, 2053, 2083, 2087, 2096, 5228:
		return true
	default:
		return false
	}
}

func domainGroupFor(host string) DomainGroup {
	d := normalizeDomain(host)
	switch {
	case IsXDomain(d):
		return groupX
	case IsGitHubDomain(d):
		return groupGitHub
	case IsGoogleGGCDomain(d):
		return groupGoogleVideo
	case isYouTubeDomain(d):
		return groupYouTube
	case isGoogleDomain(d) || IsGoogleEdgeDomain(d):
		return groupGoogle
	default:
		return groupForeign
	}
}

// SOCKSConfig configures the combined SOCKS5 + HTTP proxy + web UI server.
type SOCKSConfig struct {
	Addr string

	Resolver     *ResolverCache
	Seeds        []string
	FocusDomains []string

	// Region selects inside-China DPI evasion (RegionChina, default) or
	// overseas China-site acceleration (RegionOverseas).
	Region Region

	// OverseasDNSServers optionally overrides the UDP resolvers queried during
	// cold Overseas Mode edge discovery (defaults to overseasDNSResolvers).
	OverseasDNSServers []string
	// AllowLoopbackOverseas permits loopback IPs in Overseas Mode cold DNS
	// discovery (used only by unit tests).
	AllowLoopbackOverseas bool

	// PolicyMode controls forced-fallback domain routing (PolicyWork vs PolicyNone).
	PolicyMode PolicyMode
	// ForcedFallbackDomains overrides defaultForcedFallbackDomains when PolicyMode == PolicyWork.
	ForcedFallbackDomains []string
	// CustomForcedFallback lists user-added forced-fallback domains merged with the built-in defaults.
	CustomForcedFallback []string

	// TLSStrategy optionally pins one transparent relay strategy. Empty = auto.
	TLSStrategy TLSStrategy

	DialTimeout    time.Duration
	HelloTimeout   time.Duration
	TLSRaceTimeout time.Duration
	CacheTTL       time.Duration

	DNSServers []string
	DNSTimeout time.Duration

	// UpstreamProxy configures the stored Tier-3 fallback link (ss://, socks5://, http://, https://).
	UpstreamProxy string
	// UpstreamEnabled controls whether Shadowsocks fallback starts enabled (nil defaults to true).
	// Without UpstreamProxy configured, fallback cannot run regardless of UpstreamEnabled.
	UpstreamEnabled *bool

	// WebHandler serves local status/stats/logs pages on the same proxy port.
	WebHandler http.Handler

	// LogWriter receives per-connection logs. Nil means stderr (or discard when Quiet).
	LogWriter io.Writer
	Quiet     bool
}

type strategyEntry struct {
	strat TLSStrategy
	at    time.Time
}

type bypassIPEntry struct {
	ip  string
	exp time.Time
}

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 256*1024)
		return &b
	},
}

// SOCKSServer tunnels TCP through 3-tier routing (bypass -> break -> fallback)
// and accepts SOCKS5, HTTP proxy, and optional local web UI requests on one port.
type SOCKSServer struct {
	cfg            SOCKSConfig
	focus          []string
	forcedFallback []string
	log            *log.Logger

	cfgMu           sync.RWMutex
	region          Region
	policyMode      PolicyMode
	storedUpstream  *UpstreamProxy
	upstreamEnabled bool
	upstreamErr     error
	customForced    []string

	upConnMu sync.Mutex
	upConns  map[net.Conn]struct{}

	stratMu    sync.Mutex
	stratCache map[string]strategyEntry

	bypassIPMu    sync.RWMutex
	bypassIPCache map[string]bypassIPEntry

	saveMu   sync.Mutex
	lastSave time.Time

	lnMu       sync.Mutex
	lnCond     *sync.Cond
	ln         net.Listener
	listenSpec string
	rebinding  bool
	closed     bool
}

func NewSOCKSServer(cfg SOCKSConfig) *SOCKSServer {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:1080"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.HelloTimeout <= 0 {
		cfg.HelloTimeout = 3 * time.Second
	}
	if cfg.TLSRaceTimeout <= 0 {
		cfg.TLSRaceTimeout = 2500 * time.Millisecond
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 10 * time.Minute
	}
	if cfg.DNSTimeout <= 0 {
		cfg.DNSTimeout = 800 * time.Millisecond
	}
	if cfg.Region == "" {
		cfg.Region = RegionChina
	}
	if cfg.PolicyMode == "" {
		cfg.PolicyMode = PolicyWork
	}
	var forced []string
	if len(cfg.ForcedFallbackDomains) > 0 {
		forced = append([]string(nil), cfg.ForcedFallbackDomains...)
	}
	out := cfg.LogWriter
	if out == nil {
		out = io.Discard
		if !cfg.Quiet {
			out = os.Stderr
		}
	}
	up, upErr := ParseUpstreamProxy(cfg.UpstreamProxy)
	upEnabled := true
	if cfg.UpstreamEnabled != nil {
		upEnabled = *cfg.UpstreamEnabled
	}
	var customForced []string
	seenCustom := make(map[string]struct{})
	for _, raw := range cfg.CustomForcedFallback {
		d, err := NormalizeDomainInput(raw)
		if err != nil {
			continue
		}
		if _, dup := seenCustom[d]; dup {
			continue
		}
		seenCustom[d] = struct{}{}
		customForced = append(customForced, d)
	}
	srv := &SOCKSServer{
		cfg:             cfg,
		focus:           append([]string(nil), cfg.FocusDomains...),
		region:          cfg.Region,
		policyMode:      cfg.PolicyMode,
		forcedFallback:  forced,
		customForced:    customForced,
		log:             log.New(out, "socks: ", log.LstdFlags|log.Lmsgprefix),
		storedUpstream:  up,
		upstreamEnabled: upEnabled,
		upstreamErr:     upErr,
		upConns:         make(map[net.Conn]struct{}),
		stratCache:      make(map[string]strategyEntry),
		bypassIPCache:   make(map[string]bypassIPEntry),
		listenSpec:      cfg.Addr,
	}
	srv.lnCond = sync.NewCond(&srv.lnMu)
	return srv
}

// Region returns the currently active deployment region (RegionChina or RegionOverseas).
func (s *SOCKSServer) Region() Region {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if s.region == "" {
		return RegionChina
	}
	return s.region
}

// SetRegion switches between inside-China DPI evasion (RegionChina) and
// overseas China acceleration (RegionOverseas) immediately for new connections.
func (s *SOCKSServer) SetRegion(region Region) error {
	if region != RegionChina && region != RegionOverseas {
		return fmt.Errorf("unknown region %q (use china or overseas)", region)
	}
	s.cfgMu.Lock()
	prev := s.region
	s.region = region
	s.cfgMu.Unlock()
	if prev != region {
		s.log.Printf("region changed: %s -> %s", prev, region)
	}
	return nil
}

// defaultForcedLocked returns the active built-in forced-fallback list for the
// current region (unless an explicit ForcedFallbackDomains override was set).
// Caller must hold s.cfgMu (read or write lock).
func (s *SOCKSServer) defaultForcedLocked() []string {
	if len(s.forcedFallback) > 0 {
		return s.forcedFallback
	}
	if s.region == RegionOverseas {
		return defaultOverseasForcedFallbackDomains
	}
	return defaultForcedFallbackDomains
}

// PolicyMode returns the currently active routing policy (PolicyWork or PolicyNone).
func (s *SOCKSServer) PolicyMode() PolicyMode {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.policyMode
}

// SetPolicyMode switches the routing policy immediately for all subsequent
// connections.
func (s *SOCKSServer) SetPolicyMode(mode PolicyMode) error {
	if mode != PolicyWork && mode != PolicyNone {
		return fmt.Errorf("unknown policy %q (use work or none)", mode)
	}
	s.cfgMu.Lock()
	prev := s.policyMode
	s.policyMode = mode
	s.cfgMu.Unlock()
	if prev != mode {
		s.log.Printf("policy changed: %s -> %s", prev, mode)
	}
	return nil
}

// currentUpstream returns the active fallback upstream proxy (or nil when
// unconfigured or stopped).
func (s *SOCKSServer) currentUpstream() *UpstreamProxy {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if !s.upstreamEnabled {
		return nil
	}
	return s.storedUpstream
}

// UpstreamLabel returns the credential-redacted description of the active
// fallback upstream ("direct" when disabled or unconfigured).
func (s *SOCKSServer) UpstreamLabel() string {
	return s.currentUpstream().String()
}

// HasStoredUpstream reports whether an SS/fallback link is stored (even if stopped).
func (s *SOCKSServer) HasStoredUpstream() bool {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.storedUpstream != nil
}

// StoredUpstreamLabel returns the credential-redacted label of the stored
// SS/fallback link ("" when no link is configured).
func (s *SOCKSServer) StoredUpstreamLabel() string {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if s.storedUpstream == nil {
		return ""
	}
	return s.storedUpstream.String()
}

// UpstreamSpec returns the raw stored upstream proxy URI (including credentials,
// if configured) for owner-only (0600) state persistence, or "" when empty.
func (s *SOCKSServer) UpstreamSpec() string {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if s.storedUpstream != nil {
		return s.storedUpstream.Raw
	}
	return ""
}

// UpstreamEnabled reports whether a Shadowsocks/fallback upstream is actively running.
func (s *SOCKSServer) UpstreamEnabled() bool {
	return s.currentUpstream() != nil
}

// SSEnabledSetting reports the persisted enabled preference (true by default;
// Shadowsocks only actually runs when a stored link is also present).
func (s *SOCKSServer) SSEnabledSetting() bool {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.upstreamEnabled
}

// SetUpstreamLink updates the stored Shadowsocks/fallback link.
// Passing an empty string clears the stored link (same as ClearUpstream).
// When setting a non-empty link, the current enabled preference is preserved
// (which defaults to true, so setting a link after empty starts immediately).
func (s *SOCKSServer) SetUpstreamLink(spec string) error {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		s.ClearUpstream()
		return nil
	}
	next, err := ParseUpstreamProxy(spec)
	if err != nil {
		return err
	}
	s.cfgMu.Lock()
	wasRunning := s.storedUpstream != nil && s.upstreamEnabled
	s.storedUpstream = next
	s.upstreamErr = nil
	nowRunning := s.upstreamEnabled
	s.cfgMu.Unlock()

	if wasRunning {
		s.closeActiveUpstreamConns()
	}
	if nowRunning {
		s.log.Printf("upstream set & active -> %s", next.String())
	} else {
		s.log.Printf("upstream link saved (stopped) -> %s", next.String())
	}
	return nil
}

// StartUpstream enables Shadowsocks fallback using the currently stored link.
// Returns an error if no SS link is stored.
func (s *SOCKSServer) StartUpstream() error {
	s.cfgMu.Lock()
	if s.storedUpstream == nil {
		s.cfgMu.Unlock()
		return fmt.Errorf("no SS link configured")
	}
	already := s.upstreamEnabled
	s.upstreamEnabled = true
	label := s.storedUpstream.String()
	s.cfgMu.Unlock()
	if !already {
		s.log.Printf("upstream started -> %s", label)
	}
	return nil
}

// StopUpstream disables Shadowsocks fallback while keeping the stored SS link
// intact so it can be restarted with one click.
func (s *SOCKSServer) StopUpstream() {
	s.cfgMu.Lock()
	wasRunning := s.storedUpstream != nil && s.upstreamEnabled
	s.upstreamEnabled = false
	s.cfgMu.Unlock()
	if wasRunning {
		s.closeActiveUpstreamConns()
		s.log.Printf("upstream stopped (link retained)")
	}
}

// ClearUpstream stops Shadowsocks fallback and erases the stored SS link.
// The enabled preference resets to true so the next configured link starts
// automatically.
func (s *SOCKSServer) ClearUpstream() {
	s.cfgMu.Lock()
	wasRunning := s.storedUpstream != nil && s.upstreamEnabled
	hadStored := s.storedUpstream != nil
	s.storedUpstream = nil
	s.upstreamEnabled = true
	s.upstreamErr = nil
	s.cfgMu.Unlock()
	if wasRunning {
		s.closeActiveUpstreamConns()
	}
	if hadStored {
		s.log.Printf("upstream cleared (direct)")
	}
}

// SetUpstream sets and immediately activates spec (or stops & clears when
// spec == ""). Active connections on any previous upstream are closed.
func (s *SOCKSServer) SetUpstream(spec string) error {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		s.ClearUpstream()
		return nil
	}
	next, err := ParseUpstreamProxy(spec)
	if err != nil {
		return err
	}
	s.cfgMu.Lock()
	wasRunning := s.storedUpstream != nil && s.upstreamEnabled
	s.storedUpstream = next
	s.upstreamEnabled = true
	s.upstreamErr = nil
	s.cfgMu.Unlock()

	if wasRunning {
		s.closeActiveUpstreamConns()
	}
	s.log.Printf("upstream started -> %s", next.String())
	return nil
}

// DefaultForcedFallbackDomains returns the built-in forced-fallback domain list
// for the currently active region.
func (s *SOCKSServer) DefaultForcedFallbackDomains() []string {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return append([]string(nil), s.defaultForcedLocked()...)
}

// CustomForcedFallbackDomains returns the user-added forced-fallback domains.
func (s *SOCKSServer) CustomForcedFallbackDomains() []string {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return append([]string(nil), s.customForced...)
}

// AddForcedFallbackDomain normalizes and adds raw to the user forced-fallback list.
func (s *SOCKSServer) AddForcedFallbackDomain(raw string) (string, error) {
	d, err := NormalizeDomainInput(raw)
	if err != nil {
		return "", err
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	for _, existing := range s.defaultForcedLocked() {
		if normalizeDomain(existing) == d {
			return d, fmt.Errorf("%s is already in the built-in forced-fallback list", d)
		}
	}
	for _, existing := range s.customForced {
		if existing == d {
			return d, fmt.Errorf("%s is already in the forced-fallback list", d)
		}
	}
	s.customForced = append(s.customForced, d)
	s.log.Printf("forced-fallback added: %s", d)
	return d, nil
}

// RemoveForcedFallbackDomain removes domain from the user forced-fallback list.
func (s *SOCKSServer) RemoveForcedFallbackDomain(raw string) bool {
	d := normalizeDomain(raw)
	if d == "" {
		return false
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	for i, existing := range s.customForced {
		if existing == d {
			s.customForced = append(s.customForced[:i], s.customForced[i+1:]...)
			s.log.Printf("forced-fallback removed: %s", d)
			return true
		}
	}
	return false
}

// ForcedFallbackDomains returns the currently active forced-fallback domains
// (built-in defaults for the active region plus user-added domains; empty when
// PolicyMode is PolicyNone).
func (s *SOCKSServer) ForcedFallbackDomains() []string {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if s.policyMode != PolicyWork {
		return nil
	}
	base := s.defaultForcedLocked()
	out := make([]string, 0, len(base)+len(s.customForced))
	out = append(out, base...)
	out = append(out, s.customForced...)
	return out
}

type trackedUpstreamConn struct {
	net.Conn
	server *SOCKSServer
	once   sync.Once
}

func (c *trackedUpstreamConn) Close() error {
	c.once.Do(func() {
		c.server.untrackUpstreamConn(c.Conn)
	})
	return c.Conn.Close()
}

func (c *trackedUpstreamConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return copyWithPool(c.Conn, r)
}

func (c *trackedUpstreamConn) WriteTo(w io.Writer) (int64, error) {
	if wt, ok := c.Conn.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}
	return copyWithPool(w, c.Conn)
}

func (c *trackedUpstreamConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (s *SOCKSServer) dialUpstream(up *UpstreamProxy, addr string) (net.Conn, error) {
	conn, err := up.Dial("tcp", addr, s.cfg.DialTimeout)
	if err != nil {
		return nil, err
	}
	s.upConnMu.Lock()
	s.upConns[conn] = struct{}{}
	s.upConnMu.Unlock()
	return &trackedUpstreamConn{Conn: conn, server: s}, nil
}

func (s *SOCKSServer) untrackUpstreamConn(c net.Conn) {
	s.upConnMu.Lock()
	delete(s.upConns, c)
	s.upConnMu.Unlock()
}

func (s *SOCKSServer) closeActiveUpstreamConns() {
	s.upConnMu.Lock()
	conns := make([]net.Conn, 0, len(s.upConns))
	for c := range s.upConns {
		conns = append(conns, c)
		delete(s.upConns, c)
	}
	s.upConnMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *SOCKSServer) isForcedFallback(host string) bool {
	s.cfgMu.RLock()
	mode := s.policyMode
	base := s.defaultForcedLocked()
	custom := append([]string(nil), s.customForced...)
	s.cfgMu.RUnlock()
	if mode != PolicyWork {
		return false
	}
	return (len(base) > 0 && isFocusDomain(host, base)) || (len(custom) > 0 && isFocusDomain(host, custom))
}

// ListenAddr returns the current active listen address (e.g. "127.0.0.1:1080"
// or "0.0.0.0:1080").
func (s *SOCKSServer) ListenAddr() string {
	s.lnMu.Lock()
	defer s.lnMu.Unlock()
	if s.ln != nil {
		// Preserve "0.0.0.0:<port>" when Go reports "[::]:<port>" for wildcard binds.
		if IsWildcardListenAddr(s.listenSpec) {
			if _, port, err := net.SplitHostPort(s.ln.Addr().String()); err == nil && port != "" {
				return net.JoinHostPort("0.0.0.0", port)
			}
		}
		return s.ln.Addr().String()
	}
	if s.listenSpec != "" {
		return s.listenSpec
	}
	return s.cfg.Addr
}

// AllowLAN reports whether the listener is bound to a wildcard address
// (0.0.0.0 / ::) accessible from other devices on the same Wi-Fi/LAN.
func (s *SOCKSServer) AllowLAN() bool {
	return IsWildcardListenAddr(s.ListenAddr())
}

// parseListenHostPort parses a listen address like "127.0.0.1:1080",
// "0.0.0.0:1080", or ":1080" without rewriting wildcard hosts to 127.0.0.1.
func parseListenHostPort(addr string, defPort int) (string, int, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "127.0.0.1", defPort, nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		if !strings.Contains(addr, ":") {
			return addr, defPort, nil
		}
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	if host == "" {
		host = "0.0.0.0"
	}
	return host, port, nil
}

// SetListenAddr live-rebinds the proxy listener (for example switching between
// "127.0.0.1:1080" and "0.0.0.0:1080") without terminating Serve or active
// client connections.
func (s *SOCKSServer) SetListenAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	host, port, err := parseListenHostPort(addr, 1080)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))

	s.lnMu.Lock()
	defer s.lnMu.Unlock()
	if s.closed || s.ln == nil {
		return errors.New("proxy listener is not running")
	}
	prevAddr := s.ln.Addr().String()
	prevSpec := s.listenSpec
	if prevSpec == "" {
		prevSpec = prevAddr
	}
	if prevHost, prevPort, perr := net.SplitHostPort(prevAddr); perr == nil {
		if prevPort == strconv.Itoa(port) && IsWildcardListenAddr(prevSpec) == IsWildcardListenAddr(target) && (IsWildcardListenAddr(target) || prevHost == host) {
			s.listenSpec = target
			return nil
		}
	}

	oldLn := s.ln
	s.rebinding = true
	_ = oldLn.Close()

	newLn, lerr := net.Listen("tcp", target)
	if lerr != nil {
		// Roll back to previous listener so the proxy remains available.
		if restored, rerr := net.Listen("tcp", prevSpec); rerr == nil {
			s.ln = restored
		} else {
			s.ln = nil
		}
		s.rebinding = false
		s.lnCond.Broadcast()
		return lerr
	}

	s.ln = newLn
	s.listenSpec = target
	s.rebinding = false
	s.lnCond.Broadcast()
	s.log.Printf("listen address changed: %s -> %s", prevSpec, target)
	return nil
}

// IsWildcardListenAddr reports whether addr binds all interfaces (0.0.0.0, ::, or "").
func IsWildcardListenAddr(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		h = addr
	}
	h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
	return h == "" || h == "0.0.0.0" || h == "::"
}

// LocalDialAddr converts a wildcard listen address (e.g. "0.0.0.0:1080" or
// "[::]:1080") into a loopback address ("127.0.0.1:1080") suitable for local
// clients, system proxy settings, and Android tun2socks.
func LocalDialAddr(addr string) string {
	h, port, err := SplitHostPortDefault(strings.TrimSpace(addr), 1080)
	if err != nil {
		return "127.0.0.1:1080"
	}
	h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
	if h == "" || h == "0.0.0.0" || h == "::" {
		h = "127.0.0.1"
	}
	return net.JoinHostPort(h, strconv.Itoa(port))
}

// LANProxyAddrs returns reachable non-loopback IPv4 LAN/Wi-Fi "ip:port"
// addresses when listenAddr is bound to a wildcard address.
func LANProxyAddrs(listenAddr string) []string {
	if !IsWildcardListenAddr(listenAddr) {
		return nil
	}
	_, port, err := SplitHostPortDefault(listenAddr, 1080)
	if err != nil {
		port = 1080
	}
	var out []string
	seen := make(map[string]bool)
	addIP := func(ip net.IP) {
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
			return
		}
		// Skip edgeway's own Android TUN subnet 10.233.233.x.
		if ip4[0] == 10 && ip4[1] == 233 && ip4[2] == 233 {
			return
		}
		hp := net.JoinHostPort(ip4.String(), strconv.Itoa(port))
		if !seen[hp] {
			seen[hp] = true
			out = append(out, hp)
		}
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			// Skip Android/VPN TUN interfaces (e.g. tun0, utun*).
			lower := strings.ToLower(iface.Name)
			if strings.HasPrefix(lower, "tun") || strings.HasPrefix(lower, "utun") || strings.HasPrefix(lower, "rmnet") {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				switch v := a.(type) {
				case *net.IPNet:
					addIP(v.IP)
				case *net.IPAddr:
					addIP(v.IP)
				}
			}
		}
	}
	// Fallback for Android 11+ where SELinux blocks netlink RTM_GETLINK in
	// net.Interfaces(): UDP connect performs a local kernel route lookup
	// without sending any packets or triggering DNS.
	if len(out) == 0 {
		for _, probe := range []net.IP{net.IPv4(1, 1, 1, 1), net.IPv4(192, 168, 1, 1)} {
			if c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: probe, Port: 53}); err == nil {
				if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
					addIP(ua.IP)
				}
				_ = c.Close()
				if len(out) > 0 {
					break
				}
			}
		}
	}
	return out
}

// ListenAndServe runs the proxy listener until Close is called.
func (s *SOCKSServer) ListenAndServe() error {
	if s.upstreamErr != nil {
		return s.upstreamErr
	}
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts client connections on ln until Close is called.
func (s *SOCKSServer) Serve(ln net.Listener) error {
	if s.upstreamErr != nil {
		return s.upstreamErr
	}
	s.lnMu.Lock()
	s.ln = ln
	s.closed = false
	if s.listenSpec == "" {
		s.listenSpec = ln.Addr().String()
	}
	s.lnMu.Unlock()
	return s.serve(ln)
}

// Close stops the listener; established relays finish on their own.
func (s *SOCKSServer) Close() error {
	s.lnMu.Lock()
	s.closed = true
	ln := s.ln
	s.ln = nil
	s.lnCond.Broadcast()
	s.lnMu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *SOCKSServer) serve(ln net.Listener) error {
	s.log.Printf("listening on %s (policy=%s, upstream=%s)", s.ListenAddr(), s.PolicyMode(), s.UpstreamLabel())
	for {
		c, err := ln.Accept()
		if err != nil {
			s.lnMu.Lock()
			for s.rebinding && !s.closed {
				s.lnCond.Wait()
			}
			closed := s.closed
			nextLn := s.ln
			s.lnMu.Unlock()
			if closed || nextLn == nil {
				return err
			}
			if nextLn != ln {
				ln = nextLn
				continue
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		setTCPNoDelay(c)
		go s.handle(c)
	}
}

func (s *SOCKSServer) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)

	_ = c.SetReadDeadline(time.Now().Add(s.cfg.HelloTimeout))
	first, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	switch {
	case first[0] == socksVersion:
		s.handleSOCKS(c, br)
	case first[0] >= 'A' && first[0] <= 'Z':
		s.handleHTTP(c, br)
	case first[0] == 0x16:
		s.log.Printf("client %s: TLS to the proxy port is not supported; use socks5h:// or http://", c.RemoteAddr())
	default:
		s.log.Printf("client %s: unknown proxy protocol (first byte 0x%02x)", c.RemoteAddr(), first[0])
	}
}

func (s *SOCKSServer) handleSOCKS(c net.Conn, br *bufio.Reader) {
	if err := socksNegotiate(br, c); err != nil {
		return
	}
	req, err := readSocksRequest(br)
	if err != nil {
		_ = writeSocksReply(c, socksRepGeneralFail, nil)
		return
	}
	if req.Cmd != socksCmdConnect {
		_ = writeSocksReply(c, socksRepCmdNotSupport, nil)
		return
	}

	focus := isFocusDomain(req.Host, s.focus)
	bypass := s.isBypassTarget(req.Host)

	if s.shouldSniffTLS(req.Host, req.Port, bypass) {
		if err := writeSocksReply(c, socksRepSuccess, nil); err != nil {
			return
		}
		s.relayTLS(c, br, req.Host, req.Port, focus)
		return
	}

	up, mode, groupName, ip, lat, err := s.dialThreeTier(req.Host, req.Port, focus, bypass)
	if err != nil {
		s.recordVisitMode(mode, req.Host, groupName, s.upstreamForMode(mode), "", false, 0, err.Error())
		s.log.Printf("connect %s:%d: %v", req.Host, req.Port, err)
		_ = writeSocksReply(c, replyCodeFor(err), nil)
		return
	}
	defer up.Close()
	if err := writeSocksReply(c, socksRepSuccess, up.LocalAddr()); err != nil {
		return
	}
	upName := s.upstreamForMode(mode)
	s.recordVisitMode(mode, req.Host, groupName, upName, ip, true, lat, "")
	if !s.cfg.Quiet {
		s.log.Printf("relay %s:%d (%s/%s via %s)", req.Host, req.Port, mode, upName, formatViaCost(ip, lat))
	}
	upBytes, downBytes := relayBidirectional(c, br, up)
	RecordTraffic(mode, req.Host, groupName, upName, ip, upBytes, downBytes)
}

// relayTLS handles TLS tunnels using 3-tier routing:
//  1. bypass: China domains and local/private IPs go direct untouched.
//  2. forced-fallback (when PolicyWork & upstream set): straight to upstream.
//  3. break: try direct CircumVolve TLS record-framing policies on reachable IPs.
//  4. fallback: if direct break fails and upstream is configured, relay via upstream.
func (s *SOCKSServer) relayTLS(client net.Conn, br *bufio.Reader, dstHost string, port int, dstFocus bool) {
	_ = client.SetReadDeadline(time.Now().Add(s.cfg.HelloTimeout))
	records, isTLS, err := readClientFlight(br)
	_ = client.SetReadDeadline(time.Time{})

	var flightBytes int64
	for _, r := range records {
		flightBytes += int64(len(r))
	}

	if err != nil && len(records) == 0 {
		bypass := s.isBypassTarget(dstHost)
		if bypass {
			start := time.Now()
			up, derr := s.dialBypassDirect(dstHost, port)
			if derr != nil {
				s.recordVisitMode(ModeBypass, dstHost, "bypass-direct", "direct", "", false, 0, derr.Error())
				s.log.Printf("bypass %s:%d: %v", dstHost, port, derr)
				return
			}
			defer up.Close()
			ip := remoteIP(up)
			s.recordVisitMode(ModeBypass, dstHost, "bypass-direct", "direct", ip, true, time.Since(start), "")
			upBytes, downBytes := relayBidirectional(client, br, up)
			RecordTraffic(ModeBypass, dstHost, "bypass-direct", "direct", ip, upBytes, downBytes)
			return
		}
		var ne net.Error
		if curUp := s.currentUpstream(); errors.As(err, &ne) && ne.Timeout() && curUp != nil {
			start := time.Now()
			addr := net.JoinHostPort(dstHost, strconv.Itoa(port))
			upName := "upstream " + curUp.String()
			up, derr := s.dialUpstream(curUp, addr)
			if derr != nil {
				s.recordVisitMode(ModeFallback, dstHost, "upstream-fallback", upName, "", false, 0, derr.Error())
				return
			}
			defer up.Close()
			s.recordVisitMode(ModeFallback, dstHost, "upstream-fallback", upName, addr, true, time.Since(start), "")
			upBytes, downBytes := relayBidirectional(client, br, up)
			RecordTraffic(ModeFallback, dstHost, "upstream-fallback", upName, addr, upBytes, downBytes)
			return
		}
		return
	}

	sni := ""
	hasECH := false
	if isTLS {
		sni = tlsFlightSNI(records)
		hasECH = tlsFlightHasECH(records)
	}

	target := dstHost
	focus := dstFocus
	// When client uses ECH (extension 0xfe0d), the visible outer SNI is the
	// public cover name (e.g. cloudflare-ech.com), not the real destination.
	// Never let the outer ECH cover name override a real hostname in dstHost.
	if !hasECH {
		if isFocusDomain(sni, s.focus) {
			target = sni
			focus = true
		} else if sni != "" && net.ParseIP(dstHost) != nil {
			target = sni
		}
	}
	bypass := s.isBypassTarget(target)

	if !isTLS {
		up, mode, groupName, ip, lat, derr := s.dialThreeTier(target, port, focus, bypass)
		if derr != nil {
			s.recordVisitMode(mode, target, groupName, s.upstreamForMode(mode), "", false, 0, derr.Error())
			s.log.Printf("connect %s:%d: %v", target, port, derr)
			return
		}
		defer up.Close()
		upName := s.upstreamForMode(mode)
		s.recordVisitMode(mode, target, groupName, upName, ip, true, lat, "")
		for _, r := range records {
			if err := writeAll(up, r); err != nil {
				return
			}
		}
		upBytes, downBytes := relayBidirectional(client, br, up)
		RecordTraffic(mode, target, groupName, upName, ip, flightBytes+upBytes, downBytes)
		return
	}

	// Tier 1: bypass (China domains, LAN/loopback) -> direct untouched.
	if bypass {
		start := time.Now()
		// In Overseas Mode when tun2socks passed a raw public IP and SNI resolved
		// to a bypassed global domain, dial the original IP directly to avoid a
		// redundant DNS lookup while still logging target (domain) in stats.
		dialTarget := target
		if s.isOverseas() && isPublicRawIP(dstHost) {
			dialTarget = dstHost
		}
		up, derr := s.dialBypassDirect(dialTarget, port)
		if derr != nil {
			s.recordVisitMode(ModeBypass, target, "bypass-direct", "direct", "", false, 0, derr.Error())
			s.log.Printf("bypass %s:%d: %v", target, port, derr)
			return
		}
		defer up.Close()
		ip := remoteIP(up)
		s.recordVisitMode(ModeBypass, target, "bypass-direct", "direct", ip, true, time.Since(start), "")
		for _, r := range records {
			if err := writeAll(up, r); err != nil {
				return
			}
		}
		upBytes, downBytes := relayBidirectional(client, br, up)
		RecordTraffic(ModeBypass, target, "bypass-direct", "direct", ip, flightBytes+upBytes, downBytes)
		return
	}

	// Forced-fallback domains (PolicyWork + upstream configured) try Tier 3 first;
	// if upstream fails before returning any server bytes, fall through to Tier 2
	// direct break so Play Store auth/APIs stay usable when an SS link is stale.
	triedForcedFallback := false
	if curUp := s.currentUpstream(); curUp != nil && s.isForcedFallback(target) {
		triedForcedFallback = true
		if s.relayTLSViaUpstream(curUp, client, br, records, flightBytes, target, port, groupForcedFallback) {
			return
		}
	}

	// Overseas Mode: accelerate China targets via multi-resolver DNS + parallel
	// CDN edge racing using UNMODIFIED TLS (no DPI framing evasion).
	if s.isOverseas() {
		s.relayOverseasTLS(client, br, records, flightBytes, target, port)
		return
	}

	// Tier 2 (RegionChina): break (direct CircumVolve TLS fragmentation strategies by domain group).
	grp := domainGroupFor(target)
	reqStart := time.Now()
	ips := s.resolveBreakCandidates(target, port, focus)
	var up net.Conn
	var first []byte
	var strat TLSStrategy
	var derr error
	if len(ips) > 0 {
		strats := s.strategiesFor(target, grp)
		if len(strats) == 1 {
			// Warm fast-path: dial the fastest cached IP first and hedge backup
			// IPs after 250ms if it stalls or drops a SYN, avoiding 2.5s stalls.
			var allDialFailed bool
			up, first, strat, allDialFailed, derr = s.raceTLSInternal(target, ips, port, records, sni, grp.Name, strats)
			if derr != nil {
				retryStrats := grp.Strategies
				if s.cfg.TLSStrategy != "" {
					retryStrats = strats
				}
				tried := len(ips)
				if tried > 3 {
					tried = 3
				}
				var retryIPs []string
				if allDialFailed {
					// All tried IPs failed TCP dial; skip them and try remaining candidates.
					retryIPs = ips[tried:]
				} else {
					s.clearStrategy(target)
					if len(ips) > tried {
						retryIPs = append(append([]string(nil), ips[tried:]...), ips[:tried]...)
					} else {
						retryIPs = ips
					}
				}
				if len(retryIPs) > 0 {
					up, first, strat, _, derr = s.raceTLSInternal(target, retryIPs, port, records, sni, grp.Name, retryStrats)
				}
			}
		} else {
			up, first, strat, _, derr = s.raceTLSInternal(target, ips, port, records, sni, grp.Name, strats)
		}
		if derr != nil && focus {
			time.Sleep(30 * time.Millisecond)
			up, first, strat, _, derr = s.raceTLSInternal(target, ips, port, records, sni, grp.Name, grp.Strategies)
		}
	} else {
		derr = errors.New("no reachable IP candidates")
	}
	totalLat := time.Since(reqStart)

	if derr == nil && up != nil {
		defer up.Close()
		ip := remoteIP(up)
		s.setStrategy(target, strat)
		detail := fmt.Sprintf("%s via %s", strat, up.RemoteAddr())
		if hasECH {
			detail = fmt.Sprintf("%s (ech) via %s", strat, up.RemoteAddr())
		}
		s.logOutcomeMode(ModeBreak, target, grp, ip, totalLat, true, detail)
		if _, err := client.Write(first); err != nil {
			return
		}
		upBytes, downBytes := relayBidirectional(client, br, up)
		RecordTraffic(ModeBreak, target, grp.Name, "direct", ip, flightBytes+upBytes, int64(len(first))+downBytes)
		return
	}

	// Tier 3: fallback to upstream proxy (Shadowsocks / SOCKS5 / HTTP CONNECT).
	if !triedForcedFallback {
		if curUp := s.currentUpstream(); curUp != nil {
			s.relayTLSViaUpstream(curUp, client, br, records, flightBytes, target, port, grp)
			return
		}
	}

	detail := fmt.Sprintf("%v", derr)
	if len(ips) > 0 {
		detail = fmt.Sprintf("%v; tried %s", derr, strings.Join(ips, ","))
	}
	s.logOutcomeMode(ModeBreak, target, grp, "", totalLat, false, detail)
}

func (s *SOCKSServer) relayTLSViaUpstream(curUp *UpstreamProxy, client net.Conn, br *bufio.Reader, records [][]byte, flightBytes int64, target string, port int, grp DomainGroup) bool {
	start := time.Now()
	addr := net.JoinHostPort(target, strconv.Itoa(port))
	upName := "upstream " + curUp.String()
	up, err := s.dialUpstream(curUp, addr)
	if err != nil {
		s.logOutcomeMode(ModeFallback, target, grp, "", time.Since(start), false, fmt.Sprintf("%s: %v", upName, err))
		return false
	}
	defer up.Close()

	for _, r := range records {
		if err := writeAll(up, r); err != nil {
			s.logOutcomeMode(ModeFallback, target, grp, "", time.Since(start), false, fmt.Sprintf("%s: %v", upName, err))
			return false
		}
	}

	_ = up.SetReadDeadline(time.Now().Add(s.cfg.DialTimeout))
	buf := make([]byte, 8192)
	n, rerr := up.Read(buf)
	_ = up.SetReadDeadline(time.Time{})
	if rerr != nil || n == 0 {
		detail := upName
		if rerr != nil {
			detail += ": " + rerr.Error()
		}
		s.logOutcomeMode(ModeFallback, target, grp, "", time.Since(start), false, detail)
		return false
	}
	lat := time.Since(start)
	s.logOutcomeMode(ModeFallback, target, grp, addr, lat, true, fmt.Sprintf("%s via %s", upName, addr))
	if _, err := client.Write(buf[:n]); err != nil {
		return true
	}
	upBytes, downBytes := relayBidirectional(client, br, up)
	RecordTraffic(ModeFallback, target, grp.Name, upName, addr, flightBytes+upBytes, int64(n)+downBytes)
	return true
}

func formatLogDuration(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	if d < time.Millisecond {
		return "<1ms"
	}
	return fmt.Sprintf("%dms", d.Round(time.Millisecond)/time.Millisecond)
}

func formatViaCost(via string, d time.Duration) string {
	cost := formatLogDuration(d)
	if cost == "" {
		return via
	}
	return via + ", " + cost
}

func (s *SOCKSServer) logOutcomeMode(mode ConnectMode, host string, grp DomainGroup, ip string, latency time.Duration, reached bool, detail string) {
	upName := s.upstreamForMode(mode)
	statsLat := latency
	if !reached {
		statsLat = 0
	}
	s.recordVisitMode(mode, host, grp.Name, upName, ip, reached, statsLat, detail)
	state := "not reached"
	if reached {
		state = "reached"
	}
	cost := formatLogDuration(latency)
	switch {
	case detail != "" && cost != "":
		s.log.Printf("%s %s %s, done (%s, %s)", host, grp.Name, state, detail, cost)
	case detail != "":
		s.log.Printf("%s %s %s, done (%s)", host, grp.Name, state, detail)
	case cost != "":
		s.log.Printf("%s %s %s, done (%s)", host, grp.Name, state, cost)
	default:
		s.log.Printf("%s %s %s, done", host, grp.Name, state)
	}
}

func (s *SOCKSServer) recordVisitMode(mode ConnectMode, host, groupName, upstream, ip string, ok bool, latency time.Duration, errMsg string) {
	RecordVisitMode(mode, host, groupName, upstream, ip, ok, latency, errMsg)
}

func (s *SOCKSServer) upstreamForMode(mode ConnectMode) string {
	if mode == ModeFallback {
		if curUp := s.currentUpstream(); curUp != nil {
			return "upstream " + curUp.String()
		}
	}
	return "direct"
}

func remoteIP(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	h, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return h
}

func (s *SOCKSServer) dialBypassDirect(host string, port int) (net.Conn, error) {
	d := net.Dialer{
		Timeout:       s.cfg.DialTimeout,
		KeepAlive:     30 * time.Second,
		FallbackDelay: 150 * time.Millisecond,
	}
	portStr := strconv.Itoa(port)
	if net.ParseIP(host) != nil {
		c, err := d.Dial("tcp", net.JoinHostPort(host, portStr))
		if err == nil {
			setTCPNoDelay(c)
		}
		return c, err
	}

	norm := normalizeDomain(host)
	if ip := s.cachedBypassIP(norm); ip != "" {
		c, err := d.Dial("tcp", net.JoinHostPort(ip, portStr))
		if err == nil {
			setTCPNoDelay(c)
			return c, nil
		}
		s.deleteBypassIP(norm)
	}

	c, err := d.Dial("tcp", net.JoinHostPort(host, portStr))
	if err != nil {
		return nil, err
	}
	setTCPNoDelay(c)
	if ip := remoteIP(c); ip != "" && norm != "" {
		s.setBypassIP(norm, ip)
	}
	return c, nil
}

func setTCPNoDelay(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
}

func (s *SOCKSServer) cachedBypassIP(normHost string) string {
	if normHost == "" || s.bypassIPCache == nil {
		return ""
	}
	s.bypassIPMu.RLock()
	e, ok := s.bypassIPCache[normHost]
	s.bypassIPMu.RUnlock()
	if ok && time.Now().Before(e.exp) {
		return e.ip
	}
	return ""
}

func (s *SOCKSServer) setBypassIP(normHost, ip string) {
	if normHost == "" || ip == "" {
		return
	}
	s.bypassIPMu.Lock()
	if s.bypassIPCache == nil {
		s.bypassIPCache = make(map[string]bypassIPEntry)
	}
	if len(s.bypassIPCache) > 2048 {
		s.bypassIPCache = make(map[string]bypassIPEntry)
	}
	s.bypassIPCache[normHost] = bypassIPEntry{ip: ip, exp: time.Now().Add(60 * time.Second)}
	s.bypassIPMu.Unlock()
}

func (s *SOCKSServer) deleteBypassIP(normHost string) {
	if normHost == "" || s.bypassIPCache == nil {
		return
	}
	s.bypassIPMu.Lock()
	delete(s.bypassIPCache, normHost)
	s.bypassIPMu.Unlock()
}

func (s *SOCKSServer) dialBreakDirect(host string, port int, focus bool) (net.Conn, error) {
	ips := s.resolveBreakCandidates(host, port, focus)
	if len(ips) == 0 {
		return nil, fmt.Errorf("no reachable evasion-resolved IPs for %s", host)
	}
	return s.dialIPs(host, ips, port)
}

func (s *SOCKSServer) dialThreeTier(host string, port int, focus, bypass bool) (net.Conn, ConnectMode, string, string, time.Duration, error) {
	if bypass {
		start := time.Now()
		up, err := s.dialBypassDirect(host, port)
		if err != nil {
			return nil, ModeBypass, "bypass-direct", "", 0, err
		}
		return up, ModeBypass, "bypass-direct", remoteIP(up), time.Since(start), nil
	}

	triedForcedFallback := false
	if curUp := s.currentUpstream(); curUp != nil && s.isForcedFallback(host) {
		triedForcedFallback = true
		fbStart := time.Now()
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		fb, fbErr := s.dialUpstream(curUp, addr)
		if fbErr == nil {
			return fb, ModeFallback, groupForcedFallback.Name, addr, time.Since(fbStart), nil
		}
		// Upstream unreachable: fall through to direct Tier-2 break.
	}

	var (
		up  net.Conn
		lat time.Duration
		err error
	)
	if s.isOverseas() {
		up, lat, err = s.dialOverseasChinaEdge(host, port)
		if err == nil {
			return up, ModeBreak, groupChinaEdge.Name, remoteIP(up), lat, nil
		}
	} else {
		start := time.Now()
		up, err = s.dialBreakDirect(host, port, focus)
		if err == nil {
			groupName := "direct-tcp"
			if focus {
				groupName = domainGroupFor(host).Name
			}
			return up, ModeBreak, groupName, remoteIP(up), time.Since(start), nil
		}
	}

	if !triedForcedFallback {
		if curUp := s.currentUpstream(); curUp != nil {
			fbStart := time.Now()
			addr := net.JoinHostPort(host, strconv.Itoa(port))
			fb, fbErr := s.dialUpstream(curUp, addr)
			if fbErr == nil {
				return fb, ModeFallback, "upstream-fallback", addr, time.Since(fbStart), nil
			}
			return nil, ModeFallback, "upstream-fallback", "", 0, fbErr
		}
	}
	return nil, ModeBreak, "direct-tcp", "", 0, err
}

func (s *SOCKSServer) blockedRetryTTL() time.Duration {
	ttl := 60 * time.Second
	if s.currentUpstream() == nil {
		ttl = 15 * time.Second
	}
	if s.cfg.CacheTTL > 0 && s.cfg.CacheTTL < ttl {
		ttl = s.cfg.CacheTTL
	}
	return ttl
}

func (s *SOCKSServer) resolveBreakCandidates(target string, port int, focus bool) []string {
	if focus {
		return s.resolveFocusForPort(target, port)
	}
	if net.ParseIP(target) != nil {
		return []string{target}
	}
	blockedTTL := s.blockedRetryTTL()
	now := time.Now()
	var ips []string
	blockedFresh := make(map[string]bool)

	// Fast path for seeded GitHub services (github.com, api.github.com,
	// codeload.github.com, github.githubassets.com, *.githubusercontent.com):
	// avoid 200-940ms blocking cold DNS lookups by combining fresh cached
	// reachable IPs (latency-sorted) with our curated APAC/Fastly seed pool.
	// If all curated seeds are freshly blocked, fall through to live DNS.
	if seeds := githubSeedsFor(target); len(seeds) > 0 {
		if s.cfg.Resolver != nil {
			if rec := s.cfg.Resolver.Cache().Record(target); rec != nil {
				ips = rec.Reachable(s.cfg.CacheTTL, now)
				for _, r := range rec.IPs {
					if r.Status == IPBlocked && r.Fresh(blockedTTL, now) {
						blockedFresh[r.IP] = true
					}
				}
			}
		}
		for _, seed := range seeds {
			if !blockedFresh[seed] {
				ips = appendUnique(ips, seed)
			}
		}
		if len(ips) > 0 {
			return ips
		}
	}

	if s.cfg.Resolver != nil {
		if rec, err := s.cfg.Resolver.ResolveFast(target, blockedTTL); err == nil && rec != nil {
			ips = rec.Candidates(s.cfg.CacheTTL, blockedTTL, now)
			for _, r := range rec.IPs {
				if r.Status == IPBlocked && r.Fresh(blockedTTL, now) {
					blockedFresh[r.IP] = true
				}
			}
		}
	} else if len(s.cfg.DNSServers) > 0 {
		ips = ResolveCandidates(target, s.cfg.DNSServers, s.cfg.DNSTimeout)
	}
	if seeds := githubSeedsFor(target); len(seeds) > 0 {
		for _, seed := range seeds {
			if !blockedFresh[seed] {
				ips = appendUnique(ips, seed)
			}
		}
	}
	return ips
}

func (s *SOCKSServer) dialIPs(host string, ips []string, port int) (net.Conn, error) {
	var lastErr error
	for _, ip := range ips {
		if net.ParseIP(ip) == nil {
			continue
		}
		start := time.Now()
		d := net.Dialer{Timeout: s.cfg.DialTimeout, KeepAlive: 30 * time.Second}
		c, err := d.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		if err == nil {
			setTCPNoDelay(c)
			s.mark(host, ip, IPReachable, time.Since(start), "")
			return c, nil
		}
		s.mark(host, ip, IPBlocked, 0, err.Error())
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no IP candidates for %s", host)
	}
	return nil, lastErr
}

func (s *SOCKSServer) resolveFocus(host string) []string {
	return s.resolveFocusForPort(host, 443)
}

func (s *SOCKSServer) resolveFocusForPort(host string, port int) []string {
	reach := []string{}
	other := []string{}
	blockedFresh := make(map[string]bool)
	altPort := false
	if s.cfg.Resolver != nil {
		probePort := s.cfg.Resolver.Config().Port
		if probePort <= 0 {
			probePort = 443
		}
		altPort = port > 0 && port != probePort
		var rec *DomainRecord
		if altPort {
			// Resolver probes probePort (usually 443); do not overwrite or
			// reject IPs for services running on other ports (e.g. mtalk:5228).
			now := time.Now()
			rec = s.cfg.Resolver.Cache().Record(host)
			if rec == nil || len(rec.IPs) == 0 || !rec.DNSFresh(s.cfg.CacheTTL, now) {
				if len(s.cfg.DNSServers) > 0 {
					other = ResolveFocusCandidates(host, s.cfg.DNSServers, s.cfg.DNSTimeout)
					if len(other) > 0 {
						s.cfg.Resolver.Cache().SetResolved(host, other, now)
					}
				}
			}
		} else {
			var err error
			rec, err = s.cfg.Resolver.Refresh(host, false)
			if err != nil {
				s.log.Printf("resolve %s: %v", host, err)
			}
		}
		if rec != nil {
			now := time.Now()
			if !altPort {
				reach = rec.Reachable(s.cfg.CacheTTL, now)
			}
			for _, r := range rec.IPs {
				other = appendUnique(other, r.IP)
				if !altPort && r.Status == IPBlocked && r.Fresh(s.cfg.CacheTTL, now) {
					blockedFresh[r.IP] = true
				}
			}
		}
	}
	if len(reach) == 0 && len(other) == 0 {
		other = ResolveFocusCandidates(host, s.cfg.DNSServers, s.cfg.DNSTimeout)
	}

	ips := append([]string(nil), reach...)
	if IsXDomain(host) {
		ips = appendUnique(ips, xEdgeSeeds...)
	}
	if IsGoogleGGCDomain(host) {
		v6Avail := hasGlobalIPv6()
		var good []string
		for _, ip := range reach {
			if isGoogleEdgeIP(ip) && (v6Avail || !isIPv6String(ip)) {
				good = appendUnique(good, ip)
			}
		}
		for _, ip := range other {
			if isGoogleEdgeIP(ip) && !blockedFresh[ip] && (v6Avail || !isIPv6String(ip)) {
				good = appendUnique(good, ip)
			}
		}
		if normalizeDomain(host) == "redirector.googlevideo.com" {
			for _, seed := range googleVideoRedirectorSeeds {
				if !blockedFresh[seed] {
					good = appendUnique(good, seed)
				}
			}
		}
		if len(good) == 0 && s.log != nil {
			sample := ""
			if len(other) > 0 {
				limit := len(other)
				if limit > 3 {
					limit = 3
				}
				sample = " sample=" + strings.Join(other[:limit], ",")
			}
			s.log.Printf("ggc %s: 0 usable Google IPs (reach=%d other=%d v6=%v%s)", host, len(reach), len(other), v6Avail, sample)
		}
		return orderIPsByFamily(good, v6Avail)
	}
	if IsGoogleEdgeDomain(host) {
		v6Avail := hasGlobalIPv6()
		var googleReach []string
		for _, ip := range reach {
			if isGoogleEdgeIP(ip) && (v6Avail || !isIPv6String(ip)) {
				googleReach = append(googleReach, ip)
			}
		}
		var googleOther []string
		for _, ip := range other {
			if isGoogleEdgeIP(ip) && !blockedFresh[ip] && (v6Avail || !isIPv6String(ip)) {
				googleOther = appendUnique(googleOther, ip)
			}
		}
		var goodV6, badV6 []string
		if v6Avail && prefersGoogleIPv6(host) {
			for _, seed := range googleEdgeSeedsV6 {
				if blockedFresh[seed] {
					badV6 = append(badV6, seed)
				} else {
					goodV6 = append(goodV6, seed)
				}
			}
		}
		var goodV4, badV4 []string
		for _, seed := range s.cfg.Seeds {
			if seed == "" {
				continue
			}
			if blockedFresh[seed] {
				badV4 = append(badV4, seed)
			} else {
				goodV4 = append(goodV4, seed)
			}
		}
		if v6Avail && prefersGoogleIPv6(host) {
			ips = append([]string(nil), orderIPsByFamily(googleReach, true)...)
			ips = appendUnique(ips, goodV6...)
			ips = appendUnique(ips, goodV4...)
			if len(ips) == 0 {
				ips = appendUnique(ips, badV6...)
				ips = appendUnique(ips, badV4...)
			}
			return orderIPsByFamily(ips, true)
		}
		if altPort {
			// Non-443 services (e.g. mtalk.google.com:5228) must use their own
			// DNS-resolved Google IPs; fall back to GFE seeds only if DNS yielded none.
			ips = appendUnique(nil, googleOther...)
			if len(ips) == 0 {
				ips = appendUnique(ips, goodV4...)
			}
			if len(ips) == 0 {
				ips = appendUnique(ips, badV4...)
			}
			return ips
		}
		ips = append([]string(nil), googleReach...)
		ips = appendUnique(ips, googleOther...)
		ips = appendUnique(ips, goodV4...)
		if len(ips) == 0 {
			ips = appendUnique(ips, badV4...)
		}
		return ips
	}
	ips = appendUnique(ips, other...)
	return ips
}

func (s *SOCKSServer) raceTLS(host string, ips []string, port int, records [][]byte, sni string, group string, strats []TLSStrategy) (net.Conn, []byte, TLSStrategy, error) {
	conn, first, strat, _, err := s.raceTLSInternal(host, ips, port, records, sni, group, strats)
	return conn, first, strat, err
}

func (s *SOCKSServer) raceTLSInternal(host string, ips []string, port int, records [][]byte, sni string, group string, strats []TLSStrategy) (net.Conn, []byte, TLSStrategy, bool, error) {
	if len(strats) == 0 {
		strats = domainGroupFor(host).Strategies
	}
	if len(ips) == 0 {
		return nil, nil, "", false, errors.New("no IP candidates")
	}

	waveIPs := ips
	maxIPs := 2
	if len(strats) == 1 {
		maxIPs = 3
	}
	// GitHub's APAC Azure edges (20.x/57.x) have intermittent SYN drops and
	// Fastly's 4 anycast PoPs (185.199.108-111.x) have a ~3x RTT gap across
	// peers; racing 4 IPs lets the fastest healthy edge win on the first try.
	if group == groupGitHub.Name {
		maxIPs = 4
	}
	if len(waveIPs) > maxIPs {
		waveIPs = waveIPs[:maxIPs]
	}

	var lastErr error
	allDialFailed := false
	activeIPs := append([]string(nil), waveIPs...)
	const stratsPerWave = 2
	for i := 0; i < len(strats); i += stratsPerWave {
		if len(activeIPs) == 0 {
			allDialFailed = true
			break
		}
		end := i + stratsPerWave
		if end > len(strats) {
			end = len(strats)
		}
		conn, first, strat, dialFailed, deadIPs, err := s.raceTLSWave(host, activeIPs, port, records, sni, group, strats[i:end])
		if err == nil && conn != nil {
			return conn, first, strat, false, nil
		}
		if err != nil {
			lastErr = err
		}
		if dialFailed {
			allDialFailed = true
			// Changing TLS framing cannot fix unreachable TCP ports; stop immediately.
			break
		}
		// Prune IPs that failed TCP dial in this wave so later waves (e.g.
		// tls-frag-3way / tls-frag-sni-micro) never waste time re-dialing dead IPs.
		if len(deadIPs) > 0 {
			nextIPs := activeIPs[:0]
			for _, ip := range activeIPs {
				if !deadIPs[ip] {
					nextIPs = append(nextIPs, ip)
				}
			}
			activeIPs = nextIPs
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no strategy produced a server response")
	}
	for _, ip := range waveIPs {
		if net.ParseIP(ip) != nil {
			s.mark(host, ip, IPBlocked, 0, lastErr.Error())
		}
	}
	return nil, nil, "", allDialFailed, lastErr
}

func (s *SOCKSServer) raceTLSWave(host string, ips []string, port int, records [][]byte, sni string, group string, strats []TLSStrategy) (net.Conn, []byte, TLSStrategy, bool, map[string]bool, error) {
	var validStrats []TLSStrategy
	for _, st := range strats {
		if st != "" && st != "none" {
			validStrats = append(validStrats, st)
		}
	}
	var validIPs []string
	for _, ip := range ips {
		if net.ParseIP(ip) != nil {
			validIPs = append(validIPs, ip)
		}
	}
	if len(validStrats) == 0 || len(validIPs) == 0 {
		return nil, nil, "", false, nil, errors.New("no IP candidates")
	}

	type candidate struct {
		ip       string
		ipIdx    int
		strat    TLSStrategy
		stratIdx int
	}
	type result struct {
		cand    candidate
		conn    net.Conn
		first   []byte
		lat     time.Duration
		dialErr bool
		err     error
	}

	dialTimeout := s.cfg.DialTimeout
	if s.cfg.TLSRaceTimeout > 0 && s.cfg.TLSRaceTimeout < dialTimeout {
		dialTimeout = s.cfg.TLSRaceTimeout
	}

	waveStart := time.Now()
	results := make(chan result, len(validStrats)*len(validIPs))
	launchOne := func(ipIdx, stratIdx int) {
		cd := candidate{
			ip:       validIPs[ipIdx],
			ipIdx:    ipIdx,
			strat:    validStrats[stratIdx],
			stratIdx: stratIdx,
		}
		go func(cd candidate) {
			start := time.Now()
			var res result
			res.cand = cd
			defer func() {
				res.lat = time.Since(start)
				msg := ""
				if res.err != nil {
					msg = res.err.Error()
				}
				RecordAttempt(host, group, string(cd.strat), cd.ip, res.conn != nil, res.lat, msg)
				results <- res
			}()

			d := net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
			conn, err := d.Dial("tcp", net.JoinHostPort(cd.ip, strconv.Itoa(port)))
			if err != nil {
				res.dialErr = true
				res.err = err
				return
			}
			setTCPNoDelay(conn)
			_ = conn.SetDeadline(time.Now().Add(s.cfg.TLSRaceTimeout))
			sc := &recordSplitConn{Conn: conn, host: sni, strat: cd.strat}
			for _, r := range records {
				if err := writeAll(sc, r); err != nil {
					_ = conn.Close()
					res.err = err
					return
				}
			}
			buf := make([]byte, 8192)
			n, err := conn.Read(buf)
			if err != nil || n == 0 {
				_ = conn.Close()
				if err == nil {
					err = io.EOF
				}
				res.err = err
				return
			}
			_ = conn.SetDeadline(time.Time{})
			res.conn = conn
			res.first = append([]byte(nil), buf[:n]...)
		}(cd)
	}
	launchStrat := func(stratIdx int) int {
		for ipIdx := range validIPs {
			launchOne(ipIdx, stratIdx)
		}
		return len(validIPs)
	}

	var winner result
	var lastErr error
	dialErrByIP := make(map[string]error)
	tcpReachedByIP := make(map[string]bool)
	anyTLSReach := false
	inFlight := 0

	if len(validStrats) == 1 && len(validIPs) > 1 {
		// Happy-Eyeballs IP hedging: dial the fastest cached IP immediately so
		// healthy connections open only 1 socket, and hedge backup IPs if the
		// primary stalls or drops a SYN. GitHub APAC/Fastly edges connect in
		// ~65-135ms, so a tighter 150ms hedge recovers faster from Azure SYN loss.
		ipHedgeDelay := 250 * time.Millisecond
		if group == groupGitHub.Name {
			ipHedgeDelay = 150 * time.Millisecond
		}
		launchOne(0, 0)
		inFlight = 1
		nextIP := 1

		hedgeTimer := time.NewTimer(ipHedgeDelay)
		hedgeC := hedgeTimer.C
		stopHedge := func() {
			if hedgeTimer != nil {
				hedgeTimer.Stop()
				hedgeTimer = nil
				hedgeC = nil
			}
		}
		armHedge := func() {
			stopHedge()
			if nextIP < len(validIPs) {
				hedgeTimer = time.NewTimer(ipHedgeDelay)
				hedgeC = hedgeTimer.C
			}
		}
		defer stopHedge()

		for inFlight > 0 {
			select {
			case r := <-results:
				inFlight--
				if !r.dialErr {
					anyTLSReach = true
					tcpReachedByIP[r.cand.ip] = true
				}
				if r.conn != nil {
					winner = r
					stopHedge()
					goto done
				}
				if r.err != nil {
					lastErr = r.err
					if r.dialErr {
						dialErrByIP[r.cand.ip] = r.err
					}
				}
				if nextIP < len(validIPs) {
					launchOne(nextIP, 0)
					inFlight++
					nextIP++
					armHedge()
				}
			case <-hedgeC:
				stopHedge()
				if nextIP < len(validIPs) {
					launchOne(nextIP, 0)
					inFlight++
					nextIP++
					armHedge()
				}
			}
		}
	} else {
		// Launch primary strategy first; stagger secondary strategy by 200ms so
		// fast single-record 0x0304 connections avoid extra parallel sockets,
		// while still failing over immediately if primary fails after TCP connect.
		inFlight = launchStrat(0)
		primaryLeft := inFlight
		primaryAllDialErr := true
		nextStrat := 1

		var staggerTimer *time.Timer
		var staggerC <-chan time.Time
		if nextStrat < len(validStrats) {
			staggerTimer = time.NewTimer(200 * time.Millisecond)
			staggerC = staggerTimer.C
		}
		stopStagger := func() {
			if staggerTimer != nil {
				staggerTimer.Stop()
				staggerTimer = nil
				staggerC = nil
			}
		}
		defer stopStagger()

		for inFlight > 0 {
			select {
			case r := <-results:
				inFlight--
				if r.cand.stratIdx == 0 {
					primaryLeft--
					if !r.dialErr {
						primaryAllDialErr = false
					}
				}
				if !r.dialErr {
					anyTLSReach = true
					tcpReachedByIP[r.cand.ip] = true
				}
				if r.conn != nil {
					winner = r
					stopStagger()
					goto done
				}
				if r.err != nil {
					lastErr = r.err
					if r.dialErr {
						dialErrByIP[r.cand.ip] = r.err
					}
				}
				if r.cand.stratIdx == 0 && primaryLeft == 0 && nextStrat < len(validStrats) {
					stopStagger()
					if !primaryAllDialErr {
						for nextStrat < len(validStrats) {
							inFlight += launchStrat(nextStrat)
							nextStrat++
						}
					}
				}
			case <-staggerC:
				stopStagger()
				for nextStrat < len(validStrats) {
					inFlight += launchStrat(nextStrat)
					nextStrat++
				}
			}
		}
	}

done:
	if inFlight > 0 {
		go func(rem int) {
			for i := 0; i < rem; i++ {
				r := <-results
				if r.conn != nil {
					_ = r.conn.Close()
				}
			}
		}(inFlight)
	}

	if winner.conn == nil {
		if lastErr == nil {
			lastErr = errors.New("no strategy produced a server response")
		}
		deadIPs := make(map[string]bool)
		for ip, err := range dialErrByIP {
			if !tcpReachedByIP[ip] {
				deadIPs[ip] = true
				s.mark(host, ip, IPBlocked, 0, err.Error())
			}
		}
		return nil, nil, "", !anyTLSReach && len(dialErrByIP) > 0, deadIPs, lastErr
	}
	s.mark(host, winner.cand.ip, IPReachable, winner.lat, "")
	if len(validStrats) == 1 && winner.cand.ipIdx > 0 {
		// Demote slower/stalled primary IPs that lost to a hedged backup so the
		// fast winner sorts first on the next connection.
		elapsed := time.Since(waveStart)
		for i := 0; i < winner.cand.ipIdx; i++ {
			if dialErrByIP[validIPs[i]] == nil {
				s.penalizeLatency(host, validIPs[i], elapsed)
			}
		}
	}
	for ip, err := range dialErrByIP {
		if ip != winner.cand.ip && !tcpReachedByIP[ip] {
			s.mark(host, ip, IPBlocked, 0, err.Error())
		}
	}
	return winner.conn, winner.first, winner.cand.strat, false, nil, nil
}

func (s *SOCKSServer) strategiesFor(host string, grp DomainGroup) []TLSStrategy {
	if s.cfg.TLSStrategy != "" {
		return []TLSStrategy{s.cfg.TLSStrategy}
	}
	key := normalizeDomain(host)
	s.stratMu.Lock()
	e, ok := s.stratCache[key]
	s.stratMu.Unlock()
	if ok && time.Since(e.at) <= s.cfg.CacheTTL {
		return []TLSStrategy{e.strat}
	}
	return grp.Strategies
}

func (s *SOCKSServer) setStrategy(host string, strat TLSStrategy) {
	if host == "" || strat == "" {
		return
	}
	s.stratMu.Lock()
	s.stratCache[normalizeDomain(host)] = strategyEntry{strat: strat, at: time.Now()}
	s.stratMu.Unlock()
}

func (s *SOCKSServer) clearStrategy(host string) {
	s.stratMu.Lock()
	delete(s.stratCache, normalizeDomain(host))
	s.stratMu.Unlock()
}

func (s *SOCKSServer) penalizeLatency(host, ip string, minLatency time.Duration) {
	if s.cfg.Resolver == nil || ip == "" || host == "" || minLatency <= 0 {
		return
	}
	s.cfg.Resolver.Cache().PenalizeLatency(host, ip, minLatency)
}

func (s *SOCKSServer) mark(host, ip string, status IPStatus, latency time.Duration, errMsg string) {
	if s.cfg.Resolver == nil || ip == "" || host == "" {
		return
	}
	s.cfg.Resolver.Cache().Mark(host, ip, status, latency, errMsg, time.Now())
	s.saveMu.Lock()
	due := time.Since(s.lastSave) >= 30*time.Second
	if status == IPBlocked && !due {
		s.saveMu.Unlock()
		return
	}
	if due {
		s.lastSave = time.Now()
	}
	s.saveMu.Unlock()
	if due {
		_ = s.cfg.Resolver.Cache().Save()
	}
}

// --- SOCKS5 wire protocol ---

func socksNegotiate(br *bufio.Reader, w io.Writer) error {
	h := make([]byte, 2)
	if _, err := io.ReadFull(br, h); err != nil {
		return err
	}
	if h[0] != socksVersion {
		return fmt.Errorf("socks: unsupported version %d", h[0])
	}
	methods := make([]byte, int(h[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return err
	}
	for _, m := range methods {
		if m == socksNoAuth {
			_, err := w.Write([]byte{socksVersion, socksNoAuth})
			return err
		}
	}
	_, _ = w.Write([]byte{socksVersion, socksNoMethods})
	return errors.New("socks: client offered no supported auth method")
}

type socksRequest struct {
	Cmd  byte
	Host string
	Port int
	Atyp byte
}

func readSocksRequest(br *bufio.Reader) (*socksRequest, error) {
	h := make([]byte, 4)
	if _, err := io.ReadFull(br, h); err != nil {
		return nil, err
	}
	if h[0] != socksVersion {
		return nil, fmt.Errorf("socks: unsupported version %d", h[0])
	}
	req := &socksRequest{Cmd: h[1], Atyp: h[3]}
	switch h[3] {
	case socksAtypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return nil, err
		}
		req.Host = net.IP(b).String()
	case socksAtypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return nil, err
		}
		req.Host = net.IP(b).String()
	case socksAtypDomain:
		l, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(br, b); err != nil {
			return nil, err
		}
		req.Host = string(b)
	default:
		return nil, fmt.Errorf("socks: unsupported address type %d", h[3])
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(br, p); err != nil {
		return nil, err
	}
	req.Port = int(binary.BigEndian.Uint16(p))
	return req, nil
}

func writeSocksReply(w io.Writer, rep byte, bound net.Addr) error {
	var ip net.IP
	port := 0
	if tcp, ok := bound.(*net.TCPAddr); ok {
		ip = tcp.IP.To4()
		port = tcp.Port
	}
	if ip == nil {
		ip = net.IPv4zero.To4()
	}
	b := []byte{socksVersion, rep, 0x00, socksAtypIPv4}
	b = append(b, ip...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	b = append(b, p[:]...)
	_, err := w.Write(b)
	return err
}

func replyCodeFor(err error) byte {
	if err == nil {
		return socksRepSuccess
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "refused"):
		return socksRepConnRefused
	case strings.Contains(msg, "no route"), strings.Contains(msg, "unreachable"),
		strings.Contains(msg, "timeout"), strings.Contains(msg, "no IP candidates"):
		return socksRepHostUnreach
	default:
		return socksRepGeneralFail
	}
}

// --- byte-stream helpers ---

func readClientFlight(br *bufio.Reader) (records [][]byte, isTLS bool, err error) {
	hdr, err := br.Peek(5)
	if err != nil {
		return nil, false, err
	}
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		return nil, false, nil
	}

	var hs []byte
	hsNeeded := -1
	for len(records) < 16 {
		h, err := br.Peek(5)
		if err != nil {
			return records, true, err
		}
		n := int(binary.BigEndian.Uint16(h[3:5]))
		if n <= 0 || n > 16384+2048 {
			return records, true, fmt.Errorf("bad tls record length %d", n)
		}
		full := make([]byte, 5+n)
		if _, err := io.ReadFull(br, full); err != nil {
			return records, true, err
		}
		records = append(records, full)
		hs = append(hs, full[5:]...)
		if hsNeeded < 0 && len(hs) >= 4 && hs[0] == 0x01 {
			hsNeeded = 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
		}
		if hsNeeded < 0 || len(hs) >= hsNeeded {
			break
		}
	}
	return records, true, nil
}

func tlsFlightSNI(records [][]byte) string {
	var hs []byte
	for _, r := range records {
		if len(r) >= 5 {
			hs = append(hs, r[5:]...)
		}
	}
	return clientHelloSNI(hs)
}

func tlsFlightHasECH(records [][]byte) bool {
	var hs []byte
	for _, r := range records {
		if len(r) >= 5 {
			hs = append(hs, r[5:]...)
		}
	}
	return clientHelloHasECH(hs)
}

type onlyWriter struct{ io.Writer }
type onlyReader struct{ io.Reader }

func copyWithPool(dst io.Writer, src io.Reader) (int64, error) {
	bp := relayBufPool.Get().(*[]byte)
	n, err := io.CopyBuffer(onlyWriter{dst}, onlyReader{src}, *bp)
	relayBufPool.Put(bp)
	return n, err
}

func relayCopy(dst io.Writer, src io.Reader) (int64, error) {
	// On Linux, TCPConn.ReadFrom(TCPConn) uses zero-copy splice(2).
	if runtime.GOOS == "linux" {
		if _, dstTCP := dst.(*net.TCPConn); dstTCP {
			if _, srcTCP := src.(*net.TCPConn); srcTCP {
				return io.Copy(dst, src)
			}
		}
	}
	// Preserve fast streaming implementations (e.g. shadowsocks streamConn).
	if wt, ok := src.(io.WriterTo); ok {
		return wt.WriteTo(dst)
	}
	if rf, ok := dst.(io.ReaderFrom); ok {
		if _, dstTCP := dst.(*net.TCPConn); !dstTCP {
			return rf.ReadFrom(src)
		}
	}
	// On macOS/Windows (where TCPConn.ReadFrom allocates 32KB per call) and
	// wrapped connections, use our pooled 256KB buffer directly.
	return copyWithPool(dst, src)
}

func relayBidirectional(client net.Conn, clientReader *bufio.Reader, upstream net.Conn) (upBytes, downBytes int64) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var n int64
		if clientReader != nil {
			if buffered := clientReader.Buffered(); buffered > 0 {
				bn, err := io.CopyN(upstream, clientReader, int64(buffered))
				n += bn
				if err != nil {
					upBytes = n
					closeWrite(upstream)
					return
				}
			}
		}
		cn, _ := relayCopy(upstream, client)
		upBytes = n + cn
		closeWrite(upstream)
	}()
	downBytes, _ = relayCopy(client, upstream)
	closeWrite(client)
	wg.Wait()
	return upBytes, downBytes
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func appendUnique(dst []string, extra ...string) []string {
	seen := make(map[string]bool, len(dst)+len(extra))
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range extra {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		dst = append(dst, s)
	}
	return dst
}
