package edgeway

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html web/logs.html
var webTemplatesFS embed.FS

// Version is an optional build-time version label (e.g. injected via
// -ldflags "-X github.com/boostguy/edgeway.Version=1.2.5" for mobile builds).
var Version = ""

// WebConfig configures the local stats, settings, curl test, and memory logs UI.
type WebConfig struct {
	Addr            string
	Version         string
	Proxy           *SOCKSServer
	State           *StateStore
	Resolver        *ResolverCache
	Stats           *Stats
	Logs            *MemLog
	Region          Region
	PolicyMode      PolicyMode
	Upstream        string
	StateFile       string
	AutoUpdate      bool
	HideSystemProxy bool
	HideCurlTest    bool
	CacheTTL        time.Duration
	DNSServers      []string
	SOCKSHost       string
	SOCKSPort       int
}

// WebServer serves the plain HTML stats/settings/test page at / (and /stats)
// and in-memory logs at /logs.
type WebServer struct {
	cfg       WebConfig
	startedAt time.Time
	version   string
	proxyMu   sync.RWMutex
	proxy     *SOCKSServer
	mux       *http.ServeMux
	handler   http.Handler
	srv       *http.Server
	ln        net.Listener
}

func formatVersionLabel(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "v") || strings.HasPrefix(raw, "V") {
		return "v" + raw[1:]
	}
	return "v" + raw
}

func NewWebServer(cfg WebConfig) *WebServer {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:8080"
	}
	if cfg.SOCKSPort <= 0 {
		cfg.SOCKSPort = 1080
	}
	if cfg.SOCKSHost == "" {
		cfg.SOCKSHost = "127.0.0.1"
	}
	ver := formatVersionLabel(cfg.Version)
	if ver == "" {
		ver = formatVersionLabel(Version)
	}
	w := &WebServer{cfg: cfg, startedAt: time.Now(), version: ver, proxy: cfg.Proxy}
	mux := http.NewServeMux()
	mux.HandleFunc("/", w.statsPlain)
	mux.HandleFunc("/stats", w.statsPlain)
	mux.HandleFunc("/logs", w.logsPlain)
	mux.HandleFunc("/logs/clear", w.clearLogs)
	mux.HandleFunc("/test", w.test)
	mux.HandleFunc("/tools/edge-ips", w.updateEdgeIPs)
	mux.HandleFunc("/tools/fb-edges", w.updateEdgeIPs)
	mux.HandleFunc("/wifi", w.wifi)
	mux.HandleFunc("/stats/reset", w.resetStats)
	mux.HandleFunc("/cache/clear", w.clearCache)
	mux.HandleFunc("/settings/ss", w.updateSS)
	mux.HandleFunc("/settings/forced", w.updateForced)
	mux.HandleFunc("/settings/listen", w.updateListen)
	mux.HandleFunc("/settings/region", w.updateRegion)
	w.mux = mux
	w.handler = requireLocalWrite(mux)
	w.srv = &http.Server{
		Addr:              cfg.Addr,
		Handler:           w.handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return w
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	s := strings.TrimSpace(remoteAddr)
	if s == "" {
		return false
	}
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = s
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func requireLocalWrite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !isLoopbackRemoteAddr(r.RemoteAddr) {
			http.Error(rw, "forbidden: only loopback (127.0.0.1) can perform write actions", http.StatusForbidden)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

// SetProxy attaches the live SOCKSServer so / displays live runtime settings
// and can dynamically switch policy or start/stop Shadowsocks.
func (w *WebServer) SetProxy(s *SOCKSServer) {
	w.proxyMu.Lock()
	w.proxy = s
	w.proxyMu.Unlock()
}

func (w *WebServer) liveProxy() *SOCKSServer {
	w.proxyMu.RLock()
	defer w.proxyMu.RUnlock()
	return w.proxy
}

// Handler returns the http.Handler so the proxy listener can serve the web UI
// directly on the same port.
func (w *WebServer) Handler() http.Handler { return w.handler }

// ListenAndServe starts the web UI on its own listener (when not shared with proxy).
func (w *WebServer) ListenAndServe() error {
	ln, err := net.Listen("tcp", w.cfg.Addr)
	if err != nil {
		return err
	}
	w.ln = ln
	return w.srv.Serve(ln)
}

// Addr returns the address the web UI is listening on.
func (w *WebServer) Addr() string {
	if w.ln == nil {
		return ""
	}
	return w.ln.Addr().String()
}

// Close stops the web UI.
func (w *WebServer) Close() error {
	if w.srv != nil {
		return w.srv.Close()
	}
	return nil
}

// statsPlain serves the main plain HTML page at / (and /stats), combining
// live runtime settings (with policy + SS controls), SOCKS5 curl test, and
// live statistics counters.
func (w *WebServer) statsPlain(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/stats" {
		http.NotFound(rw, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	renderStart := time.Now()
	msg := r.URL.Query().Get("msg")
	errMsg := r.URL.Query().Get("error")
	if errMsg == "" {
		errMsg = r.URL.Query().Get("err")
	}

	upstream := w.cfg.Upstream
	if upstream == "" {
		upstream = "direct"
	}
	ssStored := ""
	hasSS := false
	ssRunning := upstream != "direct" && !strings.HasPrefix(upstream, "stopped")
	if ssRunning {
		ssStored = upstream
		hasSS = true
	}
	region := w.cfg.Region
	if region == "" {
		region = RegionChina
	}
	defaultForced := defaultForcedFallbackDomains
	if region == RegionOverseas {
		defaultForced = defaultOverseasForcedFallbackDomains
	}
	var customForced []string
	listenAddr := net.JoinHostPort(w.cfg.SOCKSHost, fmt.Sprint(w.cfg.SOCKSPort))
	if p := w.liveProxy(); p != nil {
		region = p.Region()
		upstream = p.UpstreamLabel()
		ssStored = p.StoredUpstreamLabel()
		hasSS = p.HasStoredUpstream()
		ssRunning = p.UpstreamEnabled()
		defaultForced = p.DefaultForcedFallbackDomains()
		customForced = p.CustomForcedFallbackDomains()
		if a := p.ListenAddr(); a != "" {
			listenAddr = a
		}
	}
	localSOCKSAddr := LocalDialAddr(listenAddr)
	_, listenPort, perr := SplitHostPortDefault(listenAddr, w.cfg.SOCKSPort)
	if perr != nil {
		listenPort = w.cfg.SOCKSPort
	}
	allowLAN := IsWildcardListenAddr(listenAddr)
	lanAddrs := LANProxyAddrs(listenAddr)

	logCount, logMax := 0, 0
	if w.cfg.Logs != nil {
		logCount = len(w.cfg.Logs.Lines())
		logMax = w.cfg.Logs.MaxLines()
	}
	stateFile := w.cfg.StateFile
	if stateFile == "" {
		stateFile = "(in-memory)"
	}
	dnsServers := w.cfg.DNSServers
	if len(dnsServers) == 0 {
		dnsServers = DefaultDNSServers
	}
	cacheTTL := w.cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = 10 * time.Minute
	}

	showSystemProxy := !w.cfg.HideSystemProxy && runtime.GOOS != "android"
	showCurlTest := !w.cfg.HideCurlTest && runtime.GOOS != "android"
	encDNS := DefaultEncryptedDNSStats()

	data := struct {
		Version         string
		StartedAt       time.Time
		RenderStart     time.Time
		SOCKSAddr       string
		ListenAddr      string
		LocalOption     string
		LANOption       string
		AllowLAN        bool
		LANAddrs        []string
		Region          Region
		IsOverseas      bool
		Upstream        string
		SSStored        string
		HasSS           bool
		SSRunning       bool
		DefaultForced   []string
		CustomForced    []string
		StateFile       string
		AutoUpdate      bool
		ShowSystemProxy bool
		ShowCurlTest    bool
		EncryptedDNS    EncryptedDNSStats
		LogCount        int
		LogMax          int
		DNSServers      string
		CacheTTL        string
		Message         string
		Error           string
		Wifi            WiFiHTTPProxyStatus
		WifiErr         string
		Stats           StatsSnapshot
	}{
		Version:         w.version,
		StartedAt:       w.startedAt,
		RenderStart:     renderStart,
		SOCKSAddr:       localSOCKSAddr,
		ListenAddr:      listenAddr,
		LocalOption:     net.JoinHostPort("127.0.0.1", fmt.Sprint(listenPort)),
		LANOption:       net.JoinHostPort("0.0.0.0", fmt.Sprint(listenPort)),
		AllowLAN:        allowLAN,
		LANAddrs:        lanAddrs,
		Region:          region,
		IsOverseas:      region == RegionOverseas,
		Upstream:        upstream,
		SSStored:        ssStored,
		HasSS:           hasSS,
		SSRunning:       ssRunning,
		DefaultForced:   defaultForced,
		CustomForced:    customForced,
		StateFile:       stateFile,
		AutoUpdate:      w.cfg.AutoUpdate,
		ShowSystemProxy: showSystemProxy,
		ShowCurlTest:    showCurlTest,
		EncryptedDNS:    encDNS,
		LogCount:        logCount,
		LogMax:          logMax,
		DNSServers:      strings.Join(dnsServers, ", "),
		CacheTTL:        cacheTTL.String(),
		Message:         msg,
		Error:           errMsg,
	}
	if w.cfg.Stats != nil {
		data.Stats = w.cfg.Stats.Snapshot()
	}
	if showSystemProxy {
		if st, err := WiFiHTTPProxy(); err != nil {
			data.WifiErr = err.Error()
		} else {
			data.Wifi = st
		}
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := plainStatsTemplate.Execute(rw, data); err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
	}
}

func (w *WebServer) updateSS(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectMsg(rw, "error", err.Error())
		return
	}
	p := w.liveProxy()
	if p == nil {
		redirectMsg(rw, "error", "proxy server is not attached")
		return
	}
	action := strings.ToLower(strings.TrimSpace(r.FormValue("action")))
	spec := strings.TrimSpace(r.FormValue("ss"))

	switch action {
	case "start":
		if err := p.StartUpstream(); err != nil {
			redirectMsg(rw, "error", err.Error())
			return
		}
		w.persistSettings(p)
		redirectMsg(rw, "msg", "Shadowsocks started: "+p.UpstreamLabel())
	case "stop":
		p.StopUpstream()
		w.persistSettings(p)
		redirectMsg(rw, "msg", "Shadowsocks stopped (SS link kept)")
	case "empty", "clear":
		p.ClearUpstream()
		w.persistSettings(p)
		redirectMsg(rw, "msg", "SS link cleared (direct mode)")
	case "set", "":
		if spec == "" {
			redirectMsg(rw, "error", "enter an ss:// link (or click Empty to clear)")
			return
		}
		if err := p.SetUpstreamLink(spec); err != nil {
			redirectMsg(rw, "error", "invalid ss link: "+err.Error())
			return
		}
		w.persistSettings(p)
		if p.UpstreamEnabled() {
			redirectMsg(rw, "msg", "SS link saved & Shadowsocks running: "+p.UpstreamLabel())
		} else {
			redirectMsg(rw, "msg", "SS link saved (stopped): "+p.StoredUpstreamLabel())
		}
	default:
		redirectMsg(rw, "error", fmt.Sprintf("unknown action %q", action))
	}
}

func (w *WebServer) updateForced(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectMsg(rw, "error", err.Error())
		return
	}
	p := w.liveProxy()
	if p == nil {
		redirectMsg(rw, "error", "proxy server is not attached")
		return
	}
	action := strings.ToLower(strings.TrimSpace(r.FormValue("action")))
	domain := strings.TrimSpace(r.FormValue("domain"))

	switch action {
	case "remove", "delete":
		if p.RemoveForcedFallbackDomain(domain) {
			w.persistSettings(p)
			redirectMsg(rw, "msg", "removed forced-fallback domain: "+normalizeDomain(domain))
		} else {
			redirectMsg(rw, "error", "domain not found in custom forced-fallback list")
		}
	case "add", "":
		d, err := p.AddForcedFallbackDomain(domain)
		if err != nil {
			redirectMsg(rw, "error", err.Error())
			return
		}
		w.persistSettings(p)
		msg := "added forced-fallback domain: " + d
		if !p.UpstreamEnabled() {
			msg += " (active once Shadowsocks is running)"
		}
		redirectMsg(rw, "msg", msg)
	default:
		redirectMsg(rw, "error", fmt.Sprintf("unknown action %q", action))
	}
}

func (w *WebServer) updateListen(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectMsg(rw, "error", err.Error())
		return
	}
	p := w.liveProxy()
	if p == nil {
		redirectMsg(rw, "error", "proxy server is not attached")
		return
	}
	addr := strings.TrimSpace(r.FormValue("listen"))
	if addr == "" {
		redirectMsg(rw, "error", "listen address is required")
		return
	}
	if err := p.SetListenAddr(addr); err != nil {
		redirectMsg(rw, "error", "listen address: "+err.Error())
		return
	}
	w.persistSettings(p)
	actual := p.ListenAddr()
	msg := fmt.Sprintf("listen address switched to %s (applied immediately)", actual)
	if lan := LANProxyAddrs(actual); len(lan) > 0 {
		msg += " · Wi-Fi proxy: " + strings.Join(lan, ", ")
	}
	redirectMsg(rw, "msg", msg)
}

func (w *WebServer) updateRegion(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectMsg(rw, "error", err.Error())
		return
	}
	p := w.liveProxy()
	if p == nil {
		redirectMsg(rw, "error", "proxy server is not attached")
		return
	}
	reg, err := ParseRegion(r.FormValue("region"))
	if err != nil {
		redirectMsg(rw, "error", err.Error())
		return
	}
	if err := p.SetRegion(reg); err != nil {
		redirectMsg(rw, "error", err.Error())
		return
	}
	w.persistSettings(p)
	if reg == RegionOverseas {
		redirectMsg(rw, "msg", "Region switched to Overseas (speed up China sites; bypass global traffic)")
	} else {
		redirectMsg(rw, "msg", "Region switched to Inside China (break DPI for foreign sites; bypass China traffic)")
	}
}

func (w *WebServer) persistSettings(p *SOCKSServer) {
	if w.cfg.State == nil || p == nil {
		return
	}
	cfg := AppSettings{
		SS:             p.UpstreamSpec(),
		SSEnabled:      BoolPtr(p.SSEnabledSetting()),
		Addr:           p.ListenAddr(),
		ForcedFallback: p.CustomForcedFallbackDomains(),
	}
	if p.Region() != RegionChina {
		cfg.Region = string(p.Region())
	}
	if p.PolicyMode() != PolicyWork {
		cfg.Policy = string(p.PolicyMode())
	}
	w.cfg.State.SetSettings(cfg)
	_ = w.cfg.State.Save()
}

func (w *WebServer) activeLocalSOCKSAddr() string {
	if p := w.liveProxy(); p != nil {
		if a := p.ListenAddr(); a != "" {
			return LocalDialAddr(a)
		}
	}
	return LocalDialAddr(net.JoinHostPort(w.cfg.SOCKSHost, fmt.Sprint(w.cfg.SOCKSPort)))
}

// logsPlain serves the in-memory ring-buffer logs as a plain HTML page.
func (w *WebServer) logsPlain(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	renderStart := time.Now()
	var lines []string
	maxLines := 0
	if w.cfg.Logs != nil {
		lines = w.cfg.Logs.Lines()
		maxLines = w.cfg.Logs.MaxLines()
	}
	data := struct {
		Version     string
		StartedAt   time.Time
		RenderStart time.Time
		SOCKSAddr   string
		MaxLines    int
		Count       int
		Lines       []string
	}{
		Version:     w.version,
		StartedAt:   w.startedAt,
		RenderStart: renderStart,
		SOCKSAddr:   w.activeLocalSOCKSAddr(),
		MaxLines:    maxLines,
		Count:       len(lines),
		Lines:       lines,
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := plainLogsTemplate.Execute(rw, data); err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
	}
}

func (w *WebServer) clearLogs(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if w.cfg.Logs != nil {
		w.cfg.Logs.Clear()
	}
	rw.Header().Set("Location", "/logs")
	rw.WriteHeader(http.StatusSeeOther)
}

// webTestTimeout bounds the end-to-end "Test via SOCKS5" request.
const webTestTimeout = 30 * time.Second

// edgeIPScanTimeout bounds the interactive "Update Edge IPs" scan.
const edgeIPScanTimeout = 45 * time.Second

func (w *WebServer) updateEdgeIPs(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), edgeIPScanTimeout)
	defer cancel()

	opts := DefaultEdgeUpdateOptions()
	if w.cfg.Resolver != nil {
		opts.Cache = w.cfg.Resolver.Cache()
	} else if w.cfg.State != nil {
		opts.Cache = w.cfg.State.Cache()
	}
	if w.cfg.Stats != nil {
		opts.Stats = w.cfg.Stats
	} else if w.cfg.State != nil {
		opts.Stats = w.cfg.State.Stats()
	}
	if p := w.liveProxy(); p != nil {
		opts.ForcedFallback = p.ForcedFallbackDomains()
	}
	if len(w.cfg.DNSServers) > 0 {
		opts.DNSServers = w.cfg.DNSServers
	}
	if w.cfg.Logs != nil {
		opts.LogWriter = w.cfg.Logs
	}
	rep := UpdateEdgeIPs(ctx, opts)
	if rep.TotalEdges > 0 {
		redirectMsg(rw, "msg", rep.Summary())
		return
	}
	redirectMsg(rw, "error", rep.Summary())
}

// test runs the equivalent of
//
//	curl -x socks5h://127.0.0.1:1080 https://x.com
//
// from the web UI: it dials the local SOCKS5 relay, sends the hostname to it
// (socks5h), and reports the response line, latency and size.
func (w *WebServer) test(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectMsg(rw, "error", err.Error())
		return
	}
	target := strings.TrimSpace(r.FormValue("target"))
	if target == "" {
		target = "https://x.com/"
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		redirectMsg(rw, "error", fmt.Sprintf("invalid target %q (use http:// or https://)", target))
		return
	}

	addr := w.activeLocalSOCKSAddr()
	proxy, err := ParseUpstreamProxy("socks5h://" + addr)
	if err != nil {
		redirectMsg(rw, "error", "SOCKS5 test: "+err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), webTestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		redirectMsg(rw, "error", err.Error())
		return
	}
	req.Header.Set("User-Agent", "edgeway-test/1.0")

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
				return proxy.Dial(network, address, webTestTimeout)
			},
			TLSHandshakeTimeout: 10 * time.Second,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		redirectMsg(rw, "error", fmt.Sprintf("%s via socks5h://%s\n%v", u.Redacted(), addr, err))
		return
	}
	defer resp.Body.Close()
	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<20))
	elapsed := time.Since(start)
	if readErr != nil {
		redirectMsg(rw, "error", fmt.Sprintf("%s via socks5h://%s\n%s\nread body: %v", u.Redacted(), addr, resp.Status, readErr))
		return
	}

	msg := fmt.Sprintf("%s via socks5h://%s\n%s", u.Redacted(), addr, resp.Status)
	if server := resp.Header.Get("Server"); server != "" {
		msg += " · server: " + server
	}
	msg += fmt.Sprintf(" · %s · %d bytes", elapsed.Round(time.Millisecond), n)
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		redirectMsg(rw, "error", msg)
		return
	}
	redirectMsg(rw, "msg", msg)
}

func (w *WebServer) wifi(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectMsg(rw, "error", err.Error())
		return
	}
	enable := r.FormValue("action") == "on"
	host, port, err := SplitHostPortDefault(w.activeLocalSOCKSAddr(), w.cfg.SOCKSPort)
	if err != nil {
		redirectMsg(rw, "error", err.Error())
		return
	}
	if err := SetWiFiHTTPProxy(host, port, enable); err != nil {
		redirectMsg(rw, "error", "system HTTP proxy: "+err.Error())
		return
	}
	state := "disabled"
	if enable {
		state = fmt.Sprintf("enabled (%s:%d)", host, port)
	}
	redirectMsg(rw, "msg", "system HTTP/HTTPS proxy "+state)
}

func (w *WebServer) resetStats(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if w.cfg.Stats != nil {
		if err := w.cfg.Stats.Reset(); err != nil {
			redirectMsg(rw, "error", "reset stats: "+err.Error())
			return
		}
	}
	redirectMsg(rw, "msg", "statistics cleared")
}

func (w *WebServer) clearCache(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if w.cfg.Resolver != nil {
		if err := w.cfg.Resolver.Cache().Clear(); err != nil {
			redirectMsg(rw, "error", "clear cache: "+err.Error())
			return
		}
	}
	redirectMsg(rw, "msg", "IP cache cleared")
}

func redirectMsg(rw http.ResponseWriter, key, msg string) {
	rw.Header().Set("Location", "/?"+key+"="+template.URLQueryEscaper(msg))
	rw.WriteHeader(http.StatusSeeOther)
}

var groupDescriptions = map[string]string{
	"x-web":             "X / Twitter web & API traffic routed over Cloudflare edges using TLS 1.3 record-framing evasion.",
	"google-web":        "Google search, docs, mail, and web traffic over Google edges using TLS 1.3 evasion.",
	"youtube-web":       "YouTube web & API traffic using SNI-aware TLS record fragmentation.",
	"youtube-video":     "YouTube / googlevideo media streams using verified GGC edges and TLS evasion.",
	"github-web":        "GitHub web, API, git, and raw/assets traffic via APAC/Fastly seed edges with TLS 1.3 SNI evasion.",
	"foreign-frag":      "General foreign HTTPS sites using CircumVolve TLS ClientHello fragmentation.",
	"default-frag":      "Legacy alias for general foreign HTTPS sites using TLS ClientHello fragmentation.",
	"forced-fallback":   "Geo-restricted or hard-blocked domains routed directly through the configured upstream proxy (Tier 3).",
	"upstream-fallback": "Connections that fell back to the upstream proxy after direct Tier-2 evasion failed or timed out.",
	"bypass-direct":     "Domestic, LAN, and loopback traffic connected directly without modification (Tier 1).",
	"china-edge":        "Overseas Mode: China websites accelerated via multi-resolver GeoDNS and hedged CDN edge racing (unmodified TLS).",
	"http-host-split":   "Plaintext foreign HTTP requests evading DPI by splitting the Host: header across writes.",
	"direct-tcp":        "Non-TLS foreign TCP connections dialed directly over cached reachable IPs.",
}

func formatElapsed(start time.Time) string {
	if start.IsZero() {
		return "-"
	}
	d := time.Since(start)
	if d < 0 {
		d = 0
	}
	return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000)
}

var plainStatsTemplate = template.Must(template.New("index.html").Funcs(template.FuncMap{
	"ts": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.Format("2006-01-02 15:04:05")
	},
	"elapsed": formatElapsed,
	"groupDesc": func(name string) string {
		return groupDescriptions[name]
	},
	"avglat": func(v float64) string {
		if v <= 0 {
			return "-"
		}
		return fmt.Sprintf("%.0fms", v)
	},
	"bytesFmt": func(n int64) string {
		switch {
		case n <= 0:
			return "0 B"
		case n < 1024:
			return fmt.Sprintf("%d B", n)
		case n < 1024*1024:
			return fmt.Sprintf("%.1f KB", float64(n)/1024)
		case n < 1024*1024*1024:
			return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
		default:
			return fmt.Sprintf("%.2f GB", float64(n)/(1024*1024*1024))
		}
	},
	"join": strings.Join,
}).ParseFS(webTemplatesFS, "web/index.html"))

var plainLogsTemplate = template.Must(template.New("logs.html").Funcs(template.FuncMap{
	"ts": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.Format("2006-01-02 15:04:05")
	},
	"elapsed": formatElapsed,
}).ParseFS(webTemplatesFS, "web/logs.html"))
