package edgeway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// =============================================================================
// Overseas Mode — Accelerating China Websites from Outside Mainland China
// =============================================================================
//
// edgeway supports two deployment regions controlled by Region:
//
//   1. RegionChina ("china", default) — User is INSIDE mainland China:
//        Tier 1 (bypass):   China & LAN targets go direct untouched.
//        Tier 2 (break):    Foreign targets use DNS/TLS/HTTP DPI evasion.
//        Tier 3 (fallback): Geo-locked foreign apps (OpenAI, Gemini, Claude)
//                           and failed direct break go via overseas upstream.
//
//   2. RegionOverseas ("overseas") — User is OUTSIDE mainland China:
//        Tier 1 (bypass):   Global (non-China) & LAN targets go direct untouched.
//        Tier 2 (break):    China targets use multi-resolver DNS + streaming
//                           parallel/hedged CDN edge racing (IPv4 + IPv6) with
//                           UNMODIFIED TLS/HTTP (no DPI fragmentation needed).
//        Tier 3 (fallback): Mainland-geo-locked China apps (NetEase Music,
//                           QQ Music, iQIYI, Bilibili API) and failed direct
//                           connections go via a China/CN2 upstream if set.
//
// Why does Overseas Tier 2 speed up China websites without a VPS?
//   Real multi-region probes (US / JP / SG / DE) show two major bottlenecks:
//     (a) Single-resolver DNS stalls (150–470ms) and suboptimal GeoDNS views
//         (e.g. one resolver returns a 140ms edge while another returns a 2ms
//         local CDN PoP for the exact same domain).
//     (b) Peak-hour congestion on China Telecom 163 IPv4 peering where another
//         CDN IP or an IPv6 edge connects 3x–10x faster.
//   To solve both with minimal code, dialOverseasChinaEdge:
//     - Cold cache: queries OS DNS + public resolvers (1.1.1.1, 8.8.8.8,
//       223.5.5.5, 119.29.29.29) concurrently and STREAMS unique IPs straight
//       into parallel TCP dials as each resolver answers (never waiting on slow
//       resolvers). The first TCP handshake wins and is cached in IPCache.
//     - Warm cache: dials the lowest-RTT cached IP immediately (0ms DNS) and
//       hedges backup IPs after overseasHedgeDelay if the primary stalls.
// =============================================================================

// Region selects which side of the China border the user is on.
type Region string

const (
	// RegionChina is the default mode for users inside mainland China.
	RegionChina Region = "china"
	// RegionOverseas accelerates China websites for users outside China.
	RegionOverseas Region = "overseas"
)

// ParseRegion parses CLI/config region values.
// Empty string defaults to RegionChina for full backward compatibility.
func ParseRegion(raw string) (Region, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "china", "cn", "in-china", "domestic":
		return RegionChina, nil
	case "overseas", "outsea", "abroad", "global", "back-to-china":
		return RegionOverseas, nil
	default:
		return "", fmt.Errorf("unknown region %q (use china or overseas)", raw)
	}
}

// overseasDomainGroup is the telemetry Group name used in Stats for China
// websites accelerated via Overseas Tier-2 edge racing.
var groupChinaEdge = DomainGroup{Name: "china-edge"}

// Tuning parameters for Overseas Mode edge discovery and racing.
// Kept as package vars (rather than consts) so unit tests and benchmarks can
// verify or tune them easily.
var (
	// overseasDNSResolvers are queried in parallel alongside the OS default
	// resolver so we capture both local ISP GeoDNS views and global/China CDN
	// views (Cloudflare, Google, AliDNS, DNSPod).
	overseasDNSResolvers = []string{
		"1.1.1.1:53",
		"8.8.8.8:53",
		"223.5.5.5:53",
		"119.29.29.29:53",
	}

	// overseasDNSTimeout caps how long cold multi-resolver discovery runs.
	// Fast resolvers (1.1.1.1 / OS / 223.5.5.5) answer in 2–20ms and stream
	// straight into TCP dials, so a 1.2s cap protects slow authoritative CN
	// domains (e.g. weibo.com taking 400–700ms) without delaying fast domains.
	overseasDNSTimeout = 1200 * time.Millisecond

	// overseasDialTimeout bounds each candidate IP's TCP handshake attempt.
	overseasDialTimeout = 2500 * time.Millisecond

	// overseasColdRaceMax limits concurrent TCP dials during a cold cache miss
	// so we get broad CDN coverage without opening excessive sockets.
	overseasColdRaceMax = 8

	// Adaptive warm-cache hedge bounds: wait ~2x the cached primary IP's
	// historical RTT (clamped between Min and Max) before hedging backup IPs.
	// Fast local CDN edges (1–30ms) recover from SYN loss in 80ms, while
	// trans-Pacific mainland origins (170–230ms) get headroom up to 350ms to
	// avoid needless hedge sockets on normal jitter while still beating the
	// ~1000ms OS TCP SYN retransmit by ~3x.
	overseasHedgeMinDelay = 80 * time.Millisecond
	overseasHedgeMaxDelay = 350 * time.Millisecond

	// overseasBlockedTTL is the cooldown before retrying a China edge IP whose
	// TCP dial failed.
	overseasBlockedTTL = 60 * time.Second
)

// overseasGlobalExclusions lists domains present in defaultChinaDomains solely
// so inside-China users bypass Apple CDNs directly; overseas users should treat
// them as ordinary global traffic (bypass) rather than China targets.
var overseasGlobalExclusions = buildDomainSet([]string{
	"apple.com",
	"icloud.com",
	"mzstatic.com",
	"cdn-apple.com",
	"cn.bing.com",
})

// defaultOverseasForcedFallbackDomains are mainland-China IP geo-restricted
// services (copyright/licensing checks). When Region == RegionOverseas,
// PolicyMode == PolicyWork, and a China/CN2 upstream proxy is running, these
// route straight to Tier-3 fallback so playback/APIs work immediately.
var defaultOverseasForcedFallbackDomains = []string{
	// NetEase Cloud Music
	"music.163.com",
	"interface.music.163.com",
	"interface3.music.163.com",
	// QQ Music / Kugou / Kuwo
	"y.qq.com",
	"u.y.qq.com",
	"c.y.qq.com",
	"kugou.com",
	"kuwo.cn",
	// Bilibili geo-locked bangumi / API endpoints
	"api.bilibili.com",
	"grpc.biliapi.net",
	// Major China video streaming platforms
	"iqiyi.com",
	"youku.com",
	"mgtv.com",
	"v.qq.com",
	"cctv.com",
	"cntv.cn",
	// Audio / podcasts
	"ximalaya.com",
}

var defaultOverseasForcedSet = buildDomainSet(defaultOverseasForcedFallbackDomains)

// isLocalOrPrivateTarget reports whether host is a loopback, private/LAN IP,
// or local-only hostname that must always be connected directly untouched in
// both RegionChina and RegionOverseas.
func isLocalOrPrivateTarget(host string) bool {
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified()
	}
	d := normalizeDomain(host)
	return d == "localhost" || strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".internal")
}

// IsChinaTarget reports whether host is a mainland China website/CDN target
// that Overseas Mode should accelerate (Tier 2) or fallback (Tier 3).
// Local/private targets and global Apple/Bing exclusions return false.
func IsChinaTarget(host string) bool {
	if host == "" || isLocalOrPrivateTarget(host) {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		// Raw public IPs without a China hostname stay direct in overseas mode.
		return false
	}
	d := normalizeDomain(host)
	if d == "" {
		return false
	}
	if domainInSet(d, overseasGlobalExclusions) {
		return false
	}
	if d == "cn" || strings.HasSuffix(d, ".cn") {
		return true
	}
	if domainInSet(d, defaultChinaDomainSet) {
		return true
	}
	return domainInSet(d, defaultOverseasForcedSet)
}

// isOverseas reports whether the server is currently running in Overseas Mode.
func (s *SOCKSServer) isOverseas() bool {
	return s.Region() == RegionOverseas
}

// isBypassTarget decides Tier-1 direct bypass according to the active Region:
//   - RegionChina:    delegates to isDirectBypassTarget (China & LAN -> bypass).
//   - RegionOverseas: local/LAN and all non-China global domains -> bypass
//     (unless the user explicitly added the host to custom forced-fallback).
func (s *SOCKSServer) isBypassTarget(host string) bool {
	if !s.isOverseas() {
		return isDirectBypassTarget(host, s.focus)
	}
	if isLocalOrPrivateTarget(host) {
		return true
	}
	if IsChinaTarget(host) {
		return false
	}
	// If an overseas user manually added a custom domain to Forced Fallback,
	// do not bypass it so Tier 3 can route it through the China upstream.
	s.cfgMu.RLock()
	custom := s.customForced
	s.cfgMu.RUnlock()
	if len(custom) > 0 && isFocusDomain(host, custom) {
		return false
	}
	return true
}

// isPublicRawIP reports whether host is a literal public IPv4/IPv6 address.
func isPublicRawIP(host string) bool {
	return isUsableOverseasIP(host, true, false)
}

// shouldSniffTLS reports whether a connection to host:port should enter
// relayTLS to inspect the TLS ClientHello SNI before dialing upstream.
// In RegionOverseas, tun2socks (Android/iOS VPN) forwards raw destination IPs,
// so public IPs on TLS ports must be sniffed even though isBypassTarget(rawIP)
// returns true — otherwise China CDN racing and geo-fallback never trigger.
func (s *SOCKSServer) shouldSniffTLS(host string, port int, bypass bool) bool {
	if !isTLSPort(port) {
		return false
	}
	if !bypass {
		return true
	}
	return s.isOverseas() && isPublicRawIP(host)
}

// dialOverseasChinaEdge opens the fastest direct TCP connection to a China
// domain from outside China. It never applies DPI/TLS evasion.
//
// Two-stage strategy:
//  1. Warm path (cached reachable IPs in IPCache): dials the fastest cached IP
//     immediately (0ms DNS) and hedges backup IPs after overseasHedgeDelay.
//  2. Cold path (no fresh cached IP or all warm IPs failed): runs streaming
//     multi-resolver DNS discovery and dials unique candidate IPs in parallel
//     as soon as each resolver responds.
func (s *SOCKSServer) dialOverseasChinaEdge(host string, port int) (net.Conn, time.Duration, error) {
	if net.ParseIP(host) != nil {
		start := time.Now()
		d := net.Dialer{Timeout: s.overseasDialCap(), KeepAlive: 30 * time.Second}
		c, err := d.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			return nil, 0, err
		}
		setTCPNoDelay(c)
		return c, time.Since(start), nil
	}

	// Stage 1: Warm cache fast path — skip DNS entirely when we already know
	// fresh reachable IPs ranked by measured RTT.
	if warmIPs, primaryLat := s.warmOverseasIPs(host); len(warmIPs) > 0 {
		if conn, lat, err := s.dialHedgedFastestIP(host, port, warmIPs, primaryLat); err == nil {
			return conn, lat, nil
		}
	}

	// Stage 2: Cold streaming race — query multiple DNS resolvers concurrently
	// and launch parallel TCP dials as unique IPs arrive.
	return s.dialOverseasColdRace(host, port)
}

func (s *SOCKSServer) overseasDialCap() time.Duration {
	t := overseasDialTimeout
	if s.cfg.DialTimeout > 0 && s.cfg.DialTimeout < t {
		t = s.cfg.DialTimeout
	}
	return t
}

// warmOverseasIPs returns latency-sorted warm candidate IPs from IPCache
// (proven fastest reachable IPs first, followed by other discovered unchecked
// CDN IPs as 0ms-DNS hedge backups, excluding recently blocked IPs) along with
// the primary IP's historical RTT for adaptive hedging.
// Returns nil if no IP is freshly reachable (forcing a fresh cold DNS race).
func (s *SOCKSServer) warmOverseasIPs(host string) ([]string, time.Duration) {
	if s.cfg.Resolver == nil {
		return nil, 0
	}
	rec := s.cfg.Resolver.Cache().Record(host)
	if rec == nil {
		return nil, 0
	}
	now := time.Now()
	reach := rec.Reachable(s.cfg.CacheTTL, now)
	if len(reach) == 0 {
		return nil, 0
	}
	cands := rec.Candidates(s.cfg.CacheTTL, overseasBlockedTTL, now)
	v6Avail := hasGlobalIPv6()
	out := make([]string, 0, len(cands))
	for _, ip := range cands {
		if !v6Avail && isIPv6String(ip) {
			continue
		}
		out = append(out, ip)
	}
	var primaryLat time.Duration
	if len(out) > 0 {
		for _, r := range rec.IPs {
			if r.IP == out[0] && r.LatencyMs > 0 {
				primaryLat = time.Duration(r.LatencyMs) * time.Millisecond
				break
			}
		}
	}
	return out, primaryLat
}

// adaptiveOverseasHedgeDelay returns ~2x primaryLat clamped to
// [overseasHedgeMinDelay, overseasHedgeMaxDelay].
func adaptiveOverseasHedgeDelay(primaryLat time.Duration) time.Duration {
	if primaryLat <= 0 {
		return 150 * time.Millisecond
	}
	d := primaryLat * 2
	if d < overseasHedgeMinDelay {
		return overseasHedgeMinDelay
	}
	if d > overseasHedgeMaxDelay {
		return overseasHedgeMaxDelay
	}
	return d
}

// dialHedgedFastestIP dials ips[0] immediately; if it does not connect within
// the adaptive hedge delay, up to 2 backup IPs are dialed in parallel. The
// first connection to complete wins and updates its latency in IPCache.
func (s *SOCKSServer) dialHedgedFastestIP(host string, port int, ips []string, primaryLat time.Duration) (net.Conn, time.Duration, error) {
	if len(ips) == 0 {
		return nil, 0, errors.New("no warm IP candidates")
	}
	const maxHedge = 3
	if len(ips) > maxHedge {
		ips = ips[:maxHedge]
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.overseasDialCap())
	defer cancel()

	type dialRes struct {
		ip   string
		conn net.Conn
		lat  time.Duration
		err  error
	}
	resCh := make(chan dialRes, len(ips))
	portStr := strconv.Itoa(port)

	launch := func(ip string) {
		go func() {
			start := time.Now()
			d := net.Dialer{Timeout: s.overseasDialCap(), KeepAlive: 30 * time.Second}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, portStr))
			if err != nil {
				resCh <- dialRes{ip: ip, err: err}
				return
			}
			setTCPNoDelay(c)
			resCh <- dialRes{ip: ip, conn: c, lat: time.Since(start)}
		}()
	}

	// Launch primary cached winner first so healthy links use only 1 socket.
	launch(ips[0])
	pending := 1
	hedged := false

	var hedgeTimer *time.Timer
	var hedgeCh <-chan time.Time
	if len(ips) > 1 {
		hedgeTimer = time.NewTimer(adaptiveOverseasHedgeDelay(primaryLat))
		defer hedgeTimer.Stop()
		hedgeCh = hedgeTimer.C
	}

	var lastErr error
	for pending > 0 {
		select {
		case res := <-resCh:
			pending--
			if res.err == nil && res.conn != nil {
				cancel()
				// Close any late winner that raced concurrently.
				go func(rem int) {
					for i := 0; i < rem; i++ {
						if extra := <-resCh; extra.conn != nil {
							_ = extra.conn.Close()
						}
					}
				}(pending)
				s.mark(host, res.ip, IPReachable, res.lat, "")
				return res.conn, res.lat, nil
			}
			lastErr = res.err
			s.mark(host, res.ip, IPBlocked, 0, res.err.Error())
			// Primary failed quickly -> hedge immediately instead of waiting.
			if !hedged && len(ips) > 1 {
				hedged = true
				if hedgeTimer != nil {
					hedgeTimer.Stop()
				}
				for _, ip := range ips[1:] {
					launch(ip)
					pending++
				}
			}
		case <-hedgeCh:
			hedgeCh = nil
			if !hedged && len(ips) > 1 {
				hedged = true
				for _, ip := range ips[1:] {
					launch(ip)
					pending++
				}
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("all warm China edges failed for %s", host)
	}
	return nil, 0, lastErr
}

// dialOverseasColdRace runs all DNS resolvers concurrently and streams unique
// candidate IPs straight into parallel TCP dials as each resolver replies.
//
// This avoids waiting for slow resolvers (e.g. a 350ms DNS lookup) while still
// discovering fast local CDN PoPs from whichever resolver answers fastest.
func (s *SOCKSServer) dialOverseasColdRace(host string, port int) (net.Conn, time.Duration, error) {
	dialCap := s.overseasDialCap()
	ctx, cancel := context.WithTimeout(context.Background(), dialCap+overseasDNSTimeout)
	defer cancel()

	dnsCtx, dnsCancel := context.WithTimeout(ctx, overseasDNSTimeout)
	defer dnsCancel()

	v6Avail := hasGlobalIPv6()
	ipCh := make(chan string, 64)

	// Start concurrent DNS lookups (OS default + public resolvers).
	var dnsWG sync.WaitGroup
	allowLoopback := s.cfg.AllowLoopbackOverseas
	emit := func(ip string) {
		if !isUsableOverseasIP(ip, v6Avail, allowLoopback) {
			return
		}
		select {
		case ipCh <- ip:
		case <-ctx.Done():
		}
	}

	// 1. OS default resolver (captures local ISP / cloud GeoDNS view).
	dnsWG.Add(1)
	go func() {
		defer dnsWG.Done()
		addrs, err := net.DefaultResolver.LookupIPAddr(dnsCtx, host)
		if err != nil {
			return
		}
		for _, a := range addrs {
			emit(a.IP.String())
		}
	}()

	// 2. Public UDP resolvers (Cloudflare, Google, AliDNS, DNSPod).
	// Plain UDP DNS is used because overseas networks do not poison China domains.
	resolvers := s.overseasResolvers()
	for _, srv := range resolvers {
		srv := srv
		dnsWG.Add(1)
		go func() {
			defer dnsWG.Done()
			for _, ip := range queryPlainUDP(dnsCtx, srv, host, 1) {
				emit(ip)
			}
		}()
		if v6Avail {
			dnsWG.Add(1)
			go func() {
				defer dnsWG.Done()
				for _, ip := range queryPlainUDP(dnsCtx, srv, host, 28) {
					emit(ip)
				}
			}()
		}
	}

	go func() {
		dnsWG.Wait()
		close(ipCh)
	}()

	type dialRes struct {
		ip   string
		conn net.Conn
		lat  time.Duration
		err  error
	}
	resCh := make(chan dialRes, overseasColdRaceMax)
	portStr := strconv.Itoa(port)

	seen := make(map[string]bool)
	var discovered []string
	launched := 0
	pending := 0
	var lastErr error

	// Also skip IPs recently marked blocked within overseasBlockedTTL unless
	// we have no other candidates.
	blockedFresh := make(map[string]bool)
	if s.cfg.Resolver != nil {
		if rec := s.cfg.Resolver.Cache().Record(host); rec != nil {
			now := time.Now()
			for _, r := range rec.IPs {
				if r.Status == IPBlocked && r.Fresh(overseasBlockedTTL, now) {
					blockedFresh[r.IP] = true
				}
			}
		}
	}

	launchDial := func(ip string) {
		launched++
		pending++
		go func() {
			start := time.Now()
			d := net.Dialer{Timeout: dialCap, KeepAlive: 30 * time.Second}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, portStr))
			if err != nil {
				resCh <- dialRes{ip: ip, err: err}
				return
			}
			setTCPNoDelay(c)
			resCh <- dialRes{ip: ip, conn: c, lat: time.Since(start)}
		}()
	}

	var deferredBlocked []string
	dnsOpen := true
	for dnsOpen || pending > 0 {
		select {
		case ip, ok := <-ipCh:
			if !ok {
				dnsOpen = false
				// If every discovered IP was recently marked blocked and we
				// launched nothing yet, retry them as a last resort.
				if launched == 0 {
					for _, bip := range deferredBlocked {
						if launched >= overseasColdRaceMax {
							break
						}
						launchDial(bip)
					}
				}
				continue
			}
			if seen[ip] {
				continue
			}
			seen[ip] = true
			discovered = append(discovered, ip)
			if launched < overseasColdRaceMax {
				if blockedFresh[ip] {
					deferredBlocked = append(deferredBlocked, ip)
				} else {
					launchDial(ip)
				}
			}

		case res := <-resCh:
			pending--
			if res.err == nil && res.conn != nil {
				cancel()
				// Drain and close any slower concurrent dials cleanly.
				go func(rem int) {
					for i := 0; i < rem; i++ {
						if extra := <-resCh; extra.conn != nil {
							_ = extra.conn.Close()
						}
					}
				}(pending)
				// Store all discovered IPs + winning latency in IPCache so the
				// very next connection takes the 0ms-DNS warm path.
				if s.cfg.Resolver != nil && len(discovered) > 0 {
					s.cfg.Resolver.Cache().SetResolved(host, discovered, time.Now())
				}
				s.mark(host, res.ip, IPReachable, res.lat, "")
				return res.conn, res.lat, nil
			}
			lastErr = res.err
			s.mark(host, res.ip, IPBlocked, 0, res.err.Error())
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("no reachable China edge IPs for %s", host)
	}
	return nil, 0, lastErr
}

// overseasResolvers returns the list of UDP resolvers used in Overseas Mode.
// If the user explicitly configured custom DNSServers without a port, we use
// overseasDNSResolvers by default unless custom port-bearing resolvers are set.
func (s *SOCKSServer) overseasResolvers() []string {
	if len(s.cfg.OverseasDNSServers) > 0 {
		return s.cfg.OverseasDNSServers
	}
	return overseasDNSResolvers
}

// isUsableOverseasIP filters out invalid/bogon/private addresses, and IPv6
// addresses when the local machine lacks global IPv6 connectivity.
// allowLoopback is only enabled by unit tests exercising cold UDP DNS racing.
func isUsableOverseasIP(raw string, v6Avail, allowLoopback bool) bool {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	if addr.Is6() && !v6Avail {
		return false
	}
	if allowLoopback && addr.IsLoopback() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	return true
}

// queryPlainUDP sends a standard RFC 1035 A (qtype=1) or AAAA (qtype=28) UDP
// query to server (host:port) and returns any parsed IP strings.
func queryPlainUDP(ctx context.Context, server, domain string, qtype uint16) []string {
	txid := randomTXID()
	pkt := dnsHeader(txid, 0x0100, 1, 0, 0, 0) // standard recursive query (RD=1)
	pkt = append(pkt, encodeQName(domain, false)...)
	pkt = appendU16(pkt, qtype)
	pkt = appendU16(pkt, 1) // CLASS IN

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(overseasDNSTimeout))
	}
	if _, err := conn.Write(pkt); err != nil {
		return nil
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return nil
	}
	parsed, err := ParseDNSResponse(buf[:n])
	if err != nil || parsed.TXID != txid {
		return nil
	}
	out := make([]string, 0, len(parsed.IPs))
	for _, ip := range parsed.IPs {
		out = append(out, ip.String())
	}
	return out
}

// relayOverseasTLS handles TLS connections to China domains in Overseas Mode.
// Unlike RegionChina's relayTLS, it NEVER modifies or splits the ClientHello
// (Chinese CDNs do not need DPI evasion, and unmodified TLS avoids WAF quirks).
func (s *SOCKSServer) relayOverseasTLS(client net.Conn, br *bufio.Reader, records [][]byte, flightBytes int64, target string, port int) {
	reqStart := time.Now()
	up, _, derr := s.dialOverseasChinaEdge(target, port)
	if derr == nil && up != nil {
		defer up.Close()
		ip := remoteIP(up)
		// Forward the client's original TLS ClientHello untouched.
		writeErr := error(nil)
		for _, r := range records {
			if err := writeAll(up, r); err != nil {
				writeErr = err
				break
			}
		}
		if writeErr == nil {
			// Verify the China edge replies with ServerHello before committing;
			// if the edge resets or times out, fall through to upstream if set.
			_ = up.SetReadDeadline(time.Now().Add(s.overseasDialCap()))
			buf := make([]byte, 8192)
			n, rerr := up.Read(buf)
			_ = up.SetReadDeadline(time.Time{})
			if rerr == nil && n > 0 {
				totalLat := time.Since(reqStart)
				s.logOutcomeMode(ModeBreak, target, groupChinaEdge, ip, totalLat, true,
					fmt.Sprintf("china-edge via %s", up.RemoteAddr()))
				if _, err := client.Write(buf[:n]); err != nil {
					return
				}
				upBytes, downBytes := relayBidirectional(client, br, up)
				RecordTraffic(ModeBreak, target, groupChinaEdge.Name, "direct", ip, flightBytes+upBytes, int64(n)+downBytes)
				return
			}
			if rerr != nil {
				derr = rerr
			} else {
				derr = io.EOF
			}
			s.mark(target, ip, IPBlocked, 0, derr.Error())
		} else {
			derr = writeErr
			s.mark(target, ip, IPBlocked, 0, derr.Error())
		}
	}

	// Tier 3: Fall back to configured China/CN2 upstream if direct edge failed.
	if curUp := s.currentUpstream(); curUp != nil {
		s.relayTLSViaUpstream(curUp, client, br, records, flightBytes, target, port, groupChinaEdge)
		return
	}

	s.logOutcomeMode(ModeBreak, target, groupChinaEdge, "", time.Since(reqStart), false, fmt.Sprintf("%v", derr))
}
