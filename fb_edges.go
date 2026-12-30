package aaw

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// fbDNSHosts are Meta/Facebook web and regional PoP hostnames queried via DNS
// evasion to discover live Facebook edge candidates.
var fbDNSHosts = []string{
	"www.facebook.com",
	"facebook.com",
	"m.facebook.com",
	"graph.facebook.com",
	"star-mini.c10r.facebook.com",
	"star.c10r.facebook.com",
	"edge-star-mini-shv-01-sin6.facebook.com",
	"edge-star-mini-shv-01-hkg4.facebook.com",
	"edge-star-mini-shv-01-nrt1.facebook.com",
	"edge-star-mini-shv-01-tpe1.facebook.com",
	"edge-star-mini-shv-01-icn1.facebook.com",
	"edge-star-mini-shv-01-sjc3.facebook.com",
	"edge-star-mini-shv-01-lax3.facebook.com",
	"edge-star-mini-shv-01-sea1.facebook.com",
	"edge-star-mini-shv-01-fra5.facebook.com",
	"static.xx.fbcdn.net",
}

// metaIPv4CIDRs are well-known Meta (AS32934) IPv4 edge PoP blocks.
var metaIPv4CIDRs = []string{
	// APAC (Singapore, Hong Kong, Tokyo, Taipei, Seoul, Sydney)
	"157.240.0.0/19",
	"157.240.192.0/19",
	"157.240.224.0/19",
	"31.13.64.0/19",
	"31.13.96.0/20",
	"163.70.128.0/19",
	// US / EU / Global PoPs
	"31.13.24.0/21",
	"129.134.30.0/23",
	"179.60.192.0/22",
	"185.60.216.0/22",
}

// metaIPv4HostOffsets are the standard host offsets where Meta places
// star-mini / www.facebook.com VIPs inside /24 PoP subnets.
var metaIPv4HostOffsets = []byte{35, 1, 15, 18, 19, 20, 36, 60}

// fbProbeStrategies lists the TLS record-framing strategies tested against
// TCP:443 reachable Meta edge IPs ("" = plain TLS baseline).
var fbProbeStrategies = []TLSStrategy{
	TLSVer0304Sub,
	TLSVer0304SNI,
	TLSSNIFrag,
	TLSSNIPreExt,
	TLSSNIFrag3,
	TLSSNIMicro,
	TLSVer0304,
	"",
}

// FBEdgeOptions configures Facebook/Meta edge IP discovery.
type FBEdgeOptions struct {
	SNI                string
	Port               int // defaults to 443
	DNSServers         []string
	UseDNS             bool
	ScanCIDRs          bool
	ExtraCIDRs         []string
	ExtraIPs           []string
	AllHostsInCIDRs    bool
	IncludeV4          bool
	IncludeV6          bool
	CheckLocalIPv6     bool // when true, skip IPv6 scan if host lacks global IPv6
	Concurrency        int
	TCPTimeout         time.Duration
	TLSTimeout         time.Duration
	DNSTimeout         time.Duration
	MaxFound           int
	InsecureSkipVerify bool      // for unit tests using self-signed certs
	LogWriter          io.Writer // optional progress log sink
}

// DefaultFBEdgeOptions returns fast, practical defaults suitable for the
// interactive Web UI and Android button.
func DefaultFBEdgeOptions() FBEdgeOptions {
	return FBEdgeOptions{
		SNI:            "www.facebook.com",
		Port:           443,
		DNSServers:     DefaultDNSServers,
		UseDNS:         true,
		ScanCIDRs:      true,
		IncludeV4:      true,
		IncludeV6:      true,
		CheckLocalIPv6: true,
		Concurrency:    64,
		TCPTimeout:     1200 * time.Millisecond,
		TLSTimeout:     2500 * time.Millisecond,
		DNSTimeout:     1000 * time.Millisecond,
		MaxFound:       15,
	}
}

// FBEdgeResult describes a verified working Facebook edge IP.
type FBEdgeResult struct {
	IP         string        `json:"ip"`
	Family     string        `json:"family"`
	Source     string        `json:"source"`
	Strategy   string        `json:"strategy"`
	HTTPStatus string        `json:"http_status"`
	CertCN     string        `json:"cert_cn"`
	TLSVersion string        `json:"tls_version"`
	LatencyMS  float64       `json:"latency_ms"`
	Latency    time.Duration `json:"-"`
}

// FBEdgeReport summarizes a Facebook edge IP discovery run.
type FBEdgeReport struct {
	SNI          string         `json:"sni"`
	HasIPv6      bool           `json:"has_ipv6"`
	Candidates   int            `json:"candidates"`
	TCPReachable int            `json:"tcp_reachable"`
	Edges        []FBEdgeResult `json:"edges"`
	Elapsed      time.Duration  `json:"-"`
	ElapsedMS    float64        `json:"elapsed_ms"`
}

// Summary formats a concise human-readable multi-line report suitable for UI
// flash messages and logs.
func (r FBEdgeReport) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Edge IP update (%s): %d verified / %d TCP:443 / %d candidates in %s (IPv6=%v)",
		r.SNI, len(r.Edges), r.TCPReachable, r.Candidates, formatLogDuration(r.Elapsed), r.HasIPv6)
	for _, e := range r.Edges {
		fmt.Fprintf(&b, "\n  %s [%s] %s %s %.0fms (%s)",
			e.IP, e.Family, e.Strategy, e.HTTPStatus, e.LatencyMS, e.Source)
	}
	return b.String()
}

// ShortSummary formats a single-line status suitable for Android Toasts.
func (r FBEdgeReport) ShortSummary() string {
	if len(r.Edges) == 0 {
		return fmt.Sprintf("0 edge IPs found (%d/%d TCP:443, %s)",
			r.TCPReachable, r.Candidates, formatLogDuration(r.Elapsed))
	}
	best := r.Edges[0]
	return fmt.Sprintf("Updated %d edge IP(s) · fastest %s (%.0fms, %s)",
		len(r.Edges), best.IP, best.LatencyMS, best.Strategy)
}

type fbCandidate struct {
	ip     string
	family string
	source string
}

// FindFacebookEdges discovers and verifies reachable Facebook/Meta edge IPs
// directly over the local network interface (bypassing any proxy).
func FindFacebookEdges(ctx context.Context, opts FBEdgeOptions) FBEdgeReport {
	start := time.Now()
	if opts.SNI == "" {
		opts.SNI = "www.facebook.com"
	}
	if opts.Port <= 0 {
		opts.Port = 443
	}
	if opts.Concurrency < 1 {
		opts.Concurrency = 32
	}
	if opts.TCPTimeout <= 0 {
		opts.TCPTimeout = 1200 * time.Millisecond
	}
	if opts.TLSTimeout <= 0 {
		opts.TLSTimeout = 2500 * time.Millisecond
	}
	if opts.DNSTimeout <= 0 {
		opts.DNSTimeout = 1000 * time.Millisecond
	}
	if len(opts.DNSServers) == 0 {
		opts.DNSServers = DefaultDNSServers
	}

	localV6 := hasGlobalIPv6()
	useV6 := opts.IncludeV6 && (!opts.CheckLocalIPv6 || localV6)
	useV4 := opts.IncludeV4

	logf := func(format string, args ...any) {
		if opts.LogWriter != nil {
			_, _ = fmt.Fprintf(opts.LogWriter, "fb-edges: "+format+"\n", args...)
		}
	}

	cands := collectFBCandidates(ctx, opts, useV4, useV6)
	logf("start scan for %s: %d candidates (v4=%v, v6=%v, localIPv6=%v)", opts.SNI, len(cands), useV4, useV6, localV6)

	reachable := filterFBTCPReachable(ctx, cands, opts.Port, opts.Concurrency, opts.TCPTimeout)
	logf("stage 1 TCP:%d reachable: %d / %d", opts.Port, len(reachable), len(cands))

	edges := verifyFBEdges(ctx, reachable, opts)
	sort.Slice(edges, func(i, j int) bool {
		return edges[i].Latency < edges[j].Latency
	})

	elapsed := time.Since(start)
	rep := FBEdgeReport{
		SNI:          opts.SNI,
		HasIPv6:      localV6,
		Candidates:   len(cands),
		TCPReachable: len(reachable),
		Edges:        edges,
		Elapsed:      elapsed,
		ElapsedMS:    float64(elapsed.Microseconds()) / 1000.0,
	}
	logf("%s", rep.Summary())
	return rep
}

// SeedFacebookEdgesIntoCache stores verified Facebook edge IPs into IPCache so
// antiwall can immediately try them for Facebook domains.
func SeedFacebookEdgesIntoCache(cache *IPCache, edges []FBEdgeResult) int {
	if cache == nil || len(edges) == 0 {
		return 0
	}
	ips := make([]string, 0, len(edges))
	for _, e := range edges {
		ips = append(ips, e.IP)
	}
	now := time.Now()
	targets := []string{
		"www.facebook.com",
		"facebook.com",
		"m.facebook.com",
		"web.facebook.com",
		"mbasic.facebook.com",
		"graph.facebook.com",
		"b-graph.facebook.com",
		"api.facebook.com",
		"b-api.facebook.com",
		"edge-chat.facebook.com",
	}
	for _, host := range targets {
		cache.SetResolved(host, ips, now)
		for _, e := range edges {
			cache.Mark(host, e.IP, IPReachable, e.Latency, "", now)
		}
	}
	_ = cache.Save()
	return len(ips)
}

func collectFBCandidates(ctx context.Context, opts FBEdgeOptions, useV4, useV6 bool) []fbCandidate {
	seen := make(map[string]struct{})
	var out []fbCandidate
	allowLoopback := opts.InsecureSkipVerify

	add := func(ipStr, source string) {
		addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
		if err != nil {
			return
		}
		if !allowLoopback && (!addr.IsGlobalUnicast() || addr.IsPrivate()) {
			return
		}
		if addr.Is4() && !useV4 {
			return
		}
		if addr.Is6() && !useV6 {
			return
		}
		norm := addr.String()
		if _, dup := seen[norm]; dup {
			return
		}
		seen[norm] = struct{}{}
		fam := "v4"
		if addr.Is6() {
			fam = "v6"
		}
		out = append(out, fbCandidate{ip: norm, family: fam, source: source})
	}

	for _, ip := range opts.ExtraIPs {
		add(ip, "extra")
	}

	if opts.UseDNS && len(opts.DNSServers) > 0 && ctx.Err() == nil {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for _, host := range fbDNSHosts {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(h string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				if ctx.Err() != nil {
					return
				}
				var v4s, v6s []string
				if useV4 {
					v4s = ResolveCandidates(h, opts.DNSServers, opts.DNSTimeout)
				}
				if useV6 {
					v6s = ResolveCandidatesAAAA(h, opts.DNSServers, opts.DNSTimeout)
				}
				mu.Lock()
				for _, ip := range v4s {
					add(ip, "dns:"+h)
				}
				for _, ip := range v6s {
					add(ip, "dns6:"+h)
				}
				mu.Unlock()
			}(host)
		}
		wg.Wait()
	}

	for _, raw := range opts.ExtraCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		expandMetaCIDR(raw, opts.AllHostsInCIDRs, metaIPv4HostOffsets, func(ip string) {
			add(ip, "cidr:"+raw)
		})
	}

	if opts.ScanCIDRs {
		if useV4 {
			// When running interactively (not AllHostsInCIDRs), probe primary
			// Meta web VIPs (.35, .18, .20) across all PoPs to keep scan fast.
			offsets := []byte{35, 18, 20}
			if opts.AllHostsInCIDRs {
				offsets = metaIPv4HostOffsets
			}
			for _, cidr := range metaIPv4CIDRs {
				expandMetaCIDR(cidr, opts.AllHostsInCIDRs, offsets, func(ip string) {
					add(ip, "meta-pop")
				})
			}
		}
		if useV6 {
			for pop := 0x00; pop <= 0x7f; pop++ {
				add(fmt.Sprintf("2a03:2880:f1%02x:83:face:b00c:0:25de", pop), "meta-v6-pop")
				add(fmt.Sprintf("2a03:2880:f1%02x:183:face:b00c:0:25de", pop), "meta-v6-pop")
				add(fmt.Sprintf("2a03:2880:f0%02x:1:face:b00c:0:2", pop), "meta-v6-pop")
			}
		}
	}

	return out
}

func expandMetaCIDR(raw string, allHosts bool, offsets []byte, emit func(ip string)) {
	pfx, err := netip.ParsePrefix(raw)
	if err != nil {
		return
	}
	pfx = pfx.Masked()
	if !pfx.Addr().Is4() {
		emit(pfx.Addr().String())
		return
	}
	b := pfx.Addr().As4()
	base := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	bits := pfx.Bits()
	if bits > 32 {
		return
	}
	hostCount := uint32(1) << (32 - bits)
	if allHosts && bits >= 22 {
		for i := uint32(1); i+1 < hostCount; i++ {
			v := base + i
			emit(fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v)))
		}
		return
	}
	for subnet := uint32(0); subnet < hostCount; subnet += 256 {
		s := base + subnet
		for _, off := range offsets {
			v := s + uint32(off)
			if v >= base && v < base+hostCount {
				emit(fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v)))
			}
		}
	}
}

func filterFBTCPReachable(ctx context.Context, cands []fbCandidate, port, concurrency int, timeout time.Duration) []fbCandidate {
	if len(cands) == 0 {
		return nil
	}
	portStr := fmt.Sprint(port)
	var (
		mu  sync.Mutex
		out []fbCandidate
		wg  sync.WaitGroup
	)
	jobs := make(chan fbCandidate, concurrency*2)
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := &net.Dialer{Timeout: timeout}
			for c := range jobs {
				if ctx.Err() != nil {
					return
				}
				conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(c.ip, portStr))
				if err != nil {
					continue
				}
				_ = conn.Close()
				mu.Lock()
				out = append(out, c)
				mu.Unlock()
			}
		}()
	}
	for _, c := range cands {
		if ctx.Err() != nil {
			break
		}
		jobs <- c
	}
	close(jobs)
	wg.Wait()
	return out
}

func verifyFBEdges(parent context.Context, cands []fbCandidate, opts FBEdgeOptions) []FBEdgeResult {
	if len(cands) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	var (
		mu    sync.Mutex
		out   []FBEdgeResult
		found atomic.Int32
		wg    sync.WaitGroup
	)
	jobs := make(chan fbCandidate, opts.Concurrency)
	for i := 0; i < opts.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				if ctx.Err() != nil {
					return
				}
				res, ok := probeFBEdge(ctx, c, opts)
				if !ok {
					continue
				}
				mu.Lock()
				out = append(out, res)
				mu.Unlock()
				if opts.MaxFound > 0 && int(found.Add(1)) >= opts.MaxFound {
					cancel()
				}
			}
		}()
	}
	for _, c := range cands {
		if ctx.Err() != nil {
			break
		}
		jobs <- c
	}
	close(jobs)
	wg.Wait()
	return out
}

func probeFBEdge(ctx context.Context, c fbCandidate, opts FBEdgeOptions) (FBEdgeResult, bool) {
	portStr := fmt.Sprint(opts.Port)
	for _, strat := range fbProbeStrategies {
		if ctx.Err() != nil {
			return FBEdgeResult{}, false
		}
		start := time.Now()
		rawConn, err := (&net.Dialer{Timeout: opts.TLSTimeout}).DialContext(ctx, "tcp", net.JoinHostPort(c.ip, portStr))
		if err != nil {
			return FBEdgeResult{}, false
		}
		_ = rawConn.SetDeadline(time.Now().Add(opts.TLSTimeout))

		var wire net.Conn = rawConn
		stratLabel := string(strat)
		if strat != "" {
			wire = &recordSplitConn{Conn: rawConn, host: opts.SNI, strat: strat}
		} else {
			stratLabel = "plain"
		}

		tc := tls.Client(wire, &tls.Config{
			ServerName:         opts.SNI,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: opts.InsecureSkipVerify,
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			continue
		}

		st := tc.ConnectionState()
		cn := ""
		if len(st.PeerCertificates) > 0 {
			cn = st.PeerCertificates[0].Subject.CommonName
			if !opts.InsecureSkipVerify && st.PeerCertificates[0].VerifyHostname(opts.SNI) != nil {
				_ = tc.Close()
				continue
			}
		} else if !opts.InsecureSkipVerify {
			_ = tc.Close()
			continue
		}

		req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", opts.SNI)
		if _, err := tc.Write([]byte(req)); err != nil {
			_ = tc.Close()
			continue
		}
		resp, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodHead})
		_ = tc.Close()
		if err != nil {
			continue
		}
		_ = resp.Body.Close()

		lat := time.Since(start)
		return FBEdgeResult{
			IP:         c.ip,
			Family:     c.family,
			Source:     c.source,
			Strategy:   stratLabel,
			HTTPStatus: resp.Status,
			CertCN:     cn,
			TLSVersion: fbTLSVersionName(st.Version),
			LatencyMS:  float64(lat.Microseconds()) / 1000.0,
			Latency:    lat,
		}, true
	}
	return FBEdgeResult{}, false
}

func fbTLSVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
