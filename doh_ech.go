package edgeway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// EncryptedDNSProto identifies an encrypted DNS transport.
type EncryptedDNSProto string

const (
	ProtoDoH EncryptedDNSProto = "doh" // DNS-over-HTTPS (RFC 8484) over TCP/443 with TLS evasion
	ProtoDoQ EncryptedDNSProto = "doq" // DNS-over-QUIC (RFC 9250) over UDP/853
)

// EncryptedDNSEndpoint describes one numeric-IP DoH or DoQ upstream endpoint.
// IP must always be a numeric IP literal so encrypted DNS never leaks through
// the OS system resolver.
type EncryptedDNSEndpoint struct {
	Name  string
	Proto EncryptedDNSProto
	IP    string
	Port  int
	SNI   string
	Path  string // DoH request path, e.g. "/dns-query"
}

// DefaultEncryptedDNSEndpoints lists reachable public DoH and DoQ edge IPs.
// Multiple independent providers (Cloudflare, AdGuard, Google, Quad9, Mullvad)
// are included over both IPv4 and IPv6 so ISP-specific IP blocks automatically
// fail over to healthy endpoints.
var DefaultEncryptedDNSEndpoints = []EncryptedDNSEndpoint{
	// DoH (TCP/443 with CircumVolve TLS record-framing evasion)
	{Name: "cf-doh-1", Proto: ProtoDoH, IP: "1.1.1.1", Port: 443, SNI: "cloudflare-dns.com", Path: "/dns-query"},
	{Name: "cf-doh-2", Proto: ProtoDoH, IP: "1.0.0.1", Port: 443, SNI: "cloudflare-dns.com", Path: "/dns-query"},
	{Name: "cf-doh-edge1", Proto: ProtoDoH, IP: "162.159.36.1", Port: 443, SNI: "cloudflare-dns.com", Path: "/dns-query"},
	{Name: "cf-doh-edge2", Proto: ProtoDoH, IP: "162.159.46.1", Port: 443, SNI: "cloudflare-dns.com", Path: "/dns-query"},
	{Name: "adguard-doh-1", Proto: ProtoDoH, IP: "94.140.14.14", Port: 443, SNI: "dns.adguard-dns.com", Path: "/dns-query"},
	{Name: "google-doh-1", Proto: ProtoDoH, IP: "8.8.8.8", Port: 443, SNI: "dns.google", Path: "/dns-query"},
	{Name: "quad9-doh-1", Proto: ProtoDoH, IP: "9.9.9.9", Port: 443, SNI: "dns.quad9.net", Path: "/dns-query"},
	{Name: "cf-doh-v6", Proto: ProtoDoH, IP: "2606:4700:4700::1111", Port: 443, SNI: "cloudflare-dns.com", Path: "/dns-query"},
	{Name: "google-doh-v6", Proto: ProtoDoH, IP: "2001:4860:4860::8888", Port: 443, SNI: "dns.google", Path: "/dns-query"},
	{Name: "adguard-doh-v6", Proto: ProtoDoH, IP: "2a10:50c0::ad1:ff", Port: 443, SNI: "dns.adguard-dns.com", Path: "/dns-query"},

	// DoQ (UDP/853, RFC 9250, ALPN "doq")
	{Name: "adguard-doq-1", Proto: ProtoDoQ, IP: "94.140.14.14", Port: 853, SNI: "dns.adguard-dns.com"},
	{Name: "adguard-doq-2", Proto: ProtoDoQ, IP: "94.140.15.15", Port: 853, SNI: "dns.adguard-dns.com"},
	{Name: "mullvad-doq-1", Proto: ProtoDoQ, IP: "194.242.2.2", Port: 853, SNI: "dns.mullvad.net"},
	{Name: "adguard-doq-v6", Proto: ProtoDoQ, IP: "2a10:50c0::ad1:ff", Port: 853, SNI: "dns.adguard-dns.com"},
}

// HTTPSRecord represents a parsed DNS HTTPS (TYPE 65, RFC 9460) answer record.
type HTTPSRecord struct {
	Priority uint16
	Target   string
	ALPN     []string
	IPv4Hint []net.IP
	IPv6Hint []net.IP
	ECH      []byte // raw ECHConfigList (SvcParamKey 5)
	TTL      uint32
}

const (
	dnsTypeHTTPS       = 65
	svcParamKeyALPN    = 1
	svcParamKeyIPv4    = 4
	svcParamKeyECH     = 5
	svcParamKeyIPv6    = 6
	tlsExtECH          = 0xfe0d
	doqMaxMessageBytes = 65535
)

type endpointHealth struct {
	okAt     time.Time
	failAt   time.Time
	latency  time.Duration
	failures int
}

type echCacheEntry struct {
	records []HTTPSRecord
	ech     []byte
	exp     time.Time
}

// EncryptedDNSResolver manages DoH/DoQ endpoint health, concurrency racing,
// and an in-memory HTTPS/ECH record cache.
type EncryptedDNSResolver struct {
	mu                 sync.Mutex
	endpoints          []EncryptedDNSEndpoint
	health             map[string]endpointHealth
	echCache           map[string]echCacheEntry
	insecureSkipVerify bool // test-only hook for local httptest/quic servers
}

func newEncryptedDNSResolver(endpoints []EncryptedDNSEndpoint) *EncryptedDNSResolver {
	return &EncryptedDNSResolver{
		endpoints: append([]EncryptedDNSEndpoint(nil), endpoints...),
		health:    make(map[string]endpointHealth),
		echCache:  make(map[string]echCacheEntry),
	}
}

var defaultEncryptedDNS = newEncryptedDNSResolver(DefaultEncryptedDNSEndpoints)

// EncryptedDNSStats summarizes live DoH/DoQ reachability and cached ECH entries.
type EncryptedDNSStats struct {
	TotalEndpoints int
	HealthyDoH     int
	HealthyDoQ     int
	CachedECH      int
}

// DefaultEncryptedDNSStats returns health and ECH cache metrics for the Web UI.
func DefaultEncryptedDNSStats() EncryptedDNSStats {
	return defaultEncryptedDNS.Stats()
}

func (r *EncryptedDNSResolver) Stats() EncryptedDNSStats {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	st := EncryptedDNSStats{TotalEndpoints: len(r.endpoints)}
	for _, ep := range r.endpoints {
		h := r.health[ep.Name]
		if !h.okAt.IsZero() && (h.failAt.IsZero() || h.okAt.After(h.failAt)) {
			if ep.Proto == ProtoDoQ {
				st.HealthyDoQ++
			} else {
				st.HealthyDoH++
			}
		}
	}
	for _, e := range r.echCache {
		if now.Before(e.exp) && len(e.ech) > 0 {
			st.CachedECH++
		}
	}
	return st
}

// hasPublicDNSServer reports whether servers contains at least one global
// unicast non-private IP address. Offline/loopback tests pass loopback IPs
// (e.g. 127.0.0.1) or nil/empty slices, which prevents real network DoH/DoQ
// calls during unit tests.
func hasPublicDNSServer(servers []string) bool {
	for _, s := range servers {
		addr, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		if addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() {
			return true
		}
	}
	return false
}

// buildStandardDNSQuery constructs a standard RFC 1035 single-question DNS wire
// message suitable for DoH (RFC 8484) and DoQ (RFC 9250). Per RFC 8484 §4.1 and
// RFC 9250 §4.2.1, TXID is set to 0 on encrypted transports.
func buildStandardDNSQuery(domain string, qtype uint16) []byte {
	pkt := dnsHeader(0, 0x0100, 1, 0, 0, 0)
	pkt = append(pkt, encodeQName(domain, false)...)
	pkt = appendU16(pkt, qtype)
	pkt = appendU16(pkt, 1) // IN
	return pkt
}

// QueryDoH sends a single RFC 8484 DNS-over-HTTPS wire query to ep using
// direct numeric IP dialing and CircumVolve TLS record-framing evasion.
func QueryDoH(ctx context.Context, ep EncryptedDNSEndpoint, wireQuery []byte, timeout time.Duration, insecureSkipVerify bool) ([]byte, error) {
	if net.ParseIP(strings.TrimSpace(ep.IP)) == nil {
		return nil, fmt.Errorf("doh: refusing non-IP endpoint %q (prevents system DNS leak)", ep.IP)
	}
	port := ep.Port
	if port <= 0 {
		port = 443
	}
	path := ep.Path
	if path == "" {
		path = "/dns-query"
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	strategies := []TLSStrategy{TLSVer0304, TLSSNIFrag}
	if insecureSkipVerify {
		strategies = []TLSStrategy{TLSVer0304}
	}

	var lastErr error
	for _, strat := range strategies {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rawConn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(ep.IP, strconv.Itoa(port)))
		if err != nil {
			return nil, err
		}
		deadline := time.Now().Add(timeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = rawConn.SetDeadline(deadline)

		wire := &recordSplitConn{Conn: rawConn, host: ep.SNI, strat: strat}
		tc := tls.Client(wire, &tls.Config{
			ServerName:         ep.SNI,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecureSkipVerify,
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			lastErr = err
			continue
		}

		req := fmt.Sprintf(
			"POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
			path, ep.SNI, len(wireQuery),
		)
		if err := writeAll(tc, []byte(req)); err != nil {
			_ = tc.Close()
			lastErr = err
			continue
		}
		if err := writeAll(tc, wireQuery); err != nil {
			_ = tc.Close()
			lastErr = err
			continue
		}

		resp, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodPost})
		if err != nil {
			_ = tc.Close()
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, doqMaxMessageBytes))
		_ = resp.Body.Close()
		_ = tc.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("doh %s: HTTP %d", ep.Name, resp.StatusCode)
			continue
		}
		if len(body) < 12 {
			lastErr = fmt.Errorf("doh %s: short DNS response (%d bytes)", ep.Name, len(body))
			continue
		}
		return body, nil
	}
	if lastErr == nil {
		lastErr = errors.New("doh query failed")
	}
	return nil, lastErr
}

// QueryDoQ sends a single RFC 9250 DNS-over-QUIC wire query over UDP/853 to ep
// using direct numeric IP dialing (zero system DNS lookups).
func QueryDoQ(ctx context.Context, ep EncryptedDNSEndpoint, wireQuery []byte, timeout time.Duration, insecureSkipVerify bool) ([]byte, error) {
	ip := net.ParseIP(strings.TrimSpace(ep.IP))
	if ip == nil {
		return nil, fmt.Errorf("doq: refusing non-IP endpoint %q (prevents system DNS leak)", ep.IP)
	}
	if len(wireQuery) > doqMaxMessageBytes {
		return nil, errors.New("doq: query too large")
	}
	port := ep.Port
	if port <= 0 {
		port = 853
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	network := "udp4"
	if ip.To4() == nil {
		network = "udp6"
	}
	udpConn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	defer udpConn.Close()

	tr := &quic.Transport{Conn: udpConn}
	defer tr.Close()

	tlsCfg := &tls.Config{
		ServerName:         ep.SNI,
		NextProtos:         []string{"doq"},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: insecureSkipVerify,
	}
	quicCfg := &quic.Config{
		HandshakeIdleTimeout: timeout,
		MaxIdleTimeout:       timeout,
	}
	raddr := &net.UDPAddr{IP: ip, Port: port}
	conn, err := tr.Dial(qctx, raddr, tlsCfg, quicCfg)
	if err != nil {
		return nil, err
	}
	defer conn.CloseWithError(0, "")

	stream, err := conn.OpenStreamSync(qctx)
	if err != nil {
		return nil, err
	}
	if dl, ok := qctx.Deadline(); ok {
		_ = stream.SetDeadline(dl)
	}

	// RFC 9250 §4.2: all DNS messages on DoQ are prefixed with a 2-byte length.
	frame := make([]byte, 2+len(wireQuery))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(wireQuery)))
	copy(frame[2:], wireQuery)
	if _, err := stream.Write(frame); err != nil {
		return nil, err
	}
	_ = stream.Close()

	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > doqMaxMessageBytes {
		return nil, fmt.Errorf("doq %s: invalid response length %d", ep.Name, respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(stream, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (r *EncryptedDNSResolver) pickEndpoints(maxCount int) []EncryptedDNSEndpoint {
	now := time.Now()
	allowV6 := hasGlobalIPv6()

	r.mu.Lock()
	defer r.mu.Unlock()

	type scored struct {
		ep    EncryptedDNSEndpoint
		tier  int // 0 = healthy, 1 = untested, 2 = cooling down
		latMs int64
	}
	var cands []scored
	for _, ep := range r.endpoints {
		if !r.insecureSkipVerify && isIPv6String(ep.IP) && !allowV6 {
			continue
		}
		h := r.health[ep.Name]
		tier := 1
		lat := int64(1 << 30)
		if !h.okAt.IsZero() && (h.failAt.IsZero() || h.okAt.After(h.failAt)) {
			tier = 0
			lat = h.latency.Milliseconds()
		} else if !h.failAt.IsZero() {
			backoff := 2 * time.Minute
			if h.failures >= 3 {
				backoff = 5 * time.Minute
			}
			if now.Sub(h.failAt) < backoff {
				tier = 2
			}
		}
		cands = append(cands, scored{ep: ep, tier: tier, latMs: lat})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].tier != cands[j].tier {
			return cands[i].tier < cands[j].tier
		}
		return cands[i].latMs < cands[j].latMs
	})

	// Pick up to maxCount non-cooling endpoints; if all are cooling, retry the best 2.
	var out []EncryptedDNSEndpoint
	for _, c := range cands {
		if c.tier == 2 && len(out) > 0 {
			break
		}
		out = append(out, c.ep)
		if len(out) >= maxCount {
			break
		}
	}
	return out
}

func (r *EncryptedDNSResolver) markEndpoint(name string, ok bool, lat time.Duration) {
	now := time.Now()
	r.mu.Lock()
	h := r.health[name]
	if ok {
		h.okAt = now
		h.latency = lat
		h.failures = 0
	} else {
		h.failAt = now
		h.failures++
	}
	r.health[name] = h
	r.mu.Unlock()
}

// Exchange races up to 3 healthy/untested DoH & DoQ endpoints for a DNS wire
// query and returns the first valid DNS wire response.
func (r *EncryptedDNSResolver) Exchange(ctx context.Context, domain string, qtype uint16, timeout time.Duration) ([]byte, EncryptedDNSEndpoint, error) {
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}
	eps := r.pickEndpoints(3)
	if len(eps) == 0 {
		return nil, EncryptedDNSEndpoint{}, errors.New("no encrypted DNS endpoints configured")
	}
	query := buildStandardDNSQuery(domain, qtype)

	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type res struct {
		resp []byte
		ep   EncryptedDNSEndpoint
		err  error
	}
	ch := make(chan res, len(eps))
	for _, ep := range eps {
		go func(ep EncryptedDNSEndpoint) {
			start := time.Now()
			var (
				resp []byte
				err  error
			)
			switch ep.Proto {
			case ProtoDoQ:
				resp, err = QueryDoQ(qctx, ep, query, timeout, r.insecureSkipVerify)
			default:
				resp, err = QueryDoH(qctx, ep, query, timeout, r.insecureSkipVerify)
			}
			lat := time.Since(start)
			if err == nil && len(resp) >= 12 {
				r.markEndpoint(ep.Name, true, lat)
			} else if qctx.Err() == nil {
				r.markEndpoint(ep.Name, false, lat)
			}
			ch <- res{resp: resp, ep: ep, err: err}
		}(ep)
	}

	var lastErr error
	for i := 0; i < len(eps); i++ {
		select {
		case got := <-ch:
			if got.err == nil && len(got.resp) >= 12 {
				cancel()
				return got.resp, got.ep, nil
			}
			if got.err != nil {
				lastErr = got.err
			}
		case <-qctx.Done():
			return nil, EncryptedDNSEndpoint{}, qctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all encrypted DNS endpoints failed")
	}
	return nil, EncryptedDNSEndpoint{}, lastErr
}

// ResolveIPs resolves A (qtype=1) or AAAA (qtype=28) records via DoH/DoQ.
func (r *EncryptedDNSResolver) ResolveIPs(ctx context.Context, domain string, qtype uint16, timeout time.Duration) []string {
	resp, _, err := r.Exchange(ctx, domain, qtype, timeout)
	if err != nil {
		return nil
	}
	parsed, err := ParseDNSResponse(resp)
	if err != nil || parsed.RCode != 0 {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, ip := range parsed.IPs {
		if ip == nil {
			continue
		}
		if qtype == 1 {
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			s := v4.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		} else if qtype == 28 {
			if ip.To4() != nil || isBogusIPv6(ip) {
				continue
			}
			s := ip.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// LookupHTTPS resolves and caches RFC 9460 HTTPS (TYPE 65) records (including
// ECHConfigList and IP hints) via DoH/DoQ.
func (r *EncryptedDNSResolver) LookupHTTPS(ctx context.Context, domain string, timeout time.Duration) ([]HTTPSRecord, []byte) {
	norm := normalizeDomain(domain)
	if norm == "" {
		return nil, nil
	}
	now := time.Now()
	r.mu.Lock()
	if e, ok := r.echCache[norm]; ok && now.Before(e.exp) {
		recs := append([]HTTPSRecord(nil), e.records...)
		ech := append([]byte(nil), e.ech...)
		r.mu.Unlock()
		return recs, ech
	}
	r.mu.Unlock()

	resp, _, err := r.Exchange(ctx, norm, dnsTypeHTTPS, timeout)
	if err != nil {
		return nil, nil
	}
	recs, err := ParseHTTPSRecords(resp)
	if err != nil {
		return nil, nil
	}
	var bestECH []byte
	var minTTL uint32 = 300
	for _, rec := range recs {
		if len(rec.ECH) > 0 && len(bestECH) == 0 {
			bestECH = append([]byte(nil), rec.ECH...)
		}
		if rec.TTL > 0 && rec.TTL < minTTL {
			minTTL = rec.TTL
		}
	}
	ttl := time.Duration(minTTL) * time.Second
	if ttl < 60*time.Second {
		ttl = 60 * time.Second
	}
	if ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	r.mu.Lock()
	if len(r.echCache) > 2048 {
		r.echCache = make(map[string]echCacheEntry)
	}
	r.echCache[norm] = echCacheEntry{
		records: append([]HTTPSRecord(nil), recs...),
		ech:     append([]byte(nil), bestECH...),
		exp:     time.Now().Add(ttl),
	}
	r.mu.Unlock()
	return recs, bestECH
}

// LookupECHConfig returns a cached or freshly fetched ECHConfigList for domain
// via DoH/DoQ. Returns nil if the domain does not advertise ECH or DoH/DoQ is
// unreachable.
func LookupECHConfig(ctx context.Context, domain string, timeout time.Duration) []byte {
	_, ech := defaultEncryptedDNS.LookupHTTPS(ctx, domain, timeout)
	return ech
}

// ParseHTTPSRecords parses all HTTPS (TYPE 65, RFC 9460) RRs from a raw DNS
// wire response packet, extracting alpn, ipv4hint, ech (SvcParamKey 5), and
// ipv6hint parameters.
func ParseHTTPSRecords(pkt []byte) ([]HTTPSRecord, error) {
	if len(pkt) < 12 {
		return nil, errors.New("dns packet shorter than 12 bytes")
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		off, err = skipDNSName(pkt, off)
		if err != nil {
			return nil, err
		}
		if off+4 > len(pkt) {
			return nil, errors.New("truncated question")
		}
		off += 4
	}
	var out []HTTPSRecord
	for i := 0; i < an; i++ {
		var err error
		off, err = skipDNSName(pkt, off)
		if err != nil {
			return out, err
		}
		if off+10 > len(pkt) {
			return out, errors.New("truncated answer RR")
		}
		rtype := binary.BigEndian.Uint16(pkt[off : off+2])
		rclass := binary.BigEndian.Uint16(pkt[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(pkt[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pkt) {
			return out, errors.New("truncated rdata")
		}
		rdata := pkt[off : off+rdlen]
		off += rdlen
		if rtype != dnsTypeHTTPS || rclass != 1 {
			continue
		}
		rec, err := parseHTTPSRData(rdata, ttl)
		if err != nil {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

func parseHTTPSRData(rdata []byte, ttl uint32) (HTTPSRecord, error) {
	if len(rdata) < 3 {
		return HTTPSRecord{}, errors.New("short HTTPS rdata")
	}
	rec := HTTPSRecord{
		Priority: binary.BigEndian.Uint16(rdata[0:2]),
		TTL:      ttl,
	}
	target, off, err := readDNSName(rdata, 2)
	if err != nil {
		return HTTPSRecord{}, err
	}
	rec.Target = target
	// SvcPriority == 0 is AliasMode (no SvcParams needed for ECH).
	if rec.Priority == 0 {
		return rec, nil
	}
	for off+4 <= len(rdata) {
		key := binary.BigEndian.Uint16(rdata[off : off+2])
		vlen := int(binary.BigEndian.Uint16(rdata[off+2 : off+4]))
		off += 4
		if off+vlen > len(rdata) {
			break
		}
		val := rdata[off : off+vlen]
		off += vlen
		switch key {
		case svcParamKeyALPN:
			p := 0
			for p < len(val) {
				l := int(val[p])
				p++
				if l == 0 || p+l > len(val) {
					break
				}
				rec.ALPN = append(rec.ALPN, string(val[p:p+l]))
				p += l
			}
		case svcParamKeyIPv4:
			for p := 0; p+4 <= len(val); p += 4 {
				ip := make(net.IP, 4)
				copy(ip, val[p:p+4])
				rec.IPv4Hint = append(rec.IPv4Hint, ip)
			}
		case svcParamKeyECH:
			// Validate ECHConfigList 2-byte length prefix (RFC 9460 §9).
			if len(val) >= 4 && int(binary.BigEndian.Uint16(val[0:2])) == len(val)-2 {
				rec.ECH = append([]byte(nil), val...)
			}
		case svcParamKeyIPv6:
			for p := 0; p+16 <= len(val); p += 16 {
				ip := make(net.IP, 16)
				copy(ip, val[p:p+16])
				if !isBogusIPv6(ip) {
					rec.IPv6Hint = append(rec.IPv6Hint, ip)
				}
			}
		}
	}
	return rec, nil
}

// BuildSanitizedHTTPSResponse synthesizes a DNS wire HTTPS (TYPE 65) response
// containing ONLY records with a valid ECHConfigList, while stripping HTTP/3
// ("h3" / "h3-*") ALPN tokens so mobile browsers use TCP/TLS + ECH instead of
// stalling on blocked UDP/443 QUIC.
func BuildSanitizedHTTPSResponse(query []byte, q dnsQuestion, recs []HTTPSRecord) []byte {
	var echRecs []HTTPSRecord
	for _, r := range recs {
		if r.Priority > 0 && len(r.ECH) > 0 {
			echRecs = append(echRecs, r)
		}
	}
	if len(echRecs) == 0 {
		return buildDNSResponse(query, q, nil)
	}

	flags := uint16(0x8080) // QR=1, RA=1, NOERROR
	if q.RDFlag {
		flags |= 0x0100
	}
	resp := make([]byte, 0, q.EndOff+len(echRecs)*128)
	resp = append(resp, dnsHeader(q.TxID, flags, 1, uint16(len(echRecs)), 0, 0)...)
	resp = append(resp, query[12:q.EndOff]...)

	for _, r := range echRecs {
		rdata := encodeSanitizedHTTPSRData(r)
		resp = append(resp, 0xC0, 0x0C) // pointer to QNAME at offset 12
		resp = appendU16(resp, dnsTypeHTTPS)
		resp = appendU16(resp, q.QClass)
		ttl := r.TTL
		if ttl == 0 || ttl > 300 {
			ttl = 60
		}
		var ttlBuf [4]byte
		binary.BigEndian.PutUint32(ttlBuf[:], ttl)
		resp = append(resp, ttlBuf[:]...)
		resp = appendU16(resp, uint16(len(rdata)))
		resp = append(resp, rdata...)
	}
	return resp
}

func encodeSanitizedHTTPSRData(r HTTPSRecord) []byte {
	var buf bytes.Buffer
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], r.Priority)
	buf.Write(u16[:])
	// Root label (0x00) means TargetName == owner name (RFC 9460 §2.5.2).
	if r.Target == "" || r.Target == "." {
		buf.WriteByte(0)
	} else {
		buf.Write(encodeQName(r.Target, false))
	}

	// SvcParams MUST be in strictly increasing SvcParamKey order (RFC 9460 §2.2).
	// Key 1: alpn (strip h3 / h3-* so browsers stay on TCP/TLS + ECH).
	var tcpALPN []string
	for _, proto := range r.ALPN {
		lp := strings.ToLower(proto)
		if lp == "h3" || strings.HasPrefix(lp, "h3-") {
			continue
		}
		if len(proto) > 0 && len(proto) <= 255 {
			tcpALPN = append(tcpALPN, proto)
		}
	}
	if len(tcpALPN) == 0 {
		tcpALPN = []string{"h2", "http/1.1"}
	}
	var alpnVal bytes.Buffer
	for _, proto := range tcpALPN {
		alpnVal.WriteByte(byte(len(proto)))
		alpnVal.WriteString(proto)
	}
	writeSvcParam(&buf, svcParamKeyALPN, alpnVal.Bytes())

	// Key 4: ipv4hint
	if len(r.IPv4Hint) > 0 {
		var v4Val bytes.Buffer
		for _, ip := range r.IPv4Hint {
			if v4 := ip.To4(); v4 != nil {
				v4Val.Write(v4)
			}
		}
		if v4Val.Len() > 0 {
			writeSvcParam(&buf, svcParamKeyIPv4, v4Val.Bytes())
		}
	}

	// Key 5: ech (ECHConfigList)
	writeSvcParam(&buf, svcParamKeyECH, r.ECH)

	// Key 6: ipv6hint (only when local network has global IPv6)
	if len(r.IPv6Hint) > 0 && hasGlobalIPv6() {
		var v6Val bytes.Buffer
		for _, ip := range r.IPv6Hint {
			if ip.To4() == nil && !isBogusIPv6(ip) {
				v6Val.Write(ip.To16())
			}
		}
		if v6Val.Len() > 0 {
			writeSvcParam(&buf, svcParamKeyIPv6, v6Val.Bytes())
		}
	}
	return buf.Bytes()
}

func writeSvcParam(buf *bytes.Buffer, key uint16, val []byte) {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], key)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
	buf.Write(hdr[:])
	buf.Write(val)
}

// clientHelloHasECH reports whether a TLS ClientHello handshake message carries
// the Encrypted Client Hello extension (0xfe0d).
func clientHelloHasECH(hs []byte) bool {
	if len(hs) < 4 || hs[0] != 0x01 {
		return false
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	end := 4 + msgLen
	if end > len(hs) {
		return false
	}
	b := hs[4:end]
	p := 0
	need := func(n int) bool { return p+n <= len(b) }
	if !need(2 + 32 + 1) {
		return false
	}
	p += 2 + 32
	sidLen := int(b[p])
	p++
	if !need(sidLen + 2) {
		return false
	}
	p += sidLen
	csLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	if !need(csLen + 1) {
		return false
	}
	p += csLen
	compLen := int(b[p])
	p++
	if !need(compLen + 2) {
		return false
	}
	p += compLen
	extLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	extEnd := p + extLen
	if extEnd > len(b) {
		extEnd = len(b)
	}
	for p+4 <= extEnd {
		typ := binary.BigEndian.Uint16(b[p : p+2])
		l := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
		p += 4
		if p+l > extEnd {
			return false
		}
		if typ == tlsExtECH {
			return true
		}
		p += l
	}
	return false
}
