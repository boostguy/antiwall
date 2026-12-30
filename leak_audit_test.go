package edgeway

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func buildTestClientHelloRecord(sniHost string) []byte {
	sniEntry := append([]byte{0x00, 0x00, byte(len(sniHost))}, []byte(sniHost)...)
	sniList := append([]byte{0x00, byte(len(sniEntry))}, sniEntry...)
	sniExt := append([]byte{0x00, 0x00, 0x00, byte(len(sniList))}, sniList...)
	extLen := []byte{0x00, byte(len(sniExt))}

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})             // legacy_version
	body.Write(make([]byte, 32))               // random
	body.WriteByte(0x00)                       // session_id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher_suites
	body.Write([]byte{0x01, 0x00})             // compression_methods
	body.Write(extLen)
	body.Write(sniExt)

	hs := make([]byte, 4+body.Len())
	hs[0] = 0x01
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	copy(hs[4:], body.Bytes())

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	binary.BigEndian.PutUint16(rec[1:3], 0x0301)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

// TestAuditNoPolicyIncludesTLSNone ensures no relay policy ever permits plain
// un-evaded TLS (TLSNone) or non-transparent strategies that corrupt the client
// handshake transcript.
func TestAuditNoPolicyIncludesTLSNone(t *testing.T) {
	policies := []relayPolicy{
		policyX,
		policyGoogle,
		policyGoogleVideo,
		policyYouTube,
		policyForeign,
		relayPolicyFor("x.com"),
		relayPolicyFor("www.google.com"),
		relayPolicyFor("www.youtube.com"),
		relayPolicyFor("rr5---sn-oji3bc-5j.googlevideo.com"),
		relayPolicyFor("unknown-foreign.example"),
	}
	for _, pol := range policies {
		if len(pol.Strategies) == 0 {
			t.Fatalf("policy %q has no strategies", pol.Name)
		}
		for _, st := range pol.Strategies {
			switch st {
			case "", TLSStrategy("none"), TLSStrategy("sni-hide"), TLSStrategy("sni-dot"):
				t.Errorf("policy %q contains forbidden relay strategy %q", pol.Name, st)
			}
		}
	}
}

// TestAuditRaceTLSNeverEmitsPlainClientHello verifies that:
//  1. Passing an un-evaded "none" strategy to raceTLS refuses to send any connection.
//  2. Every relay policy strategy either rewrites the outer TLS record version
//     to 0x0304 OR fragments the ClientHello so the SNI never appears intact in
//     a single standard 0x0301/0x0303 TLS record.
func TestAuditRaceTLSNeverEmitsPlainClientHello(t *testing.T) {
	const sniHost = "secret-blocked.example"
	rec := buildTestClientHelloRecord(sniHost)

	// 1. Un-evaded "none" strategy must be rejected and never dial the target.
	var dialed atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	s := NewSOCKSServer(SOCKSConfig{DialTimeout: time.Second, TLSRaceTimeout: time.Second, Quiet: true})
	if conn, _, _, err := s.raceTLS(sniHost, []string{"127.0.0.1"}, port, [][]byte{rec}, sniHost, "test", []TLSStrategy{TLSStrategy("none")}); err == nil {
		_ = conn.Close()
		t.Fatalf("raceTLS succeeded with none; must reject un-evaded TLS")
	}
	if dialed.Load() != 0 {
		t.Fatalf("raceTLS with none dialed %d times, want 0", dialed.Load())
	}

	// 2. Every strategy in every policy must evade GFW plain-SNI matching on the wire.
	seen := make(map[TLSStrategy]bool)
	for _, pol := range []relayPolicy{policyX, policyGoogle, policyGoogleVideo, policyYouTube, policyForeign} {
		for _, st := range pol.Strategies {
			if seen[st] {
				continue
			}
			seen[st] = true
			var wire bytes.Buffer
			sc := &recordSplitConn{Conn: nopConn{Writer: &wire}, host: sniHost, strat: st}
			if _, err := sc.Write(rec); err != nil {
				t.Fatalf("strategy %s write: %v", st, err)
			}
			raw := wire.Bytes()
			// Inspect each emitted TLS record.
			off := 0
			recCount := 0
			for off < len(raw) {
				if off+5 > len(raw) {
					t.Fatalf("strategy %s truncated record header", st)
				}
				ver := binary.BigEndian.Uint16(raw[off+1 : off+3])
				n := int(binary.BigEndian.Uint16(raw[off+3 : off+5]))
				if off+5+n > len(raw) {
					t.Fatalf("strategy %s truncated record body", st)
				}
				payload := raw[off+5 : off+5+n]
				off += 5 + n
				recCount++
				// A standard 0x0301/0x0303 single-record ClientHello containing the full SNI is a GFW leak.
				if ver != 0x0304 && bytes.Contains(payload, []byte(sniHost)) && st != TLSSNIPreExt {
					t.Errorf("strategy %s leaked full SNI %q in standard ver=0x%04x record", st, sniHost, ver)
				}
			}
			// Non-ver0304 strategies must split into >= 2 records so the
			// ClientHello handshake header or extensions are fragmented.
			if st != TLSVer0304 && recCount < 2 {
				t.Errorf("strategy %s emitted only %d TLS record(s), want >= 2", st, recCount)
			}
		}
	}
}

// TestAuditNoSystemDNSForForeignTargets ensures Tier-2 break resolution and
// direct helpers never fall back to the OS system DNS resolver.
func TestAuditNoSystemDNSForForeignTargets(t *testing.T) {
	s := NewSOCKSServer(SOCKSConfig{
		DialTimeout: 500 * time.Millisecond,
		Quiet:       true,
	})

	// "example.com" is not in bypass and DNSServers is empty: must fail closed
	// rather than calling net.LookupHost("example.com").
	if ips := s.resolveBreakCandidates("example.com", 443, false); len(ips) != 0 {
		t.Fatalf("resolveBreakCandidates leaked system DNS: got %v, want empty", ips)
	}
	if conn, err := s.dialBreakDirect("example.com", 80, false); err == nil {
		_ = conn.Close()
		t.Fatalf("dialBreakDirect succeeded without evasion DNS (system DNS leak)")
	}
	// dialIPs must refuse hostnames (even "localhost") so it can never trigger OS DNS.
	if conn, err := s.dialIPs("blocked.example", []string{"localhost"}, 80); err == nil {
		_ = conn.Close()
		t.Fatalf("dialIPs dialed hostname localhost; must only accept numeric IPs")
	}
	// QueryDNSCollect must refuse non-IP DNS server names.
	if _, err := QueryDNSCollect("dns.google", "x.com", DNSSingleFwdPtr, time.Second); err == nil || !strings.Contains(err.Error(), "non-IP") {
		t.Fatalf("QueryDNSCollect(dns.google) err = %v, want non-IP refusal", err)
	}
}

// TestAuditHTTPForwardSplitsForeignHostHeader verifies that plain-HTTP requests
// for ANY non-bypass foreign domain (even one NOT in FocusDomains) always split
// the Host header across TCP segments so the GFW never sees it in one packet,
// and strip Proxy-* headers.
func TestAuditHTTPForwardSplitsForeignHostHeader(t *testing.T) {
	const foreignHost = "unlisted-foreign-site.example"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var (
		mu     sync.Mutex
		chunks [][]byte
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		var full bytes.Buffer
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				cp := append([]byte(nil), buf[:n]...)
				mu.Lock()
				chunks = append(chunks, cp)
				mu.Unlock()
				full.Write(cp)
				if bytes.Contains(full.Bytes(), []byte("\r\n\r\n")) {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()

	// Pre-seed ResolverCache with fresh reachable IP 127.0.0.1 for foreignHost
	// so no external DNS is needed while foreignHost stays non-bypass and non-focus.
	rc, err := OpenResolverCache(CacheConfig{
		CacheFile: filepath.Join(t.TempDir(), "ipcache.json"),
		TTL:       10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rc.Cache().SetResolved(foreignHost, []string{"127.0.0.1"}, now)
	rc.Cache().Mark(foreignHost, "127.0.0.1", IPReachable, 5*time.Millisecond, "", now)

	proxyAddr := startRelayServer(t, SOCKSConfig{
		Resolver:    rc,
		DialTimeout: 2 * time.Second,
		CacheTTL:    10 * time.Minute,
	})

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	fmt.Fprintf(c, "GET http://%s:%d/test HTTP/1.1\r\nHost: %s:%d\r\nProxy-Authorization: Basic secret\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n",
		foreignHost, port, foreignHost, port)

	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(chunks) < 2 {
		t.Fatalf("foreign HTTP request arrived in %d chunk(s), want >= 2 (Host must be split)", len(chunks))
	}
	if bytes.Contains(chunks[0], []byte(foreignHost)) {
		t.Errorf("first TCP chunk leaked full foreign Host %q: %q", foreignHost, chunks[0])
	}
	joined := bytes.Join(chunks, nil)
	if bytes.Contains(joined, []byte("Proxy-Authorization")) || bytes.Contains(joined, []byte("Proxy-Connection")) {
		t.Errorf("Proxy-* headers leaked to origin: %q", joined)
	}
}

// TestAuditRelayTLSTimeoutFailsClosedWithoutDirectLeak ensures that if a client
// opens a CONNECT tunnel on a TLS port to a non-bypass domain and does not send
// a ClientHello before HelloTimeout (e.g. browser preconnect), the relay NEVER
// falls through to an un-evaded direct connection that would leak a delayed SNI.
func TestAuditRelayTLSTimeoutFailsClosedWithoutDirectLeak(t *testing.T) {
	const blockedHost = "delayed-sni.example"

	trapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer trapLn.Close()
	var trapHits atomic.Int32
	go func() {
		for {
			c, err := trapLn.Accept()
			if err != nil {
				return
			}
			trapHits.Add(1)
			_ = c.Close()
		}
	}()

	rc, err := OpenResolverCache(CacheConfig{
		CacheFile: filepath.Join(t.TempDir(), "ipcache.json"),
		TTL:       10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rc.Cache().SetResolved(blockedHost, []string{"127.0.0.1"}, now)
	rc.Cache().Mark(blockedHost, "127.0.0.1", IPReachable, 5*time.Millisecond, "", now)

	proxyAddr := startRelayServer(t, SOCKSConfig{
		Resolver:     rc,
		FocusDomains: []string{blockedHost},
		HelloTimeout: 100 * time.Millisecond,
		DialTimeout:  500 * time.Millisecond,
	})

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	fmt.Fprintf(c, "CONNECT %s:8443 HTTP/1.1\r\nHost: %s:8443\r\n\r\n", blockedHost, blockedHost)
	br := bufio.NewReader(c)
	if stLine := readConnectReply(t, br); !strings.Contains(stLine, "200") {
		t.Fatalf("CONNECT status = %q", stLine)
	}

	// Sleep past HelloTimeout, then attempt to send a delayed ClientHello.
	time.Sleep(180 * time.Millisecond)
	tc := tls.Client(c, &tls.Config{ServerName: blockedHost, InsecureSkipVerify: true})
	_ = tc.Handshake()

	if hits := trapHits.Load(); hits != 0 {
		t.Fatalf("trap server received %d direct connection(s) after HelloTimeout; delayed ClientHello leaked!", hits)
	}
}

// TestAuditNon443TLSPortsAndBypassList verifies non-443 TLS ports are routed
// through relayTLS and GFW-blocked domains are never placed in China bypass.
func TestAuditNon443TLSPortsAndBypassList(t *testing.T) {
	for _, port := range []int{443, 8443, 4443, 2053, 2083, 2087, 2096, 5228} {
		if !isTLSPort(port) {
			t.Errorf("isTLSPort(%d) = false, want true", port)
		}
	}
	for _, port := range []int{22, 25, 80, 110, 143} {
		if isTLSPort(port) {
			t.Errorf("isTLSPort(%d) = true, want false", port)
		}
	}
	blocked := []string{
		"v2ex.com",
		"x.com",
		"twitter.com",
		"www.google.com",
		"www.youtube.com",
		"rr5---sn-oji3bc-5j.googlevideo.com",
		"github.com",
		"openai.com",
		"telegram.org",
		"en.wikipedia.org",
		"gfw.report",
	}
	for _, d := range blocked {
		if isDirectBypassTarget(d, defaultBlockedDomains) {
			t.Errorf("GFW-blocked/foreign domain %q matched isDirectBypassTarget (would leak un-evaded)", d)
		}
	}
}

// TestAuditDNSPointerChainHidesInitialQName verifies the primary DNS evasion
// strategy (single-fwd-ptr) starts QNAME with a compression pointer rather than
// a plain domain label at offset 12 for both A (1) and AAAA (28) queries, and
// ParseDNSResponse parses both IPv4 A and IPv6 AAAA records cleanly.
func TestAuditDNSPointerChainHidesInitialQName(t *testing.T) {
	for _, qtype := range []uint16{1, 28} {
		_, pkt, err := BuildDNSQueryType("rr5---sn-i3b7kns6.googlevideo.com", qtype, DNSSingleFwdPtr)
		if err != nil {
			t.Fatalf("qtype=%d: %v", qtype, err)
		}
		if len(pkt) < 20 {
			t.Fatalf("qtype=%d packet too short: %d", qtype, len(pkt))
		}
		if pkt[12]&0xC0 != 0xC0 {
			t.Fatalf("qtype=%d DNSSingleFwdPtr offset 12 = 0x%02x, want 0xC0 compression pointer", qtype, pkt[12])
		}
		if got := binary.BigEndian.Uint16(pkt[14:16]); got != qtype {
			t.Fatalf("qtype=%d encoded QTYPE = %d, want %d", qtype, got, qtype)
		}
	}

	// Verify ParseDNSResponse extracts both A and AAAA answer records.
	var resp []byte
	resp = append(resp, dnsHeader(0x4242, 0x8180, 1, 2, 0, 0)...)
	resp = append(resp, encodeQName("rr5---sn-i3b7kns6.googlevideo.com", false)...)
	resp = appendU16(resp, 28) // QTYPE=AAAA
	resp = appendU16(resp, 1)  // QCLASS=IN
	// Answer 1: AAAA 2404:6800:4005:a::a
	resp = append(resp, 0xC0, 0x0C)
	resp = appendU16(resp, 28) // TYPE=AAAA
	resp = appendU16(resp, 1)  // CLASS=IN
	resp = append(resp, 0, 0, 0, 60)
	resp = appendU16(resp, 16)
	v6 := net.ParseIP("2404:6800:4005:a::a").To16()
	resp = append(resp, v6...)
	// Answer 2: A 74.125.164.170
	resp = append(resp, 0xC0, 0x0C)
	resp = appendU16(resp, 1) // TYPE=A
	resp = appendU16(resp, 1) // CLASS=IN
	resp = append(resp, 0, 0, 0, 60)
	resp = appendU16(resp, 4)
	resp = append(resp, 74, 125, 164, 170)

	parsed, err := ParseDNSResponse(resp)
	if err != nil {
		t.Fatalf("ParseDNSResponse: %v", err)
	}
	if len(parsed.IPs) != 2 {
		t.Fatalf("parsed %d IPs, want 2: %v", len(parsed.IPs), parsed.IPs)
	}
	if parsed.IPs[0].String() != "2404:6800:4005:a::a" || parsed.IPs[1].String() != "74.125.164.170" {
		t.Fatalf("parsed IPs = %v, want [2404:6800:4005:a::a 74.125.164.170]", parsed.IPs)
	}
}

// TestGoogleVideoAndIPv6EdgeRouting verifies GGC domain classification
// (*.googlevideo.com and *.c.youtube.com), IPv6 Google/Cloudflare prefix
// filtering, and IPv6-first family ordering.
func TestGoogleVideoAndIPv6EdgeRouting(t *testing.T) {
	for _, h := range []string{
		"rr5---sn-i3b7kns6.googlevideo.com",
		"redirector.googlevideo.com",
		"rr5---sn-u1npoc-51.c.youtube.com",
	} {
		if !IsGoogleVideoDomain(h) {
			t.Errorf("IsGoogleVideoDomain(%q) = false, want true", h)
		}
		if IsGoogleEdgeDomain(h) {
			t.Errorf("IsGoogleEdgeDomain(%q) = true, want false (must not route GGC to GFE)", h)
		}
		if pol := relayPolicyFor(h); pol.Name != "youtube-video" {
			t.Errorf("relayPolicyFor(%q) = %q, want youtube-video", h, pol.Name)
		}
	}
	if !IsGoogleEdgeDomain("www.youtube.com") || IsGoogleVideoDomain("www.youtube.com") {
		t.Errorf("www.youtube.com should be GoogleEdgeDomain and not GoogleVideoDomain")
	}

	if !isGoogleEdgeIP("2404:6800:4005:a::a") || !isGoogleEdgeIP("2001:4860:482d:d00::") {
		t.Errorf("Google IPv6 addresses should pass isGoogleEdgeIP")
	}
	if isGoogleEdgeIP("2a03:2880:f11c:8083:face:b00c:0:25de") { // Facebook poisoned IPv6
		t.Errorf("non-Google IPv6 must be rejected by isGoogleEdgeIP")
	}
	if !isCloudflareEdgeIP("2606:4700:4700::1111") {
		t.Errorf("Cloudflare IPv6 should pass isCloudflareEdgeIP")
	}

	mixed := []string{"74.125.164.170", "2404:6800:4005:a::a", "120.232.234.2", "2001:4860:482d:d00::"}
	v6First := orderIPsByFamily(mixed, true)
	wantV6 := []string{"2404:6800:4005:a::a", "2001:4860:482d:d00::", "74.125.164.170", "120.232.234.2"}
	for i := range wantV6 {
		if v6First[i] != wantV6[i] {
			t.Fatalf("orderIPsByFamily(preferV6=true) = %v, want %v", v6First, wantV6)
		}
	}
	v4First := orderIPsByFamily(mixed, false)
	wantV4 := []string{"74.125.164.170", "120.232.234.2", "2404:6800:4005:a::a", "2001:4860:482d:d00::"}
	for i := range wantV4 {
		if v4First[i] != wantV4[i] {
			t.Fatalf("orderIPsByFamily(preferV6=false) = %v, want %v", v4First, wantV4)
		}
	}
}

// TestAuditStaticNoForbiddenLeakAPIs statically inspects production source files
// to guarantee that system-DNS and raw-HTTP/TLS helpers (net.LookupHost,
// net.LookupIP, http.Get, http.Post, http.DefaultClient, tls.Dial) are not
// reintroduced in direct-socket code paths.
func TestAuditStaticNoForbiddenLeakAPIs(t *testing.T) {
	files := []string{
		"socks.go",
		"httpproxy.go",
		"tls.go",
		"dns.go",
		"dns_responder.go",
		"doh_ech.go",
		"china.go",
		"cache.go",
		"state.go",
		"probe.go",
		"proxy.go",
		"shadowsocks.go",
		"memlog.go",
	}
	forbidden := map[string]bool{
		"net.LookupHost":       true,
		"net.LookupIP":         true,
		"net.LookupAddr":       true,
		"net.LookupCNAME":      true,
		"net.LookupSRV":        true,
		"net.LookupTXT":        true,
		"http.Get":             true,
		"http.Post":            true,
		"http.Head":            true,
		"http.DefaultClient":   true,
		"http.DefaultTransport": true,
		"tls.Dial":             true,
		"tls.DialWithDialer":   true,
	}

	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			call := id.Name + "." + sel.Sel.Name
			if forbidden[call] {
				pos := fset.Position(sel.Pos())
				t.Errorf("%s:%d uses forbidden leak-prone API %s", pos.Filename, pos.Line, call)
			}
			return true
		})
	}
}
