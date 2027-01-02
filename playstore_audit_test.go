package edgeway

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// buildTestClientHelloWithECH builds a minimal valid TLS 1.3 ClientHello
// handshake record carrying server_name=sni and (when withECH is true) a
// minimal ECH extension (0xfe0d).
func buildTestClientHelloWithECH(sni string, withECH bool) []byte {
	var exts bytes.Buffer
	if sni != "" {
		nameBytes := []byte(sni)
		var sn bytes.Buffer
		_ = binary.Write(&sn, binary.BigEndian, uint16(len(nameBytes)+3))
		sn.WriteByte(0) // host_name
		_ = binary.Write(&sn, binary.BigEndian, uint16(len(nameBytes)))
		sn.Write(nameBytes)
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&exts, binary.BigEndian, uint16(sn.Len()))
		exts.Write(sn.Bytes())
	}
	if withECH {
		echPayload := []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00}
		_ = binary.Write(&exts, binary.BigEndian, uint16(tlsExtECH))
		_ = binary.Write(&exts, binary.BigEndian, uint16(len(echPayload)))
		exts.Write(echPayload)
	}

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})           // legacy_version
	body.Write(make([]byte, 32))             // random
	body.WriteByte(0)                        // legacy_session_id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher_suites (TLS_AES_128_GCM_SHA256)
	body.Write([]byte{0x01, 0x00})           // compression_methods
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	l := body.Len()
	hs.Write([]byte{byte(l >> 16), byte(l >> 8), byte(l)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestPlayStoreFix_APKDownloadDomainsRecognizedAndSeeded(t *testing.T) {
	playEdgeCDNs := []string{
		"edgedl.me.gvt1.com",
		"beacons.gvt2.com",
		"gvt3.com",
		"dl.googlezip.net",
		"play-apk.xn--ngstr-lra8j.com",
	}
	for _, h := range playEdgeCDNs {
		if !IsGoogleEdgeDomain(h) {
			t.Errorf("IsGoogleEdgeDomain(%q) = false, want true", h)
		}
		if IsGoogleGGCDomain(h) {
			t.Errorf("IsGoogleGGCDomain(%q) = true, want false", h)
		}
		if IsGoogleVideoDomain(h) {
			t.Errorf("IsGoogleVideoDomain(%q) = true, want false", h)
		}
		if !isFocusDomain(h, defaultBlockedDomains) {
			t.Errorf("isFocusDomain(%q, defaultBlockedDomains) = false, want true", h)
		}
		if grp := domainGroupFor(h); grp.Name != groupGoogle.Name {
			t.Errorf("domainGroupFor(%q) = %q, want %q", h, grp.Name, groupGoogle.Name)
		}
	}

	playGGCNodes := []string{
		"rr5---sn-oji3bc-5m.gvt1.com",
		"rr1---sn-i3belnll.gvt1.com",
		"rr2---sn-i3belnl7.gvt1.com",
		"r3---sn-i3b7kn76.gvt1.com",
	}
	for _, h := range playGGCNodes {
		if !IsGoogleGGCDomain(h) {
			t.Errorf("IsGoogleGGCDomain(%q) = false, want true", h)
		}
		if IsGoogleEdgeDomain(h) {
			t.Errorf("IsGoogleEdgeDomain(%q) = true, want false (must not hijack GGC to GFE)", h)
		}
		if IsGoogleVideoDomain(h) {
			t.Errorf("IsGoogleVideoDomain(%q) = true, want false (keep googlevideo-only contract)", h)
		}
		if !isFocusDomain(h, defaultBlockedDomains) {
			t.Errorf("isFocusDomain(%q, defaultBlockedDomains) = false, want true", h)
		}
		if grp := domainGroupFor(h); grp.Name != groupGoogleVideo.Name {
			t.Errorf("domainGroupFor(%q) = %q, want %q", h, grp.Name, groupGoogleVideo.Name)
		}
	}

	for _, h := range []string{
		"play-fe.googleapis.com",
		"play.googleapis.com",
		"android.clients.google.com",
		"play.google.com",
	} {
		if !prefersGoogleIPv6(h) {
			t.Errorf("prefersGoogleIPv6(%q) = false, want true", h)
		}
	}

	// DNS responder must fall back to verified Google seeds for non-GGC edge hosts
	// when DNS fails, and must NOT return GFE seeds for GGC cache nodes.
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()

	dnsRespCacheMu.Lock()
	delete(dnsRespCache, "edgedl.me.gvt1.com|1")
	delete(dnsRespCache, "rr1---sn-i3belnll.gvt1.com|1")
	dnsRespCacheMu.Unlock()

	qEdge := buildPlainDNSQuery(0x1111, "edgedl.me.gvt1.com", 1)
	respEdge, err := HandleDNSQuery(qEdge, []string{"127.0.0.1"}, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	parsedEdge, err := ParseDNSResponse(respEdge)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsedEdge.IPs) == 0 || !isGoogleEdgeIP(parsedEdge.IPs[0].String()) {
		t.Fatalf("HandleDNSQuery(edgedl.me.gvt1.com) = %v, want Google edge seed IPs", parsedEdge.IPs)
	}

	qGGC := buildPlainDNSQuery(0x1112, "rr1---sn-i3belnll.gvt1.com", 1)
	respGGC, err := HandleDNSQuery(qGGC, []string{"127.0.0.1"}, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	parsedGGC, err := ParseDNSResponse(respGGC)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsedGGC.IPs) != 0 {
		t.Fatalf("HandleDNSQuery(rr1---sn-i3belnll.gvt1.com) = %v, want empty (never GFE seeds)", parsedGGC.IPs)
	}
}

func TestPlayStoreFix_ResolveFocusKeepsRealIPsAndRespectsPort(t *testing.T) {
	now := time.Now()
	rc, err := OpenResolverCache(CacheConfig{
		Cache:      newIPCache(""),
		Port:       443, // matches mobile/mobile.go:153
		TTL:        10 * time.Minute,
		DNSTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	s := NewSOCKSServer(SOCKSConfig{
		Resolver:     rc,
		Seeds:        DefaultGoogleSeeds,
		FocusDomains: DefaultFocusDomains(),
		CacheTTL:     10 * time.Minute,
		DNSTimeout:   50 * time.Millisecond,
		Quiet:        true,
	})

	// mtalk.google.com:5228 must ignore port-443 IPBlocked marks and return its
	// real DNS-resolved Google IP without prepending GFE web frontends.
	rc.Cache().SetResolved("mtalk.google.com", []string{"64.233.189.188"}, now)
	rc.Cache().Mark("mtalk.google.com", "64.233.189.188", IPBlocked, 0, "port 443 refused", now)
	gotMTalk := s.resolveBreakCandidates("mtalk.google.com", 5228, true)
	if len(gotMTalk) == 0 || gotMTalk[0] != "64.233.189.188" {
		t.Fatalf("mtalk.google.com:5228 = %v, want [64.233.189.188] first", gotMTalk)
	}
	for _, ip := range gotMTalk {
		if ip == DefaultGoogleSeeds[0] {
			t.Fatalf("mtalk.google.com:5228 should not mix GFE seed %s when real IPs exist: %v", ip, gotMTalk)
		}
	}

	// GGC APK cache nodes must never fall back to DefaultGoogleSeeds (142.251.153.2)
	// and must only return their own valid Google-edge IPs.
	ggcHost := "rr1---sn-i3belnll.gvt1.com"
	rc.Cache().SetResolved(ggcHost, []string{"172.217.131.198"}, now)
	gotGGC := s.resolveBreakCandidates(ggcHost, 443, true)
	if len(gotGGC) != 1 || gotGGC[0] != "172.217.131.198" {
		t.Fatalf("%s:443 got=%v, want [172.217.131.198] without GFE seeds", ggcHost, gotGGC)
	}
	rc.Cache().SetResolved(ggcHost, []string{"203.0.113.5"}, now)
	gotGGCEmpty := s.resolveBreakCandidates(ggcHost, 443, true)
	for _, ip := range gotGGCEmpty {
		if ip == DefaultGoogleSeeds[0] {
			t.Fatalf("%s:443 with non-Google IP must not fall back to GFE seed %s: %v", ggcHost, ip, gotGGCEmpty)
		}
	}

	// Non-YouTube Google edge hosts on port 443 retain valid Google-edge DNS IPs
	// ahead of DefaultGoogleSeeds (or IPv6-first when IPv6 is enabled for Play Store APIs).
	v6 := hasGlobalIPv6()
	cases := []struct {
		host   string
		realIP string
	}{
		{"android.clients.google.com", "142.250.190.14"},
		{"play-fe.googleapis.com", "142.250.190.10"},
		{"dl.google.com", "142.250.190.78"},
		{"edgedl.me.gvt1.com", "192.178.50.10"},
	}
	for _, tc := range cases {
		rc.Cache().SetResolved(tc.host, []string{tc.realIP}, now)
		got := s.resolveBreakCandidates(tc.host, 443, true)
		if len(got) < 2 {
			t.Fatalf("%s:443 got=%v, want at least 2 candidates", tc.host, got)
		}
		if v6 && prefersGoogleIPv6(tc.host) {
			if !isIPv6String(got[0]) {
				t.Fatalf("%s:443 with IPv6 available got=%v, want IPv6 seed first", tc.host, got)
			}
			continue
		}
		if got[0] != tc.realIP {
			t.Fatalf("%s:443 got=%v, want %s first followed by fallback seeds", tc.host, got, tc.realIP)
		}
	}
}

func TestPlayStoreFix_FilterGoogleEdgesDropsPoisonedAndMatchesGoogleBlocks(t *testing.T) {
	poisoned := []string{"104.244.42.1", "199.59.148.10", "31.13.64.1"}
	if got := filterGoogleEdges(poisoned); len(got) != 0 {
		t.Fatalf("filterGoogleEdges(%v) = %v, want empty so DNS falls back to Google seeds", poisoned, got)
	}

	realGooglePlayIPs := []string{
		"64.233.189.188", // 64.233.160.0/19
		"66.102.1.188",   // 66.102.0.0/20
		"66.249.64.10",   // 66.249.64.0/19
		"72.14.204.188",  // 72.14.192.0/18
		"192.178.50.10",  // 192.178.0.0/15
	}
	for _, ip := range realGooglePlayIPs {
		if !isGoogleEdgeIP(ip) {
			t.Errorf("isGoogleEdgeIP(%q) = false, want true", ip)
		}
	}
}

func TestPlayStoreFix_WriteSplitHostHTTPSplitsHostHeaderEvenWhenURLMatches(t *testing.T) {
	host := "edgedl.me.gvt1.com"
	req, err := http.NewRequest(http.MethodGet, "http://"+host+"/dl?ref="+host+"&v=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Close = true
	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var segs [][]byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		tmp := make([]byte, 4096)
		for {
			n, rerr := c2.Read(tmp)
			if n > 0 {
				seg := make([]byte, n)
				copy(seg, tmp[:n])
				segs = append(segs, seg)
			}
			if rerr != nil {
				return
			}
		}
	}()

	if err := writeSplitHostHTTP(c1, raw, host); err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()
	<-done

	if len(segs) != 2 {
		t.Fatalf("expected 2 TCP segments, got %d", len(segs))
	}
	hostHeader := "Host: " + host
	if bytes.Contains(segs[0], []byte(hostHeader)) || bytes.Contains(segs[1], []byte(hostHeader)) {
		t.Fatalf("Host header %q remained intact in a single segment: seg1=%q seg2=%q",
			hostHeader, string(segs[0]), string(segs[1]))
	}
	if !bytes.Equal(append(append([]byte(nil), segs[0]...), segs[1]...), raw) {
		t.Fatalf("reassembled request does not match original raw request")
	}
}

func TestPlayStoreFix_RelayHTTPConnectPort80SplitsHostHeader(t *testing.T) {
	host := "edgedl.me.gvt1.com"
	s := NewSOCKSServer(SOCKSConfig{HelloTimeout: 500 * time.Millisecond, Quiet: true})

	clientSide, serverSide := net.Pipe()
	upServer, upProxy := net.Pipe()
	defer clientSide.Close()
	defer upServer.Close()

	rawReq := "GET /apk/app.apk HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	var segs [][]byte
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		_ = upServer.SetReadDeadline(time.Now().Add(2 * time.Second))
		var all []byte
		tmp := make([]byte, 4096)
		for {
			n, err := upServer.Read(tmp)
			if n > 0 {
				seg := make([]byte, n)
				copy(seg, tmp[:n])
				segs = append(segs, seg)
				all = append(all, seg...)
				if bytes.Contains(all, []byte("\r\n\r\n")) {
					_ = upServer.Close()
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	go func() {
		_, _ = clientSide.Write([]byte(rawReq))
		_ = clientSide.Close()
	}()

	s.relayHTTPConnectPort80(serverSide, bufio.NewReader(serverSide), upProxy, host)
	_ = serverSide.Close()
	_ = upProxy.Close()
	<-upDone

	if len(segs) < 2 {
		t.Fatalf("expected Host header split across >=2 segments, got %d (%q)", len(segs), segs)
	}
	for i, seg := range segs {
		if bytes.Contains(seg, []byte("Host: "+host)) {
			t.Fatalf("segment %d contained unsplit Host header: %q", i, string(seg))
		}
	}
}

func TestPlayStoreFix_RelayTLSRawIPECHPreservesDestinationIP(t *testing.T) {
	st, err := OpenStats(filepath.Join(t.TempDir(), "stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	prev := CurrentStats()
	SetStats(st)
	t.Cleanup(func() { SetStats(prev) })

	rawIP := "198.51.100.10"
	coverSNI := "cloudflare-ech.com"
	hello := buildTestClientHelloWithECH(coverSNI, true)

	s := NewSOCKSServer(SOCKSConfig{
		FocusDomains: DefaultFocusDomains(),
		DialTimeout:  100 * time.Millisecond,
		HelloTimeout: 500 * time.Millisecond,
		DNSTimeout:   50 * time.Millisecond,
		Quiet:        true,
	})
	c1, c2 := net.Pipe()
	go func() {
		defer c1.Close()
		_, _ = c1.Write(hello)
		_, _ = io.Copy(io.Discard, c1)
	}()
	s.relayTLS(c2, bufio.NewReader(c2), rawIP, 443, false)
	_ = c2.Close()

	snap := st.Snapshot()
	foundIP := false
	for _, d := range snap.Domains {
		if d.Name == coverSNI {
			t.Fatalf("relayTLS wrongly overwrote rawIP %s with ECH cover SNI %q", rawIP, coverSNI)
		}
		if d.Name == rawIP {
			foundIP = true
		}
	}
	if !foundIP {
		t.Fatalf("expected stats to preserve raw destination IP %s, got domains=%+v", rawIP, snap.Domains)
	}
}

func TestPlayStoreFix_ForcedFallbackRetriesDirectBreakWhenUpstreamDead(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadUpstream := ln.Addr().String()
	_ = ln.Close()

	st, err := OpenStats(filepath.Join(t.TempDir(), "stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	prev := CurrentStats()
	SetStats(st)
	t.Cleanup(func() { SetStats(prev) })

	proxyAddr := startRelayServer(t, SOCKSConfig{
		PolicyMode:    PolicyWork,
		UpstreamProxy: "socks5://" + deadUpstream,
		FocusDomains:  DefaultFocusDomains(),
		DialTimeout:   150 * time.Millisecond,
		HelloTimeout:  500 * time.Millisecond,
		DNSTimeout:    50 * time.Millisecond,
		TLSRaceTimeout: 200 * time.Millisecond,
	})

	c := dialProxy(t, proxyAddr)
	defer c.Close()
	_, _ = c.Write([]byte("CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: oauth2.googleapis.com:443\r\n\r\n"))
	br := bufio.NewReader(c)
	if stLine := readConnectReply(t, br); !strings.Contains(stLine, "200") {
		t.Fatalf("CONNECT status = %q", stLine)
	}
	_, _ = c.Write(buildTestClientHelloWithECH("oauth2.googleapis.com", false))
	_, _ = io.ReadAll(br)

	snap := st.Snapshot()
	var sawFallbackFail, sawBreakAttempt bool
	for _, ms := range snap.ModeStats {
		if ms.Mode == ModeFallback {
			for _, g := range ms.Groups {
				if g.Name == groupForcedFallback.Name && g.Rate.VisitFailures() > 0 {
					sawFallbackFail = true
				}
			}
		}
		if ms.Mode == ModeBreak {
			for _, d := range ms.Domains {
				if d.Name == "oauth2.googleapis.com" {
					sawBreakAttempt = true
				}
			}
		}
	}
	if !sawFallbackFail || !sawBreakAttempt {
		t.Fatalf("expected forced-fallback failure followed by direct break retry; sawFallbackFail=%v sawBreakAttempt=%v modeStats=%+v",
			sawFallbackFail, sawBreakAttempt, snap.ModeStats)
	}
}

func TestPlayStoreFix_PlayCDNNotBlackholedByNegativeCache(t *testing.T) {
	rc, err := OpenResolverCache(CacheConfig{
		Cache:      newIPCache(""),
		Port:       443,
		TTL:        10 * time.Minute,
		DNSTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	host := "edgedl.me.gvt1.com"
	rc.Cache().SetResolved(host, []string{"203.0.113.2"}, now)
	rc.Cache().Mark(host, "203.0.113.2", IPBlocked, 0, "poisoned", now)
	sDirect := NewSOCKSServer(SOCKSConfig{
		Resolver:     rc,
		Seeds:        DefaultGoogleSeeds,
		FocusDomains: DefaultFocusDomains(),
		CacheTTL:     10 * time.Minute,
		DNSTimeout:   50 * time.Millisecond,
		Quiet:        true,
	})
	got := sDirect.resolveBreakCandidates(host, 443, true)
	if len(got) == 0 || got[0] != DefaultGoogleSeeds[0] {
		t.Fatalf("%s after poisoned cache = %v, want Google seeds fallback", host, got)
	}
}
