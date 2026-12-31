package edgeway

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseRegionAndTargetClassification(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Region
	}{
		{"", RegionChina},
		{"china", RegionChina},
		{"CN", RegionChina},
		{"overseas", RegionOverseas},
		{"outsea", RegionOverseas},
		{"back-to-china", RegionOverseas},
	} {
		got, err := ParseRegion(tc.in)
		if err != nil {
			t.Fatalf("ParseRegion(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ParseRegion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if _, err := ParseRegion("antarctica"); err == nil {
		t.Fatalf("ParseRegion(antarctica) should fail")
	}

	// China websites must be identified for Overseas acceleration.
	for _, cn := range []string{
		"www.baidu.com",
		"www.taobao.com",
		"www.bilibili.com",
		"music.163.com",
		"y.qq.com",
		"www.gov.cn",
		"sub.feishu.cn",
	} {
		if !IsChinaTarget(cn) {
			t.Errorf("IsChinaTarget(%q) = false, want true", cn)
		}
	}

	// Global sites, Apple CDNs, and local addresses must be bypassed in Overseas Mode.
	for _, global := range []string{
		"www.google.com",
		"x.com",
		"github.com",
		"www.apple.com",
		"p12-caldav.icloud.com",
		"127.0.0.1",
		"192.168.1.10",
		"localhost",
	} {
		if IsChinaTarget(global) {
			t.Errorf("IsChinaTarget(%q) = true, want false", global)
		}
	}

	sOver := NewSOCKSServer(SOCKSConfig{
		Region:               RegionOverseas,
		CustomForcedFallback: []string{"custom-bank.example"},
		Quiet:                true,
	})
	if !sOver.isBypassTarget("www.google.com") {
		t.Errorf("overseas mode should bypass www.google.com")
	}
	if sOver.isBypassTarget("www.taobao.com") {
		t.Errorf("overseas mode should NOT bypass www.taobao.com")
	}
	if sOver.isBypassTarget("custom-bank.example") {
		t.Errorf("overseas mode should NOT bypass user-added custom forced-fallback domain")
	}
	if !sOver.isForcedFallback("music.163.com") || !sOver.isForcedFallback("y.qq.com") {
		t.Errorf("overseas mode should force-fallback mainland geo-locked music sites")
	}
	if sOver.isForcedFallback("openai.com") {
		t.Errorf("overseas mode must NOT force-fallback openai.com")
	}

	if got := adaptiveOverseasHedgeDelay(10 * time.Millisecond); got != overseasHedgeMinDelay {
		t.Errorf("adaptiveOverseasHedgeDelay(10ms) = %v, want %v", got, overseasHedgeMinDelay)
	}
	if got := adaptiveOverseasHedgeDelay(75 * time.Millisecond); got != 150*time.Millisecond {
		t.Errorf("adaptiveOverseasHedgeDelay(75ms) = %v, want 150ms", got)
	}
	if got := adaptiveOverseasHedgeDelay(200 * time.Millisecond); got != overseasHedgeMaxDelay {
		t.Errorf("adaptiveOverseasHedgeDelay(200ms) = %v, want %v", got, overseasHedgeMaxDelay)
	}
}

// startFakeUDPResolver starts a local UDP DNS server that answers A queries
// with answerIP after delay.
func startFakeUDPResolver(t *testing.T, answerIP string, delay time.Duration) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			pkt := append([]byte(nil), buf[:n]...)
			go func(pkt []byte, addr net.Addr) {
				if delay > 0 {
					time.Sleep(delay)
				}
				txid := binary.BigEndian.Uint16(pkt[0:2])
				// Find end of QNAME to echo the question cleanly.
				off := 12
				for off < len(pkt) && pkt[off] != 0 {
					off += 1 + int(pkt[off])
				}
				if off+5 > len(pkt) {
					return
				}
				qtype := binary.BigEndian.Uint16(pkt[off+1 : off+3])
				question := pkt[12 : off+5]
				if qtype != 1 || answerIP == "" {
					resp := dnsHeader(txid, 0x8180, 1, 0, 0, 0)
					resp = append(resp, question...)
					_, _ = pc.WriteTo(resp, addr)
					return
				}
				ip4 := net.ParseIP(answerIP).To4()
				resp := dnsHeader(txid, 0x8180, 1, 1, 0, 0)
				resp = append(resp, question...)
				resp = append(resp, 0xC0, 0x0C) // pointer to QNAME at offset 12
				resp = appendU16(resp, 1)       // TYPE A
				resp = appendU16(resp, 1)       // CLASS IN
				resp = append(resp, 0, 0, 0, 60)
				resp = appendU16(resp, 4)
				resp = append(resp, ip4...)
				_, _ = pc.WriteTo(resp, addr)
			}(pkt, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestOverseasColdStreamingRaceBeatsSlowResolver(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := backend.Addr().(*net.TCPAddr).Port

	// One fast resolver (0ms) + one very slow resolver (400ms).
	// Cold streaming race must connect immediately via the fast resolver
	// without waiting 400ms for the slow resolver.
	fastDNS := startFakeUDPResolver(t, "127.0.0.1", 0)
	slowDNS := startFakeUDPResolver(t, "203.0.113.99", 400*time.Millisecond)

	rc, err := OpenResolverCache(CacheConfig{
		CacheFile: filepath.Join(t.TempDir(), "ipcache.json"),
		TTL:       10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	s := NewSOCKSServer(SOCKSConfig{
		Region:                RegionOverseas,
		Resolver:              rc,
		OverseasDNSServers:    []string{slowDNS, fastDNS},
		AllowLoopbackOverseas: true,
		DialTimeout:           2 * time.Second,
		CacheTTL:              10 * time.Minute,
		Quiet:                 true,
	})

	start := time.Now()
	conn, _, err := s.dialOverseasChinaEdge("fast-cn.example.cn", port)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("dialOverseasChinaEdge cold race failed: %v", err)
	}
	_ = conn.Close()

	if elapsed > 250*time.Millisecond {
		t.Fatalf("cold streaming race took %v, want <250ms (should not wait on 400ms slow resolver)", elapsed)
	}

	// Winning IP must now be cached in IPCache for 0ms-DNS warm reuse.
	rec := rc.Cache().Record("fast-cn.example.cn")
	if rec == nil || len(rec.Reachable(10*time.Minute, time.Now())) == 0 {
		t.Fatalf("winning IP not cached in IPCache: %+v", rec)
	}

	// Verify warmOverseasIPs keeps the proven fastest IP first and exposes
	// unchecked discovered CDN IPs behind it as 0ms-DNS hedge backups.
	now := time.Now()
	rc.Cache().SetResolved("warm-hedge.example.cn", []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"}, now)
	rc.Cache().Mark("warm-hedge.example.cn", "2.2.2.2", IPReachable, 12*time.Millisecond, "", now)
	rc.Cache().Mark("warm-hedge.example.cn", "3.3.3.3", IPBlocked, 0, "timeout", now)
	warmIPs, primaryLat := s.warmOverseasIPs("warm-hedge.example.cn")
	if len(warmIPs) != 2 || warmIPs[0] != "2.2.2.2" || warmIPs[1] != "1.1.1.1" {
		t.Fatalf("warmOverseasIPs = %v, want [2.2.2.2 1.1.1.1]", warmIPs)
	}
	if primaryLat != 12*time.Millisecond {
		t.Fatalf("primaryLat = %v, want 12ms", primaryLat)
	}
}

func TestOverseasTLSUnmodifiedAndGeoFallbackAndWebToggle(t *testing.T) {
	// 1. Direct China TLS backend: also verify it receives standard TLS (not 0x0304-rewritten).
	chinaBackend := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "hello-from-china-edge")
	}))
	defer chinaBackend.Close()
	chinaHost, chinaPort, err := net.SplitHostPort(strings.TrimPrefix(chinaBackend.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}

	// 2. China Shadowsocks upstream backend for geo-locked music.163.com.
	cnSSBackend := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "hello-from-cn-upstream")
	}))
	defer cnSSBackend.Close()
	ssAddr, _ := startOfficialShadowsocksServer(t, "cn-secret", strings.TrimPrefix(cnSSBackend.URL, "https://"))
	ssURI := "ss://aes-128-gcm:cn-secret@" + ssAddr

	st, err := OpenState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	rc, err := OpenResolverCache(CacheConfig{Cache: st.Cache(), TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rc.Cache().SetResolved("www.taobao.com", []string{chinaHost}, now)
	rc.Cache().Mark("www.taobao.com", chinaHost, IPReachable, 4*time.Millisecond, "", now)

	web := NewWebServer(WebConfig{
		State:    st,
		Resolver: rc,
		Stats:    st.Stats(),
		Region:   RegionOverseas,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewSOCKSServer(SOCKSConfig{
		Region:        RegionOverseas,
		Resolver:      rc,
		DialTimeout:   2 * time.Second,
		HelloTimeout:  2 * time.Second,
		UpstreamProxy: ssURI,
		WebHandler:    web.Handler(),
		Quiet:         true,
	})
	web.SetProxy(srv)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	proxyAddr := ln.Addr().String()

	doTLS := func(host string) string {
		t.Helper()
		c := dialProxy(t, proxyAddr)
		defer c.Close()
		fmt.Fprintf(c, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\n\r\n", host, chinaPort, host, chinaPort)
		br := bufio.NewReader(c)
		if stLine := readConnectReply(t, br); !strings.Contains(stLine, "200") {
			t.Fatalf("CONNECT %s status = %q", host, stLine)
		}
		tc := tls.Client(c, &tls.Config{ServerName: host, InsecureSkipVerify: true})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("TLS handshake %s: %v", host, err)
		}
		fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	// Normal China site -> direct accelerated China edge (unmodified TLS).
	if got := doTLS("www.taobao.com"); got != "hello-from-china-edge" {
		t.Fatalf("www.taobao.com = %q, want hello-from-china-edge", got)
	}
	// Mainland geo-locked music service -> forced fallback via China Shadowsocks.
	if got := doTLS("music.163.com"); got != "hello-from-cn-upstream" {
		t.Fatalf("music.163.com = %q, want hello-from-cn-upstream", got)
	}

	// Web UI live Region toggle -> switch to china and back to overseas, verify persistence.
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := noRedirect.PostForm("http://"+proxyAddr+"/settings/region", url.Values{"region": {"china"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if srv.Region() != RegionChina {
		t.Fatalf("after POST /settings/region=china, Region() = %q", srv.Region())
	}

	resp2, err := noRedirect.PostForm("http://"+proxyAddr+"/settings/region", url.Values{"region": {"overseas"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if srv.Region() != RegionOverseas {
		t.Fatalf("after POST /settings/region=overseas, Region() = %q", srv.Region())
	}

	reloaded, err := OpenState(st.Path())
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Settings().Region != "overseas" {
		t.Fatalf("persisted region = %q, want overseas", reloaded.Settings().Region)
	}
}

func TestOverseasShouldSniffRawPublicIPOnTLSPort(t *testing.T) {
	cnSrv := NewSOCKSServer(SOCKSConfig{Region: RegionChina, Quiet: true})
	ovSrv := NewSOCKSServer(SOCKSConfig{Region: RegionOverseas, Quiet: true})

	// RegionChina: raw public IP bypasses only if marked bypass; no overseas override.
	if cnSrv.shouldSniffTLS("103.235.47.188", 443, true) {
		t.Fatalf("RegionChina should not sniff bypassed raw IP")
	}
	if !cnSrv.shouldSniffTLS("103.235.47.188", 443, false) {
		t.Fatalf("RegionChina should sniff non-bypassed TLS target")
	}

	// RegionOverseas: raw public IPs on TLS ports MUST be sniffed so tun2socks
	// (Android/iOS VPN) can inspect SNI and trigger China CDN racing / geo-fallback.
	for _, pubIP := range []string{"103.235.47.188", "2001:db8::1"} {
		if !ovSrv.shouldSniffTLS(pubIP, 443, true) {
			t.Fatalf("RegionOverseas should sniff raw public IP %s on port 443", pubIP)
		}
	}
	// Non-TLS ports, private/loopback IPs, and bypassed domain names stay bypassed.
	for _, tc := range []struct {
		host string
		port int
	}{
		{"103.235.47.188", 80},
		{"127.0.0.1", 443},
		{"192.168.1.1", 443},
		{"www.google.com", 443},
	} {
		if ovSrv.shouldSniffTLS(tc.host, tc.port, true) {
			t.Fatalf("RegionOverseas should NOT sniff bypassed %s:%d", tc.host, tc.port)
		}
	}
}
