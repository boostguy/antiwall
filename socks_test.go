package edgeway

import (
	"bytes"
	"io"
	"net"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"testing"
	"time"
)

func TestLogOutcomeFormat(t *testing.T) {
	var buf bytes.Buffer
	s := NewSOCKSServer(SOCKSConfig{LogWriter: &buf})

	s.logOutcomeMode(ModeBreak, "x.com", domainGroupFor("x.com"), "162.159.140.229", 50*time.Millisecond, true,
		"tls-frag-sni via 162.159.140.229:443")

	want := regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} socks: x\.com x-web reached, done \(tls-frag-sni via 162\.159\.140\.229:443, 50ms\)\n$`)
	if !want.MatchString(buf.String()) {
		t.Fatalf("log line = %q", buf.String())
	}

	if got := formatLogDuration(0); got != "" {
		t.Fatalf("formatLogDuration(0) = %q, want empty", got)
	}
	if got := formatLogDuration(200 * time.Microsecond); got != "<1ms" {
		t.Fatalf("formatLogDuration(200us) = %q, want <1ms", got)
	}
	if got := formatLogDuration(137 * time.Millisecond); got != "137ms" {
		t.Fatalf("formatLogDuration(137ms) = %q, want 137ms", got)
	}
}

func TestParsePolicyModeAndForcedFallback(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want PolicyMode
	}{
		{"", PolicyWork},
		{"1", PolicyWork},
		{"work", PolicyWork},
		{"WORK", PolicyWork},
		{"2", PolicyNone},
		{"none", PolicyNone},
		{"NONE", PolicyNone},
	} {
		got, err := ParsePolicyMode(tc.in)
		if err != nil {
			t.Fatalf("ParsePolicyMode(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ParsePolicyMode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if _, err := ParsePolicyMode("3"); err == nil {
		t.Fatalf("ParsePolicyMode(3) should fail")
	}

	sWork := NewSOCKSServer(SOCKSConfig{PolicyMode: PolicyWork, Quiet: true})
	for _, host := range []string{
		"api.openai.com",
		"claude.ai",
		"gemini.google.com",
		"geminiweb-pa.clients6.google.com",
		"optimizationguide-pa.googleapis.com",
		"accountcapabilities-pa.googleapis.com",
		"clientservices.googleapis.com",
		"robinfrontend-pa.googleapis.com",
		"waa-pa.clients6.google.com",
		"jnn-pa.googleapis.com",
		"signaler-pa.clients6.google.com",
		"oauthaccountmanager.googleapis.com",
		"notebooklm.google.com",
		"daily-cloudcode-pa.googleapis.com",
		"cloudcode-pa.googleapis.com",
		"aicode.googleapis.com",
		"jetski-webchannel.googleapis.com",
		"antigravity.google",
		"aiplatform.googleapis.com",
		"oauth2.googleapis.com",
		"copilot.github.com",
		"api.githubcopilot.com",
		"api.individual.githubcopilot.com",
		"exp.individual.githubcopilot.com",
		"copilot-proxy.githubusercontent.com",
		"copilot-workspace.githubnext.com",
		"production-copilot-host.eastus.webpubsub.azure.com",
	} {
		if !sWork.isForcedFallback(host) {
			t.Fatalf("PolicyWork should force fallback for %s", host)
		}
	}
	if sWork.isForcedFallback("www.google.com") || sWork.isForcedFallback("x.com") {
		t.Fatalf("PolicyWork should NOT force fallback for google.com / x.com")
	}

	sNone := NewSOCKSServer(SOCKSConfig{PolicyMode: PolicyNone, Quiet: true})
	if sNone.isForcedFallback("api.openai.com") || sNone.isForcedFallback("claude.ai") {
		t.Fatalf("PolicyNone must NOT force fallback for any domain")
	}
}

func TestIsXDomain(t *testing.T) {
	for _, host := range []string{"x.com", "www.x.com", "api.x.com", "twitter.com", "t.co", "pbs.twimg.com"} {
		if !IsXDomain(host) {
			t.Errorf("IsXDomain(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"google.com", "youtube.com", "notx.com", "x.com.evil.example"} {
		if IsXDomain(host) {
			t.Errorf("IsXDomain(%q) = true, want false", host)
		}
	}
}

func TestDirectBypassTarget(t *testing.T) {
	focus := []string{"google.com", "x.com"}
	for _, host := range []string{"baidu.com", "www.zhihu.com", "api.bilibili.com", "news.sina.com.cn", "127.0.0.1", "192.168.1.1"} {
		if !isDirectBypassTarget(host, focus) {
			t.Errorf("isDirectBypassTarget(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"www.google.com", "x.com", "gfw.report", "github.com"} {
		if isDirectBypassTarget(host, focus) {
			t.Errorf("isDirectBypassTarget(%q) = true, want false", host)
		}
	}
}

func TestStatsModeGroupingBytesAndLatency(t *testing.T) {
	st, err := OpenStats(filepath.Join(t.TempDir(), "stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	st.RecordVisitMode(ModeBypass, "www.baidu.com", "bypass-direct", "direct", "110.242.68.66", true, 20*time.Millisecond, "")
	st.RecordTraffic(ModeBypass, "www.baidu.com", "bypass-direct", "direct", "110.242.68.66", 120, 480)

	st.RecordVisitMode(ModeBreak, "www.google.com", "google-web", "direct", "142.251.153.2", true, 150*time.Millisecond, "")
	st.RecordTraffic(ModeBreak, "www.google.com", "google-web", "direct", "142.251.153.2", 300, 1700)

	st.RecordVisitMode(ModeFallback, "x.com", "default-frag", "upstream socks5://127.0.0.1:12334", "x.com:443", true, 400*time.Millisecond, "")
	st.RecordTraffic(ModeFallback, "x.com", "default-frag", "upstream socks5://127.0.0.1:12334", "x.com:443", 500, 2500)

	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := OpenStats(st.path)
	if err != nil {
		t.Fatal(err)
	}
	snap := reloaded.Snapshot()
	if len(snap.ModeStats) != 3 {
		t.Fatalf("len(ModeStats) = %d, want 3", len(snap.ModeStats))
	}
	byMode := map[ConnectMode]ModeStats{}
	for _, m := range snap.ModeStats {
		byMode[m.Mode] = m
	}
	if byMode[ModeBreak].Summary.ReqBytes != 300 || byMode[ModeBreak].Summary.RespBytes != 1700 {
		t.Fatalf("break bytes = (%d, %d), want (300, 1700)", byMode[ModeBreak].Summary.ReqBytes, byMode[ModeBreak].Summary.RespBytes)
	}
	if byMode[ModeBreak].Summary.AvgLatencyMs() != 150 {
		t.Fatalf("break avg latency = %.1f, want 150", byMode[ModeBreak].Summary.AvgLatencyMs())
	}
	if byMode[ModeFallback].Summary.Visits != 1 || len(byMode[ModeFallback].Upstreams) != 1 {
		t.Fatalf("fallback mode stats = %+v", byMode[ModeFallback])
	}
	foundIPMeta := false
	for _, ipr := range snap.IPs {
		if ipr.Name == "142.251.153.2" &&
			len(ipr.Domains) == 1 && ipr.Domains[0] == "www.google.com" &&
			len(ipr.Groups) == 1 && ipr.Groups[0] == "google-web" {
			foundIPMeta = true
		}
	}
	if !foundIPMeta {
		t.Fatalf("reloaded IP snapshot missing domain/group mapping for 142.251.153.2: %+v", snap.IPs)
	}
}

func TestGoogleVideoRouting(t *testing.T) {
	gvHost := "rr5---sn-oji3bc-5j.googlevideo.com"
	if !IsGoogleVideoDomain(gvHost) {
		t.Fatalf("IsGoogleVideoDomain(%q) = false, want true", gvHost)
	}
	if IsGoogleEdgeDomain(gvHost) {
		t.Fatalf("IsGoogleEdgeDomain(%q) = true, want false (must not use GFE seeds)", gvHost)
	}
	if grp := domainGroupFor(gvHost); grp.Name != "youtube-video" {
		t.Fatalf("domainGroupFor(%q) = %q, want youtube-video", gvHost, grp.Name)
	}

	// Without DNS/cache, arbitrary rr*---sn-* clusters must not be hijacked to
	// GFE seeds or unrelated GGC clusters (which return HTTP 400 on SABR POST).
	s := NewSOCKSServer(SOCKSConfig{
		Seeds: []string{"142.251.153.2"},
		Quiet: true,
	})
	if ips := s.resolveFocus(gvHost); len(ips) != 0 {
		t.Fatalf("resolveFocus(%q) without DNS/cache = %v, want empty (no cross-cluster hijack)", gvHost, ips)
	}

	// With resolved cluster IPs in cache, resolveFocus returns the cluster's own
	// Google IPs (preferring IPv6 when available) and never injects GFE seeds.
	rc, err := OpenResolverCache(CacheConfig{
		CacheFile: filepath.Join(t.TempDir(), "ipcache.json"),
		TTL:       10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rc.Cache().SetResolved(gvHost, []string{"74.125.164.170", "2404:6800:4005:a::a"}, now)
	rc.Cache().Mark(gvHost, "74.125.164.170", IPReachable, 40*time.Millisecond, "", now)
	rc.Cache().Mark(gvHost, "2404:6800:4005:a::a", IPReachable, 120*time.Millisecond, "", now)
	s2 := NewSOCKSServer(SOCKSConfig{
		Resolver: rc,
		Seeds:    []string{"142.251.153.2"},
		CacheTTL: 10 * time.Minute,
		Quiet:    true,
	})
	ips := s2.resolveFocus(gvHost)
	if len(ips) == 0 {
		t.Fatalf("resolveFocus(%q) with cached cluster IPs returned empty", gvHost)
	}
	if hasGlobalIPv6() && ips[0] != "2404:6800:4005:a::a" {
		t.Fatalf("resolveFocus(%q) = %v, want IPv6 2404:6800:4005:a::a first when IPv6 is available", gvHost, ips)
	}
	for _, ip := range ips {
		if ip == "142.251.153.2" || ip == "120.232.234.67" {
			t.Fatalf("resolveFocus(%q) must not inject unrelated seed %s: got %v", gvHost, ip, ips)
		}
	}

	redirIPs := s.resolveFocus("redirector.googlevideo.com")
	if len(redirIPs) == 0 || redirIPs[0] != googleVideoRedirectorSeeds[0] {
		t.Fatalf("resolveFocus(redirector.googlevideo.com) = %v, want %s first", redirIPs, googleVideoRedirectorSeeds[0])
	}
}

func TestBypassDomainSetAndIPCache(t *testing.T) {
	bypassCases := []string{
		"www.baidu.com",
		"upos-sz-mirrorcos.bilivideo.com",
		"api.biliapi.net",
		"v3-web.douyinvod.com",
		"chat.deepseek.com",
		"restapi.amap.com",
		"192.168.1.1",
		"10.0.0.5",
		"127.0.0.1",
		"foo.cn",
	}
	for _, h := range bypassCases {
		if !isDirectBypassTarget(h, defaultBlockedDomains) {
			t.Errorf("isDirectBypassTarget(%q) = false, want true", h)
		}
	}

	s := NewSOCKSServer(SOCKSConfig{Quiet: true})
	s.setBypassIP("www.baidu.com", "110.242.68.66")
	if got := s.cachedBypassIP("www.baidu.com"); got != "110.242.68.66" {
		t.Fatalf("cachedBypassIP = %q, want 110.242.68.66", got)
	}
	s.deleteBypassIP("www.baidu.com")
	if got := s.cachedBypassIP("www.baidu.com"); got != "" {
		t.Fatalf("cachedBypassIP after delete = %q, want empty", got)
	}
}

func TestPerformanceCacheOrderingAndNegativeCache(t *testing.T) {
	rc, err := OpenResolverCache(CacheConfig{
		CacheFile: filepath.Join(t.TempDir(), "ipcache.json"),
		TTL:       10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rc.Cache().SetResolved("cdn.example", []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"}, now)
	rc.Cache().Mark("cdn.example", "1.1.1.1", IPReachable, 95*time.Millisecond, "", now)
	rc.Cache().Mark("cdn.example", "2.2.2.2", IPReachable, 33*time.Millisecond, "", now)
	rc.Cache().Mark("cdn.example", "3.3.3.3", IPBlocked, 0, "timeout", now)
	// 4.4.4.4 stays IPUnknown.

	rec := rc.Cache().Record("cdn.example")
	cands := rec.Candidates(10*time.Minute, 60*time.Second, now)
	want := []string{"2.2.2.2", "1.1.1.1", "4.4.4.4"}
	if len(cands) != len(want) {
		t.Fatalf("Candidates = %v, want %v", cands, want)
	}
	for i := range want {
		if cands[i] != want[i] {
			t.Fatalf("Candidates[%d] = %q, want %q (full=%v)", i, cands[i], want[i], cands)
		}
	}

	// Negative cache: when all IPs for a domain are freshly blocked,
	// resolveBreakCandidates must return nil immediately (no DNS/probe stall).
	rc.Cache().SetResolved("blocked.example", []string{"20.205.243.166", "20.6.7.17"}, now)
	rc.Cache().Mark("blocked.example", "20.205.243.166", IPBlocked, 0, "timeout", now)
	rc.Cache().Mark("blocked.example", "20.6.7.17", IPBlocked, 0, "timeout", now)

	s := NewSOCKSServer(SOCKSConfig{
		Resolver:   rc,
		DNSServers: []string{"192.0.2.1"}, // unreachable RFC5737 IP: must NOT be queried
		DNSTimeout: 2 * time.Second,
		CacheTTL:   10 * time.Minute,
		Quiet:      true,
	})
	start := time.Now()
	got := s.resolveBreakCandidates("blocked.example", 443, false)
	elapsed := time.Since(start)
	if len(got) != 0 {
		t.Fatalf("resolveBreakCandidates(all-blocked) = %v, want empty", got)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("resolveBreakCandidates(all-blocked) took %v, expected immediate negative cache return", elapsed)
	}
}

func TestRaceTLSSingleShotFastPathAndDeadPortEarlyStop(t *testing.T) {
	// 1. Start a local TLS echo server that accepts any ClientHello and replies.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var accepts atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				if _, err := c.Read(buf); err == nil {
					_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00})
				}
			}(c)
		}
	}()

	rc, err := OpenResolverCache(CacheConfig{
		CacheFile: filepath.Join(t.TempDir(), "ipcache.json"),
		TTL:       10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := NewSOCKSServer(SOCKSConfig{
		Resolver:       rc,
		DialTimeout:    time.Second,
		TLSRaceTimeout: time.Second,
		CacheTTL:       10 * time.Minute,
		Quiet:          true,
	})
	rec := buildTestClientHelloRecord("fast.example")

	// Cold race with 2 strategies: primary (TLSVer0304) wins immediately before
	// the 200ms stagger, so only 1 connection is opened and real latency is recorded.
	conn, first, strat, err := s.raceTLS("fast.example", []string{"127.0.0.1"}, port, [][]byte{rec}, "fast.example", "foreign-frag", groupForeign.Strategies)
	if err != nil {
		t.Fatalf("raceTLS cold: %v", err)
	}
	_ = conn.Close()
	if len(first) == 0 || strat != TLSVer0304 {
		t.Fatalf("got strat=%q len(first)=%d, want %q", strat, len(first), TLSVer0304)
	}
	if got := accepts.Load(); got != 1 {
		t.Fatalf("staggered race opened %d connections, want 1", got)
	}
	cached := rc.Cache().Record("fast.example")
	if cached == nil || len(cached.IPs) != 1 || cached.IPs[0].Status != IPReachable || cached.IPs[0].LatencyMs <= 0 {
		t.Fatalf("winner latency not recorded properly: %+v", cached)
	}

	// 2. Dead TCP port (closed listener): raceTLS must stop after Wave 1
	// instead of retrying all 3 waves of groupForeign.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := deadLn.Addr().(*net.TCPAddr).Port
	_ = deadLn.Close()

	_, _, _, err = s.raceTLS("dead.example", []string{"127.0.0.1"}, deadPort, [][]byte{rec}, "dead.example", "foreign-frag", groupForeign.Strategies)
	if err == nil {
		t.Fatalf("raceTLS to closed port unexpectedly succeeded")
	}
	deadRec := rc.Cache().Record("dead.example")
	if deadRec == nil || len(deadRec.IPs) != 1 || deadRec.IPs[0].Status != IPBlocked {
		t.Fatalf("dead port IP not marked blocked: %+v", deadRec)
	}
}

func TestGitHubWebSeedsSkipBlockedEdge(t *testing.T) {
	if !IsGitHubWebDomain("github.com") || !IsGitHubWebDomain("www.github.com") {
		t.Fatalf("IsGitHubWebDomain should match github.com and www.github.com")
	}
	if IsGitHubWebDomain("api.github.com") || IsGitHubWebDomain("gist.github.com") {
		t.Fatalf("IsGitHubWebDomain must not match api/gist subdomains")
	}
	rc, err := OpenResolverCache(CacheConfig{
		CacheFile: filepath.Join(t.TempDir(), "ipcache.json"),
		TTL:       10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rc.Cache().SetResolved("github.com", []string{"57.155.223.240"}, now)
	rc.Cache().Mark("github.com", "57.155.223.240", IPBlocked, 0, "i/o timeout", now)

	s := NewSOCKSServer(SOCKSConfig{
		Resolver: rc,
		CacheTTL: 10 * time.Minute,
		Quiet:    true,
	})
	ips := s.resolveBreakCandidates("github.com", 443, false)
	if len(ips) < 3 {
		t.Fatalf("expected backup githubWebSeeds when 57.155.223.240 is blocked, got %v", ips)
	}
	for _, ip := range ips {
		if ip == "57.155.223.240" {
			t.Fatalf("freshly blocked IP 57.155.223.240 must be excluded from candidates: %v", ips)
		}
	}

	// Verify GitHub domains route to groupGitHub with SNI-split first (avoiding
	// GFW RST on single-record 0x0304 for raw.githubusercontent.com) and resolve
	// service-specific APAC/Fastly seed pools without matching copilot/viewscreen.
	for _, host := range []string{
		"github.com",
		"api.github.com",
		"codeload.github.com",
		"raw.githubusercontent.com",
		"github.githubassets.com",
	} {
		grp := domainGroupFor(host)
		if grp.Name != groupGitHub.Name {
			t.Fatalf("domainGroupFor(%q) = %q, want %q", host, grp.Name, groupGitHub.Name)
		}
		if len(grp.Strategies) == 0 || grp.Strategies[0] != TLSVer0304SNI {
			t.Fatalf("groupGitHub first strategy = %v, want %s", grp.Strategies, TLSVer0304SNI)
		}
		if seeds := s.resolveBreakCandidates(host, 443, false); len(seeds) < 4 {
			t.Fatalf("resolveBreakCandidates(%q) = %v, want >=4 curated seeds", host, seeds)
		}
	}
	for _, nonFastly := range []string{
		"copilot-proxy.githubusercontent.com",
		"viewscreen.githubusercontent.com",
	} {
		if seeds := githubSeedsFor(nonFastly); len(seeds) != 0 {
			t.Fatalf("githubSeedsFor(%q) = %v, want nil", nonFastly, seeds)
		}
	}
}

func TestRaceTLSHedgedIPFailoverAndPenalize(t *testing.T) {
	// Fast server on 127.0.0.1.
	fastLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fastLn.Close()
	port := fastLn.Addr().(*net.TCPAddr).Port

	var fastAccepts atomic.Int32
	go func() {
		for {
			c, err := fastLn.Accept()
			if err != nil {
				return
			}
			fastAccepts.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				if _, err := c.Read(buf); err == nil {
					_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00})
				}
			}(c)
		}
	}()

	// Slow/stalled server on ::1 or a second loopback? To avoid IPv6 dependency,
	// test hedging using an unreachable blackhole TEST-NET IP (192.0.2.1) as
	// ips[0] (stalls in TCP SYN) and fast 127.0.0.1 as ips[1].
	rc, err := OpenResolverCache(CacheConfig{
		CacheFile: filepath.Join(t.TempDir(), "ipcache.json"),
		TTL:       10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rc.Cache().SetResolved("hedge.example", []string{"192.0.2.1", "127.0.0.1"}, now)
	rc.Cache().Mark("hedge.example", "192.0.2.1", IPReachable, 80*time.Millisecond, "", now)
	rc.Cache().Mark("hedge.example", "127.0.0.1", IPReachable, 120*time.Millisecond, "", now)

	s := NewSOCKSServer(SOCKSConfig{
		Resolver:       rc,
		DialTimeout:    2 * time.Second,
		TLSRaceTimeout: 2 * time.Second,
		CacheTTL:       10 * time.Minute,
		Quiet:          true,
	})
	rec := buildTestClientHelloRecord("hedge.example")

	// 1. Stalled ips[0] (192.0.2.1) must hedge to ips[1] (127.0.0.1) around 250ms
	// instead of waiting 2s, and demote 192.0.2.1 so 127.0.0.1 sorts first next.
	start := time.Now()
	conn, first, strat, err := s.raceTLS("hedge.example", []string{"192.0.2.1", "127.0.0.1"}, port, [][]byte{rec}, "hedge.example", "foreign-frag", []TLSStrategy{TLSVer0304})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("hedged raceTLS failed: %v", err)
	}
	_ = conn.Close()
	if len(first) == 0 || strat != TLSVer0304 {
		t.Fatalf("got strat=%q len(first)=%d, want %q", strat, len(first), TLSVer0304)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("hedged raceTLS took %v, expected failover near 250ms", elapsed)
	}

	cands := rc.Cache().Record("hedge.example").Candidates(10*time.Minute, 60*time.Second, time.Now())
	if len(cands) == 0 || cands[0] != "127.0.0.1" {
		t.Fatalf("after hedged win, Candidates = %v, want 127.0.0.1 first", cands)
	}

	// 2. When ips[0] is fast (127.0.0.1), ips[1] must NOT be dialed.
	before := fastAccepts.Load()
	conn2, _, _, err := s.raceTLS("hedge.example", []string{"127.0.0.1", "192.0.2.1"}, port, [][]byte{rec}, "hedge.example", "foreign-frag", []TLSStrategy{TLSVer0304})
	if err != nil {
		t.Fatalf("fast primary raceTLS failed: %v", err)
	}
	_ = conn2.Close()
	if got := fastAccepts.Load() - before; got != 1 {
		t.Fatalf("fast primary opened %d connections, want 1", got)
	}
}

type fakeStreamConn struct {
	net.Conn
	writeToCalls    int
	readFromCalls   int
	closeWriteCalls int
	payload         []byte
}

func (f *fakeStreamConn) WriteTo(w io.Writer) (int64, error) {
	f.writeToCalls++
	n, err := w.Write(f.payload)
	return int64(n), err
}

func (f *fakeStreamConn) ReadFrom(r io.Reader) (int64, error) {
	f.readFromCalls++
	return io.Copy(io.Discard, r)
}

func (f *fakeStreamConn) CloseWrite() error {
	f.closeWriteCalls++
	return nil
}

func TestTrackedUpstreamConnForwardsStreamingInterfaces(t *testing.T) {
	s := NewSOCKSServer(SOCKSConfig{Quiet: true})
	inner := &fakeStreamConn{payload: bytes.Repeat([]byte("a"), 128*1024)}
	tracked := &trackedUpstreamConn{Conn: inner, server: s}

	var dst bytes.Buffer
	n, err := relayCopy(&dst, tracked)
	if err != nil {
		t.Fatalf("relayCopy WriteTo: %v", err)
	}
	if n != int64(len(inner.payload)) || inner.writeToCalls != 1 {
		t.Fatalf("n=%d writeToCalls=%d, want %d and 1", n, inner.writeToCalls, len(inner.payload))
	}

	n2, err := relayCopy(tracked, onlyReader{bytes.NewReader(inner.payload)})
	if err != nil {
		t.Fatalf("relayCopy ReadFrom: %v", err)
	}
	if n2 != int64(len(inner.payload)) || inner.readFromCalls != 1 {
		t.Fatalf("n2=%d readFromCalls=%d, want %d and 1", n2, inner.readFromCalls, len(inner.payload))
	}

	closeWrite(tracked)
	if inner.closeWriteCalls != 1 {
		t.Fatalf("closeWriteCalls=%d, want 1", inner.closeWriteCalls)
	}
}

func BenchmarkRelayTCP16MB(b *testing.B) {
	const totalBytes = 16 * 1024 * 1024
	chunk := bytes.Repeat([]byte("x"), 64*1024)

	b.SetBytes(totalBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ln1, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		ln2, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			ln1.Close()
			b.Fatal(err)
		}

		// Origin sends 16MB then closes.
		go func() {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			for rem := totalBytes; rem > 0; {
				n := len(chunk)
				if rem < n {
					n = rem
				}
				if _, err := c.Write(chunk[:n]); err != nil {
					return
				}
				rem -= n
			}
		}()

		// Proxy relays ln1 <-> ln2 using relayBidirectional.
		relayDone := make(chan struct{})
		go func() {
			defer close(relayDone)
			client, err := ln1.Accept()
			if err != nil {
				return
			}
			defer client.Close()
			setTCPNoDelay(client)
			up, err := net.Dial("tcp", ln2.Addr().String())
			if err != nil {
				return
			}
			defer up.Close()
			setTCPNoDelay(up)
			relayBidirectional(client, nil, up)
		}()

		c, err := net.Dial("tcp", ln1.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		got, err := io.Copy(io.Discard, c)
		c.Close()
		<-relayDone
		ln1.Close()
		ln2.Close()
		if err != nil || got != totalBytes {
			b.Fatalf("got=%d err=%v, want %d", got, err, totalBytes)
		}
	}
}
