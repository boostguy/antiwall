package aaw

import (
	"bufio"
	"bytes"
	"crypto/tls"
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

func newTestWebServer(t *testing.T, socksAddr string) *WebServer {
	t.Helper()
	host, port, err := SplitHostPortDefault(socksAddr, 1080)
	if err != nil {
		t.Fatal(err)
	}
	return NewWebServer(WebConfig{SOCKSHost: host, SOCKSPort: port})
}

func postTestForm(w *WebServer, target string) *httptest.ResponseRecorder {
	form := url.Values{"target": {target}}
	req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	w.test(rec, req)
	return rec
}

func flashFrom(t *testing.T, rec *httptest.ResponseRecorder) (key, msg string) {
	t.Helper()
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusSeeOther)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("Location: %v", err)
	}
	q := loc.Query()
	if v := q.Get("msg"); v != "" {
		return "msg", v
	}
	return "error", q.Get("error")
}

func TestWebTestThroughSOCKS(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Server", "test-backend")
		_, _ = io.WriteString(rw, "hello from backend")
	}))
	defer backend.Close()

	// The fake SOCKS5 proxy ignores the requested target and always connects
	// to backend, which lets the test claim to reach names like x.com.
	proxyAddr, _ := startSOCKS5Proxy(t, "", "", backend.Listener.Addr().String())
	w := newTestWebServer(t, proxyAddr)

	rec := postTestForm(w, "http://x.com/")
	key, msg := flashFrom(t, rec)
	if key != "msg" {
		t.Fatalf("key = %q, message = %q", key, msg)
	}
	for _, want := range []string{"http://x.com/ via socks5h://" + proxyAddr, "200 OK", "server: test-backend", "18 bytes"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q missing %q", msg, want)
		}
	}
}

func TestWebTestReportsHTTPErrorStatus(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Error(rw, "nope", http.StatusBadGateway)
	}))
	defer backend.Close()

	proxyAddr, _ := startSOCKS5Proxy(t, "", "", backend.Listener.Addr().String())
	w := newTestWebServer(t, proxyAddr)

	rec := postTestForm(w, "http://x.com/")
	key, msg := flashFrom(t, rec)
	if key != "error" {
		t.Fatalf("key = %q, want error (message %q)", key, msg)
	}
	if !strings.Contains(msg, "502 Bad Gateway") {
		t.Errorf("message %q missing status", msg)
	}
}

func TestWebTestRejectsInvalidTarget(t *testing.T) {
	w := newTestWebServer(t, "127.0.0.1:1080")
	for _, target := range []string{"ftp://x.com/", "not a url", "https://"} {
		rec := postTestForm(w, target)
		key, msg := flashFrom(t, rec)
		if key != "error" || !strings.Contains(msg, "invalid target") {
			t.Errorf("%q: key=%q msg=%q", target, key, msg)
		}
	}
}

func TestWebTestRejectsGet(t *testing.T) {
	w := newTestWebServer(t, "127.0.0.1:1080")
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	w.test(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
}

func TestWebIndexRendersStatsAndCurlTest(t *testing.T) {
	st, err := OpenStats(filepath.Join(t.TempDir(), "stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	st.RecordVisitMode(ModeBypass, "www.baidu.com", "bypass-direct", "direct", "110.242.68.66", true, 25*time.Millisecond, "")
	st.RecordTraffic(ModeBypass, "www.baidu.com", "bypass-direct", "direct", "110.242.68.66", 100, 500)
	st.RecordVisitMode(ModeBreak, "www.google.com", "google-web", "direct", "142.251.153.2", true, 150*time.Millisecond, "")

	w := NewWebServer(WebConfig{Stats: st, SOCKSHost: "127.0.0.1", SOCKSPort: 1080, PolicyMode: PolicyWork})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	w.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		`action="/test"`,
		"Test via SOCKS5",
		"curl -x socks5h://127.0.0.1:1080",
		"<h2>Modes</h2>",
		"<h2>Domains</h2>",
		"<h2>Policies</h2>",
		"<h2>IPs</h2>",
		"www.baidu.com",
		"www.google.com",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("index (/) HTML missing %q", want)
		}
	}

	// Unknown paths must still return 404.
	nfReq := httptest.NewRequest(http.MethodGet, "/does-not-exist", nil)
	nfRec := httptest.NewRecorder()
	w.Handler().ServeHTTP(nfRec, nfReq)
	if nfRec.Code != http.StatusNotFound {
		t.Fatalf("/does-not-exist status = %d, want 404", nfRec.Code)
	}
}

func TestWebStatsPlainHTML(t *testing.T) {
	st, err := OpenStats(filepath.Join(t.TempDir(), "stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	st.Record("x.com", "x-web", "tls-ver-0304", "172.64.150.129", true, 65*time.Millisecond, "")
	st.Record("x.com", "x-web", "tls-frag-sni", "172.64.150.129", false, 120*time.Millisecond, "reset")
	st.RecordVisitMode(ModeBreak, "x.com", "x-web", "direct", "172.64.150.129", true, 65*time.Millisecond, "")
	st.RecordVisitMode(ModeBreak, "rr5---sn-oji3bc-5j.googlevideo.com", "youtube-video", "direct", "120.232.234.67", true, 78*time.Millisecond, "")
	st.RecordVisitMode(ModeFallback, "blocked.example", "foreign-frag", "upstream socks5://127.0.0.1:12334", "blocked.example:443", false, 0, "timeout")

	w := NewWebServer(WebConfig{Stats: st, SOCKSHost: "127.0.0.1", SOCKSPort: 1080})
	req := httptest.NewRequest(http.MethodGet, "/stats", nil)
	rec := httptest.NewRecorder()
	w.statsPlain(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`<a href="#ips">IPs</a>`,
		`<section id="ips">`,
		"<h2>Strategies</h2>",
		"<h2>Upstreams</h2>",
		"<h2>Domains</h2>",
		"<h2>Policies</h2>",
		"<h2>IPs</h2>",
		"<tfoot>\n<tr><th>Domain</th>",
		"<tfoot>\n<tr><th>IP</th><th>Domain(s)</th>",
		"x.com",
		"x-web",
		"172.64.150.129",
		"youtube-video",
		"120.232.234.67",
		"rr5---sn-oji3bc-5j.googlevideo.com",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("plain stats HTML missing %q\nbody:\n%s", want, body)
		}
	}

	// Verify header nav order: #ips anchor appears to the left of Refresh.
	ipsLinkIdx := strings.Index(body, `<a href="#ips">IPs</a>`)
	refreshIdx := strings.Index(body, `<a href="/">Refresh</a>`)
	if ipsLinkIdx < 0 || refreshIdx < 0 || ipsLinkIdx >= refreshIdx {
		t.Errorf("expected #ips anchor before Refresh link (ips=%d, refresh=%d)", ipsLinkIdx, refreshIdx)
	}

	// Verify section order: Strategies, Upstreams, and Policies appear above Domains.
	stratIdx := strings.Index(body, "<h2>Strategies</h2>")
	upIdx := strings.Index(body, "<h2>Upstreams</h2>")
	polIdx := strings.Index(body, "<h2>Policies</h2>")
	domIdx := strings.Index(body, "<h2>Domains</h2>")
	if stratIdx < 0 || upIdx < 0 || polIdx < 0 || domIdx < 0 || stratIdx >= domIdx || upIdx >= domIdx || polIdx >= domIdx {
		t.Errorf("expected Strategies (%d), Upstreams (%d), and Policies (%d) above Domains (%d)", stratIdx, upIdx, polIdx, domIdx)
	}
}

func TestMemLogRingBuffer(t *testing.T) {
	var sink bytes.Buffer
	ml := NewMemLog(3, &sink)
	if ml.MaxLines() != 3 {
		t.Fatalf("MaxLines = %d, want 3", ml.MaxLines())
	}
	_, _ = io.WriteString(ml, "line-1\nline-2\n")
	_, _ = io.WriteString(ml, "line-")
	_, _ = io.WriteString(ml, "3\nline-4\nline-5\n")

	lines := ml.Lines()
	want := []string{"line-3", "line-4", "line-5"}
	if len(lines) != len(want) {
		t.Fatalf("len(Lines) = %d (%v), want %d", len(lines), lines, len(want))
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("Lines[%d] = %q, want %q", i, lines[i], want[i])
		}
	}
	if !strings.Contains(sink.String(), "line-1") || !strings.Contains(sink.String(), "line-5") {
		t.Errorf("sink did not receive all lines: %q", sink.String())
	}

	ml.Clear()
	if got := ml.Lines(); len(got) != 0 {
		t.Fatalf("after Clear, Lines = %v, want empty", got)
	}

	// Disabled cap (max <= 0) should not retain lines in memory.
	disabled := NewMemLog(0, nil)
	_, _ = io.WriteString(disabled, "ignored\n")
	if got := disabled.Lines(); len(got) != 0 {
		t.Fatalf("disabled MemLog retained %v", got)
	}
}

func TestWebServedOnProxyPort(t *testing.T) {
	st, err := OpenStats(filepath.Join(t.TempDir(), "stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	st.RecordVisitMode(ModeBreak, "x.com", "x-web", "direct", "172.64.150.129", true, 55*time.Millisecond, "")

	logs := NewMemLog(10, nil)
	_, _ = io.WriteString(logs, "2026/01/01 00:00:00 socks: x.com x-web reached, done\n")

	web := NewWebServer(WebConfig{
		Stats:      st,
		Logs:       logs,
		PolicyMode: PolicyWork,
		Upstream:   "ss://aes-128-gcm@1.2.3.4:8388",
	})
	proxyAddr := startRelayServer(t, SOCKSConfig{
		WebHandler: web.Handler(),
	})

	// 1. Origin-form GET /logs directly on the proxy port.
	resp, err := http.Get("http://" + proxyAddr + "/logs")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "x.com x-web reached") {
		t.Fatalf("GET /logs status=%d body=%q", resp.StatusCode, body)
	}

	// 2. Self-targeted absolute-form GET http://<proxyAddr>/stats (browser with HTTP proxy set).
	c := dialProxy(t, proxyAddr)
	defer c.Close()
	fmt.Fprintf(c, "GET http://%s/stats HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", proxyAddr, proxyAddr)
	resp2, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(body2), "172.64.150.129") {
		t.Fatalf("absolute-form /stats status=%d body=%q", resp2.StatusCode, body2)
	}

	// 3. POST /logs/clear clears the memory log.
	clearReq, _ := http.NewRequest(http.MethodPost, "http://"+proxyAddr+"/logs/clear", nil)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	clearResp, err := client.Do(clearReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = clearResp.Body.Close()
	if clearResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /logs/clear status = %d, want 303", clearResp.StatusCode)
	}
	if len(logs.Lines()) != 0 {
		t.Fatalf("logs not cleared: %v", logs.Lines())
	}

	// 4. Requests targeting ANOTHER localhost backend port still proxy normally.
	backend := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "other-local-backend")
	}))
	defer backend.Close()
	c3 := dialProxy(t, proxyAddr)
	defer c3.Close()
	bHost := strings.TrimPrefix(backend.URL, "http://")
	fmt.Fprintf(c3, "GET %s/ping HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", backend.URL, bHost)
	resp3, err := http.ReadResponse(bufio.NewReader(c3), nil)
	if err != nil {
		t.Fatal(err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || string(body3) != "other-local-backend" {
		t.Fatalf("proxy to other localhost port status=%d body=%q", resp3.StatusCode, body3)
	}
}

func TestWebDynamicPolicyAndSSStartStop(t *testing.T) {
	directBackend := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "via-direct-break")
	}))
	defer directBackend.Close()
	directHost, directPort, err := net.SplitHostPort(strings.TrimPrefix(directBackend.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}

	ssBackend := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "via-shadowsocks")
	}))
	defer ssBackend.Close()
	ssAddr, _ := startOfficialShadowsocksServer(t, "live-secret", strings.TrimPrefix(ssBackend.URL, "https://"))
	ssURI := "ss://aes-128-gcm:live-secret@" + ssAddr

	const workHost = "api.openai.com"
	st, err := OpenState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	rc, err := OpenResolverCache(CacheConfig{Cache: st.Cache(), TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rc.Cache().SetResolved(workHost, []string{directHost}, now)
	rc.Cache().Mark(workHost, directHost, IPReachable, 5*time.Millisecond, "", now)

	logs := NewMemLog(50, nil)
	web := NewWebServer(WebConfig{
		Resolver:   rc,
		Stats:      st.Stats(),
		Logs:       logs,
		PolicyMode: PolicyNone,
		StateFile:  st.Path(),
		AutoUpdate: false,
		CacheTTL:   10 * time.Minute,
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewSOCKSServer(SOCKSConfig{
		Resolver:     rc,
		PolicyMode:   PolicyNone,
		CacheTTL:     10 * time.Minute,
		DialTimeout:  2 * time.Second,
		HelloTimeout: 2 * time.Second,
		WebHandler:   web.Handler(),
		LogWriter:    logs,
		Quiet:        true,
	})
	web.SetProxy(srv)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	proxyAddr := ln.Addr().String()

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	postForm := func(path string, vals url.Values) string {
		t.Helper()
		resp, err := noRedirect.PostForm("http://"+proxyAddr+path, vals)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s status = %d, want 303", path, resp.StatusCode)
		}
		return resp.Header.Get("Location")
	}
	getRoot := func() string {
		t.Helper()
		resp, err := http.Get("http://" + proxyAddr + "/")
		if err != nil {
			t.Fatalf("GET /: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	doTLS := func() string {
		t.Helper()
		c := dialProxy(t, proxyAddr)
		defer c.Close()
		fmt.Fprintf(c, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\n\r\n", workHost, directPort, workHost, directPort)
		br := bufio.NewReader(c)
		if stLine := readConnectReply(t, br); !strings.Contains(stLine, "200") {
			t.Fatalf("CONNECT status = %q", stLine)
		}
		tc := tls.Client(c, &tls.Config{ServerName: workHost, InsecureSkipVerify: true})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("TLS handshake: %v", err)
		}
		fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", workHost)
		resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}

	// 1. Initially: policy=none, ss=stopped -> settings shown on /, traffic goes direct.
	html := getRoot()
	for _, want := range []string{"<h2>Settings</h2>", "Shadowsocks (-ss)", "stopped", "State file (-state)", "Memory log (-log)", `action="/settings/policy"`, `action="/settings/ss"`} {
		if !strings.Contains(html, want) {
			t.Fatalf("initial / missing %q", want)
		}
	}
	if got := doTLS(); got != "via-direct-break" {
		t.Fatalf("initial traffic = %q, want via-direct-break", got)
	}

	// 2. Dynamically start SS via web UI -> running, password redacted, still direct under policy=none.
	loc := postForm("/settings/ss", url.Values{"ss": {ssURI}})
	if !strings.Contains(loc, "msg=") || strings.Contains(loc, "live-secret") {
		t.Fatalf("start SS redirect = %q", loc)
	}
	html = getRoot()
	if !strings.Contains(html, "<b>running</b>") || !strings.Contains(html, ssAddr) {
		t.Fatalf("after start SS, / missing running status: %s", html)
	}
	if strings.Contains(html, "live-secret") {
		t.Fatalf("/ leaked Shadowsocks password in HTML!")
	}
	if got := doTLS(); got != "via-direct-break" {
		t.Fatalf("under policy=none with SS running, traffic = %q, want via-direct-break", got)
	}

	// 3. Switch policy -> work via web UI: must apply immediately to next connection!
	loc = postForm("/settings/policy", url.Values{"policy": {"work"}})
	if !strings.Contains(loc, "msg=") {
		t.Fatalf("switch policy=work redirect = %q", loc)
	}
	if got := doTLS(); got != "via-shadowsocks" {
		t.Fatalf("after switching to policy=work, traffic = %q, want via-shadowsocks", got)
	}

	// 4. Switch policy -> none via web UI: must apply immediately!
	loc = postForm("/settings/policy", url.Values{"policy": {"none"}})
	if !strings.Contains(loc, "msg=") {
		t.Fatalf("switch policy=none redirect = %q", loc)
	}
	if got := doTLS(); got != "via-direct-break" {
		t.Fatalf("after switching back to policy=none, traffic = %q, want via-direct-break", got)
	}

	// 5. Switch back to work, then submit invalid SS URI -> error flash, existing SS stays intact.
	_ = postForm("/settings/policy", url.Values{"policy": {"work"}})
	loc = postForm("/settings/ss", url.Values{"ss": {"ss://DUMMY:bad@127.0.0.1:8388"}})
	if !strings.Contains(loc, "error=") {
		t.Fatalf("invalid SS redirect = %q, want error=", loc)
	}
	if got := doTLS(); got != "via-shadowsocks" {
		t.Fatalf("after rejected SS update, traffic = %q, want via-shadowsocks", got)
	}

	// 6. Dynamically stop SS via web UI -> stopped immediately, traffic returns to direct.
	loc = postForm("/settings/ss", url.Values{"action": {"stop"}})
	if !strings.Contains(loc, "msg=") {
		t.Fatalf("stop SS redirect = %q", loc)
	}
	html = getRoot()
	if !strings.Contains(html, "<b>stopped</b>") {
		t.Fatalf("after stop SS, / missing stopped status")
	}
	if got := doTLS(); got != "via-direct-break" {
		t.Fatalf("after stopping SS, traffic = %q, want via-direct-break", got)
	}
}

func TestWebDynamicListenAddrToggle(t *testing.T) {
	web := NewWebServer(WebConfig{SOCKSHost: "127.0.0.1", SOCKSPort: 1080})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewSOCKSServer(SOCKSConfig{
		Addr:         ln.Addr().String(),
		WebHandler:   web.Handler(),
		HelloTimeout: 2 * time.Second,
		Quiet:        true,
	})
	web.SetProxy(srv)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	localAddr := "127.0.0.1:" + portStr
	lanAddr := "0.0.0.0:" + portStr
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Switch 127.0.0.1:<port> -> 0.0.0.0:<port> live via POST /settings/listen.
	resp, err := noRedirect.PostForm("http://"+localAddr+"/settings/listen", url.Values{"listen": {lanAddr}})
	if err != nil {
		t.Fatalf("POST /settings/listen -> 0.0.0.0: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "msg=") {
		t.Fatalf("unexpected response: %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !srv.AllowLAN() || srv.ListenAddr() != lanAddr {
		t.Fatalf("after switch to LAN: AllowLAN=%v ListenAddr=%q, want true %q", srv.AllowLAN(), srv.ListenAddr(), lanAddr)
	}

	// 2. Web UI must still respond on 127.0.0.1:<port> and show 0.0.0.0:<port>.
	getResp, err := http.Get("http://" + localAddr + "/")
	if err != nil {
		t.Fatalf("GET / after rebind to 0.0.0.0: %v", err)
	}
	body, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if !strings.Contains(string(body), lanAddr) || !strings.Contains(string(body), "Wi-Fi / LAN shared") {
		t.Fatalf("GET / missing LAN listen state:\n%s", string(body))
	}

	// 3. Switch back 0.0.0.0:<port> -> 127.0.0.1:<port> live.
	resp2, err := noRedirect.PostForm("http://"+localAddr+"/settings/listen", url.Values{"listen": {localAddr}})
	if err != nil {
		t.Fatalf("POST /settings/listen -> 127.0.0.1: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusSeeOther || !strings.Contains(resp2.Header.Get("Location"), "msg=") {
		t.Fatalf("unexpected response: %d loc=%q", resp2.StatusCode, resp2.Header.Get("Location"))
	}
	if srv.AllowLAN() || srv.ListenAddr() != localAddr {
		t.Fatalf("after switch back to local: AllowLAN=%v ListenAddr=%q, want false %q", srv.AllowLAN(), srv.ListenAddr(), localAddr)
	}

	// 4. Verify isSelfWebRequest accepts LAN IP matching the connection's local address.
	lanLocal := &net.TCPAddr{IP: net.ParseIP("192.168.1.190"), Port: 1080}
	reqLAN := httptest.NewRequest(http.MethodGet, "/", nil)
	reqLAN.Host = "192.168.1.190:1080"
	if !isSelfWebRequest(reqLAN, lanLocal) {
		t.Fatalf("isSelfWebRequest rejected origin-form LAN web UI request")
	}
	reqOtherPort := httptest.NewRequest(http.MethodGet, "http://192.168.1.190:8080/api", nil)
	if isSelfWebRequest(reqOtherPort, lanLocal) {
		t.Fatalf("isSelfWebRequest falsely matched different port on LAN IP")
	}
}

func TestWebHidesSystemProxyWhenConfigured(t *testing.T) {
	wHidden := NewWebServer(WebConfig{HideSystemProxy: true})
	rec := httptest.NewRecorder()
	wHidden.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / (HideSystemProxy=true) status = %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "System proxy") || strings.Contains(body, `action="/wifi"`) {
		t.Fatalf("HideSystemProxy=true must omit System proxy section, got:\n%s", body)
	}

	wShown := NewWebServer(WebConfig{HideSystemProxy: false})
	rec2 := httptest.NewRecorder()
	wShown.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET / (HideSystemProxy=false) status = %d", rec2.Code)
	}
	if !strings.Contains(rec2.Body.String(), "System proxy") {
		t.Fatalf("HideSystemProxy=false should render System proxy section on desktop")
	}
}
