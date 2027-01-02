package edgeway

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
		"<h2>Modes ",
		"<h2>Groups ",
		`<details class="section-collapse" id="domains">`,
		`<details class="section-collapse" id="ips">`,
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
		"<h2>Strategies ",
		"<h2>Upstreams ",
		"<h2>Groups ",
		`<details class="section-collapse" id="domains">`,
		`<details class="section-collapse" id="ips">`,
		`<th data-sort="num">Fail</th>`,
		`<th data-sort="num">Resp Bytes</th>`,
		`<details class="cell-details"><summary>x-web <span class="muted">(1)</span></summary>`,
		"<tfoot>\n<tr><th data-sort=\"text\">Domain</th>",
		"<tfoot>\n<tr><th data-sort=\"text\">IP</th><th data-sort=\"text\">Group</th>",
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

	// Domains table must be collapsed by default (no "open" attribute on #domains).
	if strings.Contains(body, `<details class="section-collapse" id="domains" open`) {
		t.Errorf("Domains section should be collapsed by default")
	}

	// Verify header nav order: #ips anchor appears to the left of Refresh.
	ipsLinkIdx := strings.Index(body, `<a href="#ips">IPs</a>`)
	refreshIdx := strings.Index(body, `<a href="/">Refresh</a>`)
	if ipsLinkIdx < 0 || refreshIdx < 0 || ipsLinkIdx >= refreshIdx {
		t.Errorf("expected #ips anchor before Refresh link (ips=%d, refresh=%d)", ipsLinkIdx, refreshIdx)
	}

	// Verify section order: Strategies, Upstreams, and Groups appear above Domains.
	stratIdx := strings.Index(body, "<h2>Strategies ")
	upIdx := strings.Index(body, "<h2>Upstreams ")
	grpIdx := strings.Index(body, "<h2>Groups ")
	domIdx := strings.Index(body, `<details class="section-collapse" id="domains">`)
	if stratIdx < 0 || upIdx < 0 || grpIdx < 0 || domIdx < 0 || stratIdx >= domIdx || upIdx >= domIdx || grpIdx >= domIdx {
		t.Errorf("expected Strategies (%d), Upstreams (%d), and Groups (%d) above Domains (%d)", stratIdx, upIdx, grpIdx, domIdx)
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

func TestWebDynamicSSLifecycleAndForcedFallback(t *testing.T) {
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

	const builtinHost = "api.openai.com"
	const customHost = "custom-ai.example.com"
	st, err := OpenState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	rc, err := OpenResolverCache(CacheConfig{Cache: st.Cache(), TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, h := range []string{builtinHost, customHost} {
		rc.Cache().SetResolved(h, []string{directHost}, now)
		rc.Cache().Mark(h, directHost, IPReachable, 5*time.Millisecond, "", now)
	}

	logs := NewMemLog(50, nil)
	web := NewWebServer(WebConfig{
		State:      st,
		Resolver:   rc,
		Stats:      st.Stats(),
		Logs:       logs,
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
	doTLS := func(host string) string {
		t.Helper()
		c := dialProxy(t, proxyAddr)
		defer c.Close()
		fmt.Fprintf(c, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\n\r\n", host, directPort, host, directPort)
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
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}

	// 1. Initially: no SS link -> gray disabled Start Shadowsocks button, no Policy row, traffic goes direct.
	html := getRoot()
	for _, want := range []string{"<h2>Settings</h2>", "SS Link", "Shadowsocks", "Forced fallback", "not configured", `class="disabled" disabled>Start Shadowsocks`, `action="/settings/ss"`, `action="/settings/forced"`} {
		if !strings.Contains(html, want) {
			t.Fatalf("initial / missing %q", want)
		}
	}
	if strings.Contains(html, `action="/settings/policy"`) {
		t.Fatalf("policy row should be removed from web UI")
	}
	if loc := postForm("/settings/ss", url.Values{"action": {"start"}}); !strings.Contains(loc, "error=") {
		t.Fatalf("start without SS link redirect = %q, want error=", loc)
	}
	if got := doTLS(builtinHost); got != "via-direct-break" {
		t.Fatalf("initial traffic = %q, want via-direct-break", got)
	}

	// 2. Save SS link -> starts immediately (ss_enabled defaults to true), password & IP redacted, built-in forced domain uses SS.
	maskedSS := "ss://aes-128-gcm@" + redactProxyAddr(ssAddr)
	loc := postForm("/settings/ss", url.Values{"action": {"set"}, "ss": {ssURI}})
	if !strings.Contains(loc, "msg=") || strings.Contains(loc, "live-secret") || strings.Contains(loc, url.QueryEscape(ssAddr)) || strings.Contains(loc, ssAddr) {
		t.Fatalf("set SS redirect = %q", loc)
	}
	html = getRoot()
	if !strings.Contains(html, "<b>running</b>") || !strings.Contains(html, maskedSS) || !strings.Contains(html, "Stop Shadowsocks") {
		t.Fatalf("after set SS, / missing running UI state with masked SS %q", maskedSS)
	}
	if strings.Contains(html, "live-secret") {
		t.Fatalf("/ leaked Shadowsocks password in HTML!")
	}
	if strings.Contains(html, ssAddr) {
		t.Fatalf("/ leaked Shadowsocks server address %q in HTML!", ssAddr)
	}
	if logsText := strings.Join(logs.Lines(), "\n"); strings.Contains(logsText, ssAddr) || !strings.Contains(logsText, maskedSS) {
		t.Fatalf("logs should mask SS address with %q, got:\n%s", maskedSS, logsText)
	}
	if got := doTLS(builtinHost); got != "via-shadowsocks" {
		t.Fatalf("after set SS, builtin forced host = %q, want via-shadowsocks", got)
	}
	if got := doTLS(customHost); got != "via-direct-break" {
		t.Fatalf("before adding custom host, traffic = %q, want via-direct-break", got)
	}

	// 3. Add custom domain to forced-fallback list -> immediately routes through SS; removing returns to direct.
	loc = postForm("/settings/forced", url.Values{"action": {"add"}, "domain": {"https://Custom-AI.Example.com/v1"}})
	if !strings.Contains(loc, "msg=") {
		t.Fatalf("add forced domain redirect = %q", loc)
	}
	if got := doTLS(customHost); got != "via-shadowsocks" {
		t.Fatalf("after adding custom forced host, traffic = %q, want via-shadowsocks", got)
	}
	loc = postForm("/settings/forced", url.Values{"action": {"remove"}, "domain": {customHost}})
	if !strings.Contains(loc, "msg=") {
		t.Fatalf("remove forced domain redirect = %q", loc)
	}
	if got := doTLS(customHost); got != "via-direct-break" {
		t.Fatalf("after removing custom forced host, traffic = %q, want via-direct-break", got)
	}

	// 4. Reject invalid SS link without disrupting existing SS.
	loc = postForm("/settings/ss", url.Values{"action": {"set"}, "ss": {"ss://DUMMY:bad@127.0.0.1:8388"}})
	if !strings.Contains(loc, "error=") {
		t.Fatalf("invalid SS redirect = %q, want error=", loc)
	}
	if got := doTLS(builtinHost); got != "via-shadowsocks" {
		t.Fatalf("after rejected SS update, traffic = %q, want via-shadowsocks", got)
	}

	// 5. Stop Shadowsocks -> direct traffic, stored SS link retained, button becomes enabled Start Shadowsocks.
	loc = postForm("/settings/ss", url.Values{"action": {"stop"}})
	if !strings.Contains(loc, "msg=") {
		t.Fatalf("stop SS redirect = %q", loc)
	}
	html = getRoot()
	if !strings.Contains(html, "<b>stopped</b>") || !strings.Contains(html, maskedSS) || !strings.Contains(html, `value="start"`) {
		t.Fatalf("after stop SS, / should retain masked stored link %q and show Start Shadowsocks", maskedSS)
	}
	if strings.Contains(html, ssAddr) {
		t.Fatalf("after stop SS, / leaked Shadowsocks server address %q in HTML!", ssAddr)
	}
	if got := doTLS(builtinHost); got != "via-direct-break" {
		t.Fatalf("after stopping SS, traffic = %q, want via-direct-break", got)
	}

	// 6. Start Shadowsocks using stored SS link -> resumes immediately without re-submitting URI.
	loc = postForm("/settings/ss", url.Values{"action": {"start"}})
	if !strings.Contains(loc, "msg=") {
		t.Fatalf("start stored SS redirect = %q", loc)
	}
	if got := doTLS(builtinHost); got != "via-shadowsocks" {
		t.Fatalf("after starting stored SS, traffic = %q, want via-shadowsocks", got)
	}

	// 7. Empty SS -> stops Shadowsocks and erases stored link; Start button turns gray disabled again.
	loc = postForm("/settings/ss", url.Values{"action": {"empty"}})
	if !strings.Contains(loc, "msg=") {
		t.Fatalf("empty SS redirect = %q", loc)
	}
	html = getRoot()
	if !strings.Contains(html, "not configured") || !strings.Contains(html, `class="disabled" disabled>Start Shadowsocks`) {
		t.Fatalf("after empty SS, / should show not configured and disabled Start Shadowsocks")
	}
	if got := doTLS(builtinHost); got != "via-direct-break" {
		t.Fatalf("after empty SS, traffic = %q, want via-direct-break", got)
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

func TestWebHidesCurlTestWhenConfigured(t *testing.T) {
	wHidden := NewWebServer(WebConfig{HideCurlTest: true})
	rec := httptest.NewRecorder()
	wHidden.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / (HideCurlTest=true) status = %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, `action="/test"`) || strings.Contains(body, "curl -x socks5h://") {
		t.Fatalf("HideCurlTest=true must omit curl test form and hint, got:\n%s", body)
	}
	if !strings.Contains(body, `action="/tools/edge-ips"`) || !strings.Contains(body, "Update Edge IPs") {
		t.Fatalf("HideCurlTest=true must still render Update Edge IPs tool")
	}

	wShown := NewWebServer(WebConfig{HideCurlTest: false})
	rec2 := httptest.NewRecorder()
	wShown.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET / (HideCurlTest=false) status = %d", rec2.Code)
	}
	if !strings.Contains(rec2.Body.String(), `action="/test"`) || !strings.Contains(rec2.Body.String(), "curl -x socks5h://") {
		t.Fatalf("HideCurlTest=false should render curl test form and hint on desktop")
	}
}

func TestWebHeaderVersionMetaTooltipsAndSortableTables(t *testing.T) {
	st := newStats("")
	st.Record("github.com", "github-web", "tls0304-sni", "140.82.112.4", true, 12*time.Millisecond, "")
	st.RecordVisitMode(ModeBreak, "github.com", "github-web", "direct", "140.82.112.4", true, 25*time.Millisecond, "")
	st.RecordTraffic(ModeBreak, "github.com", "github-web", "direct", "140.82.112.4", 1024, 4096)

	w := NewWebServer(WebConfig{
		Version: "1.2.5",
		Stats:   st,
		Logs:    NewMemLog(10, nil),
	})

	rec := httptest.NewRecorder()
	w.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"<title>edgeway v1.2.5</title>",
		`<h1>edgeway <span class="ver">v1.2.5</span></h1>`,
		`<span>Started: <time class="local-ts" datetime="`,
		"<span>Render time: ",
		`<h2>Strategies <span class="hint">TLS framing · click headers to sort</span></h2>`,
		`<h2>Groups <span class="hint">domain groups · click headers to sort</span></h2>`,
		`<th data-sort="text">Strategy</th>`,
		`<th data-sort="text">Group</th>`,
		`class="tip"`,
		`title="GitHub web, API, git, and raw/assets traffic`,
		`.status-err { color: var(--err-text); }`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET / missing %q", want)
		}
	}
	if strings.Contains(body, "Updated:") || strings.Contains(body, "Rendered:") {
		t.Errorf("GET / should no longer render old Updated:/Rendered: labels")
	}

	recLogs := httptest.NewRecorder()
	w.Handler().ServeHTTP(recLogs, httptest.NewRequest(http.MethodGet, "/logs", nil))
	if recLogs.Code != http.StatusOK {
		t.Fatalf("GET /logs status = %d", recLogs.Code)
	}
	logsBody := recLogs.Body.String()
	for _, want := range []string{
		"<title>edgeway logs v1.2.5</title>",
		`<h1>edgeway logs <span class="ver">v1.2.5</span></h1>`,
		`<span>Started: <time class="local-ts" datetime="`,
		"<span>Render time: ",
	} {
		if !strings.Contains(logsBody, want) {
			t.Errorf("GET /logs missing %q", want)
		}
	}
	if strings.Contains(logsBody, "Rendered:") {
		t.Errorf("GET /logs should no longer render old Rendered: label")
	}
}

func TestWebWriteActionsRequireLoopbackIP(t *testing.T) {
	logs := NewMemLog(10, nil)
	_, _ = io.WriteString(logs, "keep-this-log\n")
	st := newStats("")
	st.RecordVisitMode(ModeBreak, "x.com", "x-web", "direct", "172.64.150.129", true, 10*time.Millisecond, "")
	rc, err := OpenResolverCache(CacheConfig{Cache: newIPCache(""), TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	rc.Cache().SetResolved("example.com", []string{"93.184.216.34"}, time.Now())

	srv := NewSOCKSServer(SOCKSConfig{Addr: "127.0.0.1:1080", Quiet: true})
	w := NewWebServer(WebConfig{
		Proxy:    srv,
		Resolver: rc,
		Stats:    st,
		Logs:     logs,
	})

	// Unit check on address parsing.
	for addr, want := range map[string]bool{
		"127.0.0.1:54321":         true,
		"127.0.0.1":               true,
		"[::ffff:127.0.0.1]:8080": true,
		"[::1]:8080":              true,
		"192.168.1.50:54321":      false,
		"10.0.0.2:54321":          false,
		"192.0.2.1:1234":          false,
		"localhost:54321":         false,
		"127.0.0.1.evil.com:80":   false,
		"":                        false,
	} {
		if got := isLoopbackRemoteAddr(addr); got != want {
			t.Errorf("isLoopbackRemoteAddr(%q) = %v, want %v", addr, got, want)
		}
	}

	// Non-loopback clients can still read GET / and GET /logs.
	for _, path := range []string{"/", "/logs"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "192.168.1.50:44444"
		rec := httptest.NewRecorder()
		w.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("non-loopback GET %s status = %d, want 200", path, rec.Code)
		}
	}

	// Non-loopback clients are blocked on every write route even with spoofed headers.
	writePaths := []string{
		"/logs/clear",
		"/test",
		"/tools/edge-ips",
		"/tools/fb-edges",
		"/wifi",
		"/stats/reset",
		"/cache/clear",
		"/settings/ss",
		"/settings/forced",
		"/settings/listen",
		"/settings/region",
	}
	for _, path := range writePaths {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			req := httptest.NewRequest(method, path, strings.NewReader("action=clear&region=overseas&listen=0.0.0.0:9999"))
			req.RemoteAddr = "192.168.1.50:44444"
			req.Host = "127.0.0.1:1080"
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Forwarded-For", "127.0.0.1")
			req.Header.Set("X-Real-IP", "127.0.0.1")
			rec := httptest.NewRecorder()
			w.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("non-loopback %s %s status = %d, want 403", method, path, rec.Code)
			}
		}
	}

	// Verify no state was mutated.
	if len(logs.Lines()) != 1 {
		t.Fatalf("logs mutated by non-loopback POST: %v", logs.Lines())
	}
	if st.DomainRate("x.com").Visits != 1 {
		t.Fatalf("stats mutated by non-loopback POST")
	}
	if rc.Cache().Record("example.com") == nil {
		t.Fatalf("cache mutated by non-loopback POST")
	}
	if srv.Region() != RegionChina || srv.ListenAddr() != "127.0.0.1:1080" {
		t.Fatalf("proxy settings mutated by non-loopback POST: region=%s listen=%s", srv.Region(), srv.ListenAddr())
	}

	// Loopback POST succeeds and clears logs.
	okReq := httptest.NewRequest(http.MethodPost, "/logs/clear", nil)
	okReq.RemoteAddr = "127.0.0.1:55555"
	okRec := httptest.NewRecorder()
	w.Handler().ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusSeeOther {
		t.Fatalf("loopback POST /logs/clear status = %d, want 303", okRec.Code)
	}
	if len(logs.Lines()) != 0 {
		t.Fatalf("loopback POST /logs/clear did not clear logs: %v", logs.Lines())
	}

	// IPv4-mapped IPv6 loopback POST also succeeds.
	okReq2 := httptest.NewRequest(http.MethodPost, "/settings/region", strings.NewReader("region=china"))
	okReq2.RemoteAddr = "[::ffff:127.0.0.1]:55556"
	okReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okRec2 := httptest.NewRecorder()
	w.Handler().ServeHTTP(okRec2, okReq2)
	if okRec2.Code != http.StatusSeeOther {
		t.Fatalf("ipv4-mapped loopback POST /settings/region status = %d, want 303", okRec2.Code)
	}
}

