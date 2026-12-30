package edgeway

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFindFacebookEdgesAndSeedCache(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	opts := DefaultFBEdgeOptions()
	opts.UseDNS = false
	opts.ScanCIDRs = false
	opts.ExtraIPs = []string{host}
	opts.Port = port
	opts.IncludeV6 = false
	opts.CheckLocalIPv6 = false
	opts.InsecureSkipVerify = true
	opts.TCPTimeout = time.Second
	opts.TLSTimeout = 2 * time.Second
	opts.LogWriter = &logBuf

	rep := FindFacebookEdges(context.Background(), opts)
	if rep.Candidates != 1 || rep.TCPReachable != 1 || len(rep.Edges) != 1 {
		t.Fatalf("unexpected report: %+v (log=%s)", rep, logBuf.String())
	}
	if rep.Edges[0].IP != host || !strings.Contains(rep.Edges[0].HTTPStatus, "200") {
		t.Fatalf("unexpected edge: %+v", rep.Edges[0])
	}
	if !strings.Contains(rep.Summary(), host) || !strings.Contains(rep.ShortSummary(), host) {
		t.Fatalf("summaries missing IP: %q / %q", rep.Summary(), rep.ShortSummary())
	}

	st, err := OpenState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if n := SeedFacebookEdgesIntoCache(st.Cache(), rep.Edges); n != 1 {
		t.Fatalf("SeedFacebookEdgesIntoCache = %d, want 1", n)
	}
	if rec := st.Cache().Record("www.facebook.com"); rec == nil || len(rec.IPs) != 1 || rec.IPs[0].IP != host {
		t.Fatalf("seeded cache record = %+v", rec)
	}
}

func TestWebIndexContainsUpdateEdgeIPsButton(t *testing.T) {
	w := NewWebServer(WebConfig{SOCKSHost: "127.0.0.1", SOCKSPort: 1080})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	w.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, `action="/tools/edge-ips"`) || !strings.Contains(body, "Update Edge IPs") {
		t.Fatalf("GET / missing Update Edge IPs button")
	}
	if !strings.Contains(body, "grouped cached") {
		t.Fatalf("GET / missing generalized Update Edge IPs description")
	}
}

func TestCollectEdgeGroupsGroupingAndFiltering(t *testing.T) {
	st, err := OpenState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// Cached domains across multiple providers + bypass/forced domains.
	st.Cache().SetResolved("www.youtube.com", []string{"142.250.1.1"}, now)
	st.Cache().SetResolved("fonts.googleapis.com", []string{"142.250.1.2"}, now)
	st.Cache().SetResolved("api.x.com", []string{"104.244.42.1"}, now)
	st.Cache().SetResolved("pbs.twimg.com", []string{"104.244.42.2"}, now)
	st.Cache().SetResolved("www.baidu.com", []string{"220.181.38.148"}, now)   // domestic bypass -> skip
	st.Cache().SetResolved("mail.proton.me", []string{"185.70.42.12"}, now)    // forced fallback -> skip
	st.Cache().SetResolved("1.1.1.1", []string{"1.1.1.1"}, now)                // IP literal -> skip
	st.Cache().SetResolved("cached-only.example.org", []string{"93.184.216.34"}, now)

	// Failed domains recorded in Stats (ordered by failure count).
	st.Stats().RecordVisitMode(ModeBreak, "fail-more.example.net", "", "", "", false, 10*time.Millisecond, "timeout")
	st.Stats().RecordVisitMode(ModeBreak, "fail-more.example.net", "", "", "", false, 10*time.Millisecond, "timeout")
	st.Stats().RecordVisitMode(ModeBreak, "fail-once.example.net", "", "", "", false, 10*time.Millisecond, "timeout")
	st.Stats().RecordVisitMode(ModeBreak, "ok-only.example.net", "", "", "", true, 10*time.Millisecond, "")
	st.Stats().RecordVisitMode(ModeBreak, "static.xx.fbcdn.net", "", "", "", false, 10*time.Millisecond, "timeout")
	st.Stats().RecordVisitMode(ModeBreak, "openai.com", "", "", "", false, 10*time.Millisecond, "timeout") // forced fallback -> skip

	opts := DefaultEdgeUpdateOptions()
	opts.Cache = st.Cache()
	opts.Stats = st.Stats()
	groups := collectEdgeGroups(opts)

	byName := make(map[string]edgeDomainGroup, len(groups))
	var order []string
	for _, g := range groups {
		byName[g.name] = g
		order = append(order, g.name)
	}

	// Required groups must exist.
	for _, want := range []string{"facebook", "fbcdn", "google", "x", "fail-more.example.net", "fail-once.example.net", "cached-only.example.org"} {
		if _, ok := byName[want]; !ok {
			t.Fatalf("missing expected group %q in %v", want, order)
		}
	}
	// Skipped domains must NOT appear.
	for _, unwanted := range []string{"www.baidu.com", "mail.proton.me", "openai.com", "1.1.1.1", "ok-only.example.net"} {
		if _, ok := byName[unwanted]; ok {
			t.Fatalf("unexpected group %q present in %v", unwanted, order)
		}
	}
	// Google group should contain both youtube and googleapis.
	googleGroup := byName["google"]
	if !strings.Contains(strings.Join(googleGroup.domains, ","), "www.youtube.com") ||
		!strings.Contains(strings.Join(googleGroup.domains, ","), "fonts.googleapis.com") {
		t.Fatalf("google group domains = %v", googleGroup.domains)
	}
	// Higher-failure custom domain should come before lower-failure and cached-only custom domains.
	idx := func(name string) int {
		for i, n := range order {
			if n == name {
				return i
			}
		}
		return -1
	}
	if !(idx("fail-more.example.net") < idx("fail-once.example.net") && idx("fail-once.example.net") < idx("cached-only.example.org")) {
		t.Fatalf("unexpected custom domain ordering: %v", order)
	}
}

func TestUpdateEdgeIPsEndToEnd(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	st, err := OpenState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	st.Cache().SetResolved("www.facebook.com", []string{host}, now)
	st.Cache().SetResolved("custom-edge.example.org", []string{host}, now)

	var logBuf bytes.Buffer
	opts := DefaultEdgeUpdateOptions()
	opts.Cache = st.Cache()
	opts.Stats = st.Stats()
	opts.DNSServers = []string{} // disable external DNS in unit test
	opts.Port = port
	opts.IncludeV6 = false
	opts.CheckLocalIPv6 = false
	opts.InsecureSkipVerify = true
	opts.TCPTimeout = time.Second
	opts.TLSTimeout = 2 * time.Second
	opts.LogWriter = &logBuf

	rep := UpdateEdgeIPs(context.Background(), opts)
	if rep.TotalEdges < 2 || rep.TotalSeeded < 2 {
		t.Fatalf("unexpected report: %+v (log=%s)", rep, logBuf.String())
	}
	if !strings.Contains(rep.Summary(), "[facebook]") || !strings.Contains(rep.Summary(), "[custom-edge.example.org]") {
		t.Fatalf("summary missing expected groups: %s", rep.Summary())
	}
	if !strings.Contains(rep.ShortSummary(), "Updated 2 group(s)") {
		t.Fatalf("unexpected short summary: %s", rep.ShortSummary())
	}
	if rec := st.Cache().Record("custom-edge.example.org"); rec == nil || len(rec.IPs) == 0 || rec.IPs[0].IP != host {
		t.Fatalf("custom domain not seeded: %+v", rec)
	}
	if rec := st.Cache().Record("m.facebook.com"); rec == nil || len(rec.IPs) == 0 || rec.IPs[0].IP != host {
		t.Fatalf("facebook sibling not seeded: %+v", rec)
	}
}
