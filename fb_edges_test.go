package aaw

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

func TestWebIndexContainsFetchFacebookEdgesButton(t *testing.T) {
	w := NewWebServer(WebConfig{SOCKSHost: "127.0.0.1", SOCKSPort: 1080})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	w.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, `action="/tools/fb-edges"`) || !strings.Contains(body, "Fetch Facebook Edge IPs") {
		t.Fatalf("GET / missing Fetch Facebook Edge IPs button")
	}
}
