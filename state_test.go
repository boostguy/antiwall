package aaw

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestUnifiedStateStorePersistencePermissionsAndIsolation(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	st, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	st.Cache().SetResolved("x.com", []string{"162.159.140.229"}, now)
	st.Cache().Mark("x.com", "162.159.140.229", IPReachable, 35*time.Millisecond, "", now)
	st.Stats().RecordVisitMode(ModeBreak, "x.com", "x-web", "direct", "162.159.140.229", true, 40*time.Millisecond, "")
	st.Stats().RecordTraffic(ModeBreak, "x.com", "x-web", "direct", "162.159.140.229", 512, 4096)

	// Saving via Cache().Save() must persist BOTH cache and stats into state.json.
	if err := st.Cache().Save(); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("state.json permissions = %04o, want 0600", perm)
		}
	}

	// Reload from disk and verify both sections survived intact.
	reloaded, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	rec := reloaded.Cache().Record("x.com")
	if rec == nil || len(rec.IPs) != 1 || rec.IPs[0].IP != "162.159.140.229" || rec.IPs[0].Status != IPReachable {
		t.Fatalf("reloaded cache record = %+v", rec)
	}
	rate := reloaded.Stats().DomainRate("x.com")
	if rate.VisitOK != 1 || rate.ReqBytes != 512 || rate.RespBytes != 4096 {
		t.Fatalf("reloaded stats rate = %+v", rate)
	}

	// Clearing cache via WebServer /cache/clear must clear cache while preserving stats.
	rc, err := OpenResolverCache(CacheConfig{Cache: reloaded.Cache(), TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	w := NewWebServer(WebConfig{Resolver: rc, Stats: reloaded.Stats()})
	req := httptest.NewRequest(http.MethodPost, "/cache/clear", nil)
	rr := httptest.NewRecorder()
	w.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("POST /cache/clear status = %d, want 303", rr.Code)
	}

	reloaded2, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded2.Cache().Snapshot(); len(got) != 0 {
		t.Fatalf("cache after clear = %+v, want empty", got)
	}
	if rate2 := reloaded2.Stats().DomainRate("x.com"); rate2.VisitOK != 1 {
		t.Fatalf("stats were unexpectedly wiped on cache clear: %+v", rate2)
	}

	// Re-add a cache entry, then reset stats -> cache must remain intact.
	reloaded2.Cache().SetResolved("www.google.com", []string{"142.251.153.2"}, now)
	if err := reloaded2.Stats().Reset(); err != nil {
		t.Fatal(err)
	}
	reloaded3, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded3.Cache().Record("www.google.com") == nil {
		t.Fatalf("cache was unexpectedly wiped on stats reset")
	}
	if rate3 := reloaded3.Stats().DomainRate("x.com"); rate3.Visits != 0 {
		t.Fatalf("stats after reset = %+v, want zero", rate3)
	}
}

func TestSettingsPersistenceViaStateAndWebUI(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	st, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}

	const ssURI = "ss://aes-256-gcm:secret-pass@203.0.113.10:8388"
	srv := NewSOCKSServer(SOCKSConfig{
		Addr:       "127.0.0.1:1080",
		PolicyMode: PolicyWork,
		Quiet:      true,
	})
	w := NewWebServer(WebConfig{
		Proxy: srv,
		State: st,
		Stats: st.Stats(),
	})

	// 1. POST /settings/ss must apply immediately and persist to state.json.
	form := url.Values{"ss": {ssURI}}
	req := httptest.NewRequest(http.MethodPost, "/settings/ss", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	w.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("POST /settings/ss status = %d, want 303", rr.Code)
	}
	if srv.UpstreamSpec() != ssURI {
		t.Fatalf("srv.UpstreamSpec() = %q, want %q", srv.UpstreamSpec(), ssURI)
	}
	// Redacted label must never expose the password.
	if strings.Contains(srv.UpstreamLabel(), "secret-pass") {
		t.Fatalf("UpstreamLabel leaked password: %q", srv.UpstreamLabel())
	}

	// 2. POST /settings/policy must persist alongside ss.
	polForm := url.Values{"policy": {"none"}}
	req2 := httptest.NewRequest(http.MethodPost, "/settings/policy", strings.NewReader(polForm.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr2 := httptest.NewRecorder()
	w.Handler().ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusSeeOther {
		t.Fatalf("POST /settings/policy status = %d, want 303", rr2.Code)
	}

	reloaded, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	got := reloaded.Settings()
	if got.SS != ssURI || got.Policy != "none" || got.Addr != "127.0.0.1:1080" {
		t.Fatalf("reloaded settings = %+v, want ss=%q policy=none addr=127.0.0.1:1080", got, ssURI)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("state.json permissions = %04o, want 0600", perm)
		}
	}

	// 3. Stopping SS via Web UI must clear persisted ss while keeping policy.
	stopForm := url.Values{"action": {"stop"}}
	req3 := httptest.NewRequest(http.MethodPost, "/settings/ss", strings.NewReader(stopForm.Encode()))
	req3.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr3 := httptest.NewRecorder()
	w.Handler().ServeHTTP(rr3, req3)
	if rr3.Code != http.StatusSeeOther {
		t.Fatalf("POST /settings/ss stop status = %d, want 303", rr3.Code)
	}

	reloaded2, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	got2 := reloaded2.Settings()
	if got2.SS != "" || got2.Policy != "none" {
		t.Fatalf("after stop SS, reloaded settings = %+v, want empty ss and policy=none", got2)
	}
}
