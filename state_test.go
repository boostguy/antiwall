package edgeway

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
		Addr:  "127.0.0.1:1080",
		Quiet: true,
	})
	w := NewWebServer(WebConfig{
		Proxy: srv,
		State: st,
		Stats: st.Stats(),
	})

	post := func(path string, vals url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		w.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("POST %s status = %d, want 303", path, rr.Code)
		}
		return rr
	}

	// 1. Set SS link -> applies immediately (enabled by default) and persists to state.json.
	post("/settings/ss", url.Values{"action": {"set"}, "ss": {ssURI}})
	if srv.UpstreamSpec() != ssURI || !srv.UpstreamEnabled() {
		t.Fatalf("after set: spec=%q enabled=%v", srv.UpstreamSpec(), srv.UpstreamEnabled())
	}
	if strings.Contains(srv.UpstreamLabel(), "secret-pass") {
		t.Fatalf("UpstreamLabel leaked password: %q", srv.UpstreamLabel())
	}

	// 2. Add a custom forced-fallback domain -> persists alongside SS.
	post("/settings/forced", url.Values{"action": {"add"}, "domain": {"*.api.example.com"}})

	reloaded, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	got := reloaded.Settings()
	if got.SS != ssURI || !got.IsSSEnabled() || got.Addr != "127.0.0.1:1080" || len(got.ForcedFallback) != 1 || got.ForcedFallback[0] != "api.example.com" {
		t.Fatalf("reloaded settings = %+v", got)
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

	// 3. Stop Shadowsocks -> sets ss_enabled=false while KEEPING stored ss link & forced domains.
	post("/settings/ss", url.Values{"action": {"stop"}})
	reloaded2, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	got2 := reloaded2.Settings()
	if got2.SS != ssURI || got2.IsSSEnabled() || len(got2.ForcedFallback) != 1 {
		t.Fatalf("after stop SS, reloaded settings = %+v, want ss retained & ss_enabled=false", got2)
	}

	// 4. Start Shadowsocks -> re-enables using stored ss link.
	post("/settings/ss", url.Values{"action": {"start"}})
	reloaded3, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	got3 := reloaded3.Settings()
	if got3.SS != ssURI || !got3.IsSSEnabled() {
		t.Fatalf("after start SS, reloaded settings = %+v, want ss retained & ss_enabled=true", got3)
	}

	// 5. Empty SS -> clears ss link from state.json while keeping forced domains.
	post("/settings/ss", url.Values{"action": {"empty"}})
	reloaded4, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	got4 := reloaded4.Settings()
	if got4.SS != "" || len(got4.ForcedFallback) != 1 {
		t.Fatalf("after empty SS, reloaded settings = %+v, want empty ss & forced domain retained", got4)
	}
}
