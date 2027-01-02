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
	req.RemoteAddr = "127.0.0.1:12345"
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
		req.RemoteAddr = "127.0.0.1:12345"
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

func TestStatsV3ToV4Migration(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	legacyV3 := `{
  "version": 1,
  "stats": {
    "version": 3,
    "modes": {
      "break": { "visits": 5, "visit_ok": 4, "resp_bytes": 12345 }
    },
    "domains": {
      "www.google.com": { "visits": 3, "visit_ok": 3 },
      "x.com": { "visits": 2, "visit_ok": 1 }
    },
    "policies": {
      "google-web": { "visits": 3, "visit_ok": 3 },
      "x-web": { "visits": 2, "visit_ok": 1 }
    },
    "strategies": {
      "tls-ver-0304": { "attempts": 4, "successes": 4 }
    },
    "upstreams": {
      "direct": { "visits": 5, "visit_ok": 4 }
    },
    "ips": {
      "142.251.153.2": { "visits": 3, "visit_ok": 3, "resp_bytes": 9000 },
      "172.64.150.129": { "visits": 2, "visit_ok": 1, "resp_bytes": 3345 }
    },
    "ip_domains": {
      "142.251.153.2": ["www.google.com", "fonts.googleapis.com"],
      "172.64.150.129": ["x.com"]
    },
    "groups": {
      "break": {
        "domains": { "www.google.com": { "visits": 3, "visit_ok": 3 } },
        "policies": { "google-web": { "visits": 3, "visit_ok": 3 } },
        "upstreams": { "direct": { "visits": 3, "visit_ok": 3 } },
        "ips": { "142.251.153.2": { "visits": 3, "visit_ok": 3 } }
      }
    }
  }
}`
	if err := os.WriteFile(statePath, []byte(legacyV3), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState v3 migration failed: %v", err)
	}
	snap := st.Stats().Snapshot()

	// Legacy "policies" must migrate to v4 Groups.
	if len(snap.Groups) != 2 {
		t.Fatalf("migrated Groups = %+v, want 2 entries", snap.Groups)
	}
	// Legacy mode-keyed "groups" must migrate to v4 ModeStats.
	var breakMode ModeStats
	for _, ms := range snap.ModeStats {
		if ms.Mode == ModeBreak {
			breakMode = ms
		}
	}
	if breakMode.Summary.Visits != 5 || len(breakMode.Groups) != 1 || breakMode.Groups[0].Name != "google-web" {
		t.Fatalf("migrated ModeStats[break] = %+v", breakMode)
	}
	// Legacy IPDomains must backfill IPGroups.
	ipGroups := map[string][]string{}
	for _, ipr := range snap.IPs {
		ipGroups[ipr.Name] = ipr.Groups
	}
	if got := strings.Join(ipGroups["142.251.153.2"], ","); got != "google-web" {
		t.Fatalf("backfilled IPGroups[142.251.153.2] = %q, want google-web", got)
	}
	if got := strings.Join(ipGroups["172.64.150.129"], ","); got != "x-web" {
		t.Fatalf("backfilled IPGroups[172.64.150.129] = %q, want x-web", got)
	}

	// Saving and reloading must persist v4 cleanly.
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	snap2 := reloaded.Stats().Snapshot()
	if len(snap2.Groups) != 2 || len(snap2.IPs) != 2 {
		t.Fatalf("reloaded v4 snapshot = %+v", snap2)
	}
}

func TestStateStoreDirtyFlagSkipsRedundantWrites(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	st, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}

	// Clean brand-new store: Save() must not touch disk.
	if st.IsDirty() {
		t.Fatalf("new empty StateStore should not be dirty")
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("Save() on clean empty store should skip write, got err=%v", err)
	}

	// Setting identical empty settings stays clean.
	st.SetSettings(AppSettings{})
	if st.IsDirty() {
		t.Fatalf("SetSettings with unchanged value should not mark dirty")
	}

	// Changing settings marks dirty and flushes on Save().
	cfg := AppSettings{Region: "overseas"}
	st.SetSettings(cfg)
	if !st.IsDirty() {
		t.Fatalf("SetSettings with new value must mark dirty")
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	if st.IsDirty() {
		t.Fatalf("Save() must clear dirty flag")
	}
	info1, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}

	// Re-applying identical settings or calling Save() again must skip disk I/O.
	time.Sleep(15 * time.Millisecond)
	st.SetSettings(cfg)
	if st.IsDirty() {
		t.Fatalf("identical SetSettings must not mark dirty")
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	info2, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !info1.ModTime().Equal(info2.ModTime()) || !os.SameFile(info1, info2) {
		t.Fatalf("clean Save() unexpectedly rewrote state.json")
	}

	// Cache and Stats mutations must mark dirty and clear after Save().
	now := time.Now()
	st.Cache().SetResolved("example.cn", []string{"1.2.3.4"}, now)
	if !st.IsDirty() {
		t.Fatalf("Cache.SetResolved must mark StateStore dirty")
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	st.Cache().Mark("example.cn", "1.2.3.4", IPReachable, 10*time.Millisecond, "", now)
	if !st.IsDirty() {
		t.Fatalf("Cache.Mark must mark StateStore dirty")
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	st.Cache().PenalizeLatency("example.cn", "1.2.3.4", 5*time.Millisecond)
	if st.IsDirty() {
		t.Fatalf("no-op Cache.PenalizeLatency must not mark dirty")
	}
	st.Cache().PenalizeLatency("example.cn", "1.2.3.4", 500*time.Millisecond)
	if !st.IsDirty() {
		t.Fatalf("Cache.PenalizeLatency raising latency must mark dirty")
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}

	st.Stats().Record("example.cn", "china-edge", "", "1.2.3.4", true, 10*time.Millisecond, "")
	if !st.IsDirty() {
		t.Fatalf("Stats.Record must mark StateStore dirty")
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	st.Stats().RecordTraffic(ModeBreak, "example.cn", "china-edge", "direct", "1.2.3.4", 100, 200)
	if !st.IsDirty() {
		t.Fatalf("Stats.RecordTraffic must mark StateStore dirty")
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	if st.IsDirty() {
		t.Fatalf("StateStore should be clean after final Save()")
	}

	// Reloaded store must start clean and skip Save().
	reloaded, err := OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.IsDirty() {
		t.Fatalf("reloaded StateStore must start clean")
	}
}
