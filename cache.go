package edgeway

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"
)

const (
	cacheVersion = 1
)

// IPStatus is the reachability mark cached for an IP.
type IPStatus string

const (
	IPUnknown   IPStatus = "unknown"
	IPReachable IPStatus = "reachable"
	IPBlocked   IPStatus = "blocked"
)

// IPRecord is one resolved IP and its last reachability result.
type IPRecord struct {
	IP        string    `json:"ip"`
	Status    IPStatus  `json:"status"`
	LatencyMs int64     `json:"latency_ms,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitempty"`
	Error     string    `json:"error,omitempty"`
	Failures  int       `json:"failures,omitempty"`
}

func (r IPRecord) Fresh(ttl time.Duration, now time.Time) bool {
	return !r.CheckedAt.IsZero() && now.Sub(r.CheckedAt) <= ttl
}

// DomainRecord is the cached IP list for one domain.
type DomainRecord struct {
	Domain     string     `json:"domain"`
	ResolvedAt time.Time  `json:"resolved_at"`
	IPs        []IPRecord `json:"ips"`
}

func (r *DomainRecord) DNSFresh(ttl time.Duration, now time.Time) bool {
	return !r.ResolvedAt.IsZero() && now.Sub(r.ResolvedAt) <= ttl
}

// MarksFresh reports whether every IP has a fresh reachability mark.
func (r *DomainRecord) MarksFresh(ttl time.Duration, now time.Time) bool {
	if len(r.IPs) == 0 {
		return false
	}
	for _, ip := range r.IPs {
		if !ip.Fresh(ttl, now) {
			return false
		}
	}
	return true
}

// Reachable returns fresh reachable IPs, fastest first.
func (r *DomainRecord) Reachable(ttl time.Duration, now time.Time) []string {
	type cand struct {
		ip string
		ms int64
	}
	var reach []cand
	for _, rec := range r.IPs {
		if rec.Status != IPReachable || !rec.Fresh(ttl, now) {
			continue
		}
		ms := rec.LatencyMs
		if ms <= 0 {
			ms = 1 << 30
		}
		reach = append(reach, cand{ip: rec.IP, ms: ms})
	}
	sort.SliceStable(reach, func(i, j int) bool { return reach[i].ms < reach[j].ms })
	out := make([]string, len(reach))
	for i, c := range reach {
		out[i] = c.ip
	}
	return out
}

// Candidates returns fresh reachable IPs (fastest first) followed by unchecked
// or stale-marked IPs, excluding IPs freshly marked blocked within blockedTTL.
func (r *DomainRecord) Candidates(ttl, blockedTTL time.Duration, now time.Time) []string {
	out := r.Reachable(ttl, now)
	seen := make(map[string]bool, len(out))
	for _, ip := range out {
		seen[ip] = true
	}
	for _, rec := range r.IPs {
		if seen[rec.IP] {
			continue
		}
		if rec.Status == IPBlocked && rec.Fresh(blockedTTL, now) {
			continue
		}
		seen[rec.IP] = true
		out = append(out, rec.IP)
	}
	return out
}

// AllBlockedFresh reports whether every cached IP is freshly marked blocked
// within blockedTTL (negative cache hit).
func (r *DomainRecord) AllBlockedFresh(blockedTTL time.Duration, now time.Time) bool {
	if len(r.IPs) == 0 {
		return false
	}
	for _, rec := range r.IPs {
		if rec.Status != IPBlocked || !rec.Fresh(blockedTTL, now) {
			return false
		}
	}
	return true
}

// Blocked returns fresh blocked IPs.
func (r *DomainRecord) Blocked(ttl time.Duration, now time.Time) []string {
	var out []string
	for _, rec := range r.IPs {
		if rec.Status == IPBlocked && rec.Fresh(ttl, now) {
			out = append(out, rec.IP)
		}
	}
	return out
}

type cacheData struct {
	Version int                      `json:"version"`
	Domains map[string]*DomainRecord `json:"domains"`
}

// IPCache is a persistent domain -> IP list cache with reachability marks.
type IPCache struct {
	Version int                      `json:"version"`
	Domains map[string]*DomainRecord `json:"domains"`

	path    string
	onSave  func() error
	onDirty func()
	mu      sync.Mutex
}

func (c *IPCache) markDirty() {
	if c != nil && c.onDirty != nil {
		c.onDirty()
	}
}

func newIPCache(path string) *IPCache {
	return &IPCache{
		Version: cacheVersion,
		Domains: make(map[string]*DomainRecord),
		path:    path,
	}
}

func (c *IPCache) loadData(d *cacheData) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Version = cacheVersion
	c.Domains = make(map[string]*DomainRecord, len(d.Domains))
	for k, rec := range d.Domains {
		if rec == nil {
			continue
		}
		c.Domains[k] = &DomainRecord{
			Domain:     rec.Domain,
			ResolvedAt: rec.ResolvedAt,
			IPs:        append([]IPRecord(nil), rec.IPs...),
		}
	}
}

func (c *IPCache) cloneData() *cacheData {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := &cacheData{
		Version: cacheVersion,
		Domains: make(map[string]*DomainRecord, len(c.Domains)),
	}
	for k, rec := range c.Domains {
		if rec == nil {
			continue
		}
		out.Domains[k] = &DomainRecord{
			Domain:     rec.Domain,
			ResolvedAt: rec.ResolvedAt,
			IPs:        append([]IPRecord(nil), rec.IPs...),
		}
	}
	return out
}

// LoadIPCache loads a standalone cache at path, returning an empty cache if it
// does not exist yet.
func LoadIPCache(path string) (*IPCache, error) {
	c := newIPCache(path)
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return c, nil
		}
		return nil, err
	}
	if len(b) == 0 {
		return c, nil
	}
	var d cacheData
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("parse cache %s: %w", path, err)
	}
	c.loadData(&d)
	return c, nil
}

// Save atomically writes the cache to disk (delegating to the unified
// StateStore when attached).
func (c *IPCache) Save() error {
	if c == nil {
		return nil
	}
	if c.onSave != nil {
		return c.onSave()
	}
	c.mu.Lock()
	if c.path == "" {
		c.mu.Unlock()
		return errors.New("cache path is empty")
	}
	path := c.path
	c.Version = cacheVersion
	b, err := json.MarshalIndent(c, "", "  ")
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return atomicWritePrivateFile(path, append(b, '\n'))
}

// Clear removes all cached domain IP records and persists the change.
func (c *IPCache) Clear() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	had := len(c.Domains) > 0
	c.Domains = make(map[string]*DomainRecord)
	c.mu.Unlock()
	if had {
		c.markDirty()
	}
	return c.Save()
}

// SetResolved replaces the resolved IP list for domain, preserving marks for
// IPs that are still present.
func (c *IPCache) SetResolved(domain string, ips []string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.Domains[domain]
	if rec == nil {
		rec = &DomainRecord{Domain: domain}
		c.Domains[domain] = rec
	}
	old := make(map[string]IPRecord, len(rec.IPs))
	for _, r := range rec.IPs {
		old[r.IP] = r
	}
	next := make([]IPRecord, 0, len(ips))
	seen := make(map[string]bool, len(ips))
	for _, ip := range ips {
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		r, ok := old[ip]
		if !ok {
			r = IPRecord{IP: ip, Status: IPUnknown}
		}
		next = append(next, r)
	}
	rec.IPs = next
	rec.ResolvedAt = now
	c.markDirty()
}

// Mark records the reachability result for one IP.
func (c *IPCache) Mark(domain, ip string, status IPStatus, latency time.Duration, errMsg string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.Domains[domain]
	if rec == nil {
		rec = &DomainRecord{Domain: domain}
		c.Domains[domain] = rec
	}
	for i := range rec.IPs {
		if rec.IPs[i].IP != ip {
			continue
		}
		r := &rec.IPs[i]
		r.Status = status
		r.CheckedAt = now
		r.Error = errMsg
		if status == IPReachable {
			ms := latency.Milliseconds()
			if ms <= 0 && latency > 0 {
				ms = 1
			}
			r.LatencyMs = ms
			r.Failures = 0
		} else {
			r.LatencyMs = 0
			r.Failures++
		}
		c.markDirty()
		return
	}
	r := IPRecord{IP: ip, Status: status, CheckedAt: now, Error: errMsg}
	if status == IPReachable {
		ms := latency.Milliseconds()
		if ms <= 0 && latency > 0 {
			ms = 1
		}
		r.LatencyMs = ms
	} else {
		r.Failures = 1
	}
	rec.IPs = append(rec.IPs, r)
	c.markDirty()
}

// PenalizeLatency raises the recorded latency of a currently reachable IP to
// at least minLatency without extending its CheckedAt timestamp. Used when a
// hedged backup IP wins a race against a slow/stalled primary IP so the faster
// IP sorts first on subsequent connections.
func (c *IPCache) PenalizeLatency(domain, ip string, minLatency time.Duration) {
	if c == nil || domain == "" || ip == "" || minLatency <= 0 {
		return
	}
	ms := minLatency.Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.Domains[domain]
	if rec == nil {
		return
	}
	for i := range rec.IPs {
		if rec.IPs[i].IP != ip {
			continue
		}
		if rec.IPs[i].Status == IPReachable && rec.IPs[i].LatencyMs < ms {
			rec.IPs[i].LatencyMs = ms
			c.markDirty()
		}
		return
	}
}

// Record returns a copy of the cached record for domain.
func (c *IPCache) Record(domain string) *DomainRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.Domains[domain]
	if rec == nil {
		return nil
	}
	return &DomainRecord{
		Domain:     rec.Domain,
		ResolvedAt: rec.ResolvedAt,
		IPs:        append([]IPRecord(nil), rec.IPs...),
	}
}

// Snapshot returns all domain records sorted by domain name.
func (c *IPCache) Snapshot() []*DomainRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*DomainRecord, 0, len(c.Domains))
	for _, rec := range c.Domains {
		out = append(out, &DomainRecord{
			Domain:     rec.Domain,
			ResolvedAt: rec.ResolvedAt,
			IPs:        append([]IPRecord(nil), rec.IPs...),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

// CacheConfig holds the tunables shared by the resolver cache, prober and CLI.
type CacheConfig struct {
	Cache          *IPCache
	CacheFile      string
	DNSServers     []string
	Port           int
	ConnectTimeout time.Duration
	DNSTimeout     time.Duration
	Concurrency    int
	TTL            time.Duration
}

// ResolverCache resolves domains (via the step-1 DNS evasion queries) and
// probes the resulting IPs, persisting marks in an IPCache.
type ResolverCache struct {
	cfg   CacheConfig
	cache *IPCache
	locks sync.Map // domain -> *sync.Mutex, serializes concurrent refreshes
}

func OpenResolverCache(cfg CacheConfig) (*ResolverCache, error) {
	if cfg.DNSTimeout <= 0 {
		cfg.DNSTimeout = 800 * time.Millisecond
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 1500 * time.Millisecond
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 64
	}
	if cfg.Port == 0 {
		cfg.Port = 443
	}
	cache := cfg.Cache
	if cache == nil {
		var err error
		cache, err = LoadIPCache(cfg.CacheFile)
		if err != nil {
			return nil, err
		}
	}
	return &ResolverCache{cfg: cfg, cache: cache}, nil
}

func (rc *ResolverCache) Cache() *IPCache { return rc.cache }

func (rc *ResolverCache) Config() CacheConfig { return rc.cfg }

func (rc *ResolverCache) domainLock(domain string) *sync.Mutex {
	m, _ := rc.locks.LoadOrStore(domain, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// ResolveFast resolves one domain using cached IPs when fresh, skipping the
// synchronous throwaway TCP ProbeIPs pass so live connections dial directly in
// a single RTT. When all cached IPs are freshly blocked within blockedTTL, it
// returns immediately (negative cache) instead of re-probing dead IPs.
func (rc *ResolverCache) ResolveFast(domain string, blockedTTL time.Duration) (*DomainRecord, error) {
	mu := rc.domainLock(domain)
	mu.Lock()
	defer mu.Unlock()

	now := time.Now()
	rec := rc.cache.Record(domain)
	if rec != nil && len(rec.IPs) > 0 && rec.DNSFresh(rc.cfg.TTL, now) {
		if len(rec.Candidates(rc.cfg.TTL, blockedTTL, now)) > 0 || rec.AllBlockedFresh(blockedTTL, now) {
			return rec, nil
		}
	}

	ips := ResolveFocusCandidates(domain, rc.cfg.DNSServers, rc.cfg.DNSTimeout)
	if len(ips) == 0 {
		if rec != nil && len(rec.IPs) > 0 {
			return rec, nil
		}
		return nil, fmt.Errorf("no IPv4 candidates for %s", domain)
	}
	rc.cache.SetResolved(domain, ips, now)
	return rc.cache.Record(domain), nil
}

// Refresh resolves and probes one domain unless its cache entry is fresh.
func (rc *ResolverCache) Refresh(domain string, force bool) (*DomainRecord, error) {
	mu := rc.domainLock(domain)
	mu.Lock()
	defer mu.Unlock()

	now := time.Now()
	rec := rc.cache.Record(domain)
	if !force && rec != nil && len(rec.IPs) > 0 && rec.DNSFresh(rc.cfg.TTL, now) && rec.MarksFresh(rc.cfg.TTL, now) {
		return rec, nil
	}

	ips := ResolveFocusCandidates(domain, rc.cfg.DNSServers, rc.cfg.DNSTimeout)
	if len(ips) == 0 {
		if rec != nil && len(rec.IPs) > 0 {
			return rec, nil // keep the last known list
		}
		return nil, fmt.Errorf("no IPv4 candidates for %s", domain)
	}
	rc.cache.SetResolved(domain, ips, now)

	results := ProbeIPs(ips, rc.cfg.Port, rc.cfg.ConnectTimeout, rc.cfg.Concurrency)
	for _, r := range results {
		status := IPBlocked
		errMsg := ""
		if r.Reachable {
			status = IPReachable
		} else if r.Err != nil {
			errMsg = r.Err.Error()
		}
		rc.cache.Mark(domain, r.IP, status, r.Latency, errMsg, time.Now())
	}
	return rc.cache.Record(domain), nil
}

// RefreshAll refreshes domains concurrently. Errors are returned per domain.
func (rc *ResolverCache) RefreshAll(domains []string, concurrency int, force bool) (map[string]*DomainRecord, map[string]error) {
	if concurrency < 1 {
		concurrency = 1
	}
	results := make(map[string]*DomainRecord, len(domains))
	errs := make(map[string]error)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for _, domain := range domains {
		wg.Add(1)
		sem <- struct{}{}
		go func(domain string) {
			defer wg.Done()
			defer func() { <-sem }()
			rec, err := rc.Refresh(domain, force)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs[domain] = err
				return
			}
			results[domain] = rec
		}(domain)
	}
	wg.Wait()
	return results, errs
}
