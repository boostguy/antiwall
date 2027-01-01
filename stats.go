package edgeway

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	statsVersion   = 4
	statsSaveEvery = 5 * time.Second
)

// Core telemetry concepts tracked by Stats:
//   - Mode (ConnectMode): which routing tier handled the visit (bypass, break, fallback).
//   - Group (DomainGroup): which domain group matched the host (x-web, google-web,
//     youtube-web, youtube-video, foreign-frag, forced-fallback, bypass-direct, etc.).
//   - Strategy (TLSStrategy): which low-level TLS DPI evasion framing technique was
//     attempted on a direct "break" connection (tls-ver-0304, tls-frag-sni, ...).
//   - Upstream: which egress path carried the visit ("direct" or "upstream ss://...").
//   - Domain: the individual normalized hostname (e.g. www.google.com, x.com).
//   - IP: the remote destination IP (or host:port when dialed through an upstream).

// Rate counts attempts, visits, transferred bytes, and latency for one mode,
// domain group, TLS strategy, upstream, domain, or destination IP.
type Rate struct {
	Attempts     int64     `json:"attempts"`
	Successes    int64     `json:"successes"`
	Failures     int64     `json:"failures"`
	Visits       int64     `json:"visits"`
	VisitOK      int64     `json:"visit_ok"`
	ReqBytes     int64     `json:"req_bytes,omitempty"`
	RespBytes    int64     `json:"resp_bytes,omitempty"`
	LatencySumMs int64     `json:"latency_sum_ms,omitempty"`
	LatencyCount int64     `json:"latency_count,omitempty"`
	LastError    string    `json:"last_error,omitempty"`
	LastUsed     time.Time `json:"last_used,omitempty"`
	LastSuccess  time.Time `json:"last_success,omitempty"`
}

// SuccessRate returns the attempt success ratio in percent (0 when unused).
func (r Rate) SuccessRate() float64 {
	if r.Attempts == 0 {
		return 0
	}
	return 100 * float64(r.Successes) / float64(r.Attempts)
}

// VisitFailures returns the number of visits that were not successful.
func (r Rate) VisitFailures() int64 {
	return r.Visits - r.VisitOK
}

// AvgLatencyMs returns the average observed latency in milliseconds (0 when unset).
func (r Rate) AvgLatencyMs() float64 {
	if r.LatencyCount == 0 {
		return 0
	}
	return float64(r.LatencySumMs) / float64(r.LatencyCount)
}

type modeBreakdownData struct {
	Domains   map[string]*Rate `json:"domains,omitempty"`
	Groups    map[string]*Rate `json:"groups,omitempty"`
	Upstreams map[string]*Rate `json:"upstreams,omitempty"`
	IPs       map[string]*Rate `json:"ips,omitempty"`
}

func newModeBreakdownData() *modeBreakdownData {
	return &modeBreakdownData{
		Domains:   make(map[string]*Rate),
		Groups:    make(map[string]*Rate),
		Upstreams: make(map[string]*Rate),
		IPs:       make(map[string]*Rate),
	}
}

func (m *modeBreakdownData) ensureMaps() {
	if m.Domains == nil {
		m.Domains = make(map[string]*Rate)
	}
	if m.Groups == nil {
		m.Groups = make(map[string]*Rate)
	}
	if m.Upstreams == nil {
		m.Upstreams = make(map[string]*Rate)
	}
	if m.IPs == nil {
		m.IPs = make(map[string]*Rate)
	}
}

type statsData struct {
	Version    int                           `json:"version"`
	UpdatedAt  time.Time                     `json:"updated_at,omitempty"`
	Modes      map[string]*Rate              `json:"modes,omitempty"`
	Domains    map[string]*Rate              `json:"domains"`
	Groups     map[string]*Rate              `json:"groups"`
	Strategies map[string]*Rate              `json:"strategies"`
	Upstreams  map[string]*Rate              `json:"upstreams"`
	IPs        map[string]*Rate              `json:"ips"`
	IPDomains  map[string][]string           `json:"ip_domains,omitempty"`
	IPGroups   map[string][]string           `json:"ip_groups,omitempty"`
	ModeStats  map[string]*modeBreakdownData `json:"mode_stats,omitempty"`
}

// UnmarshalJSON seamlessly migrates legacy v1-v3 ledgers (where domain groups
// were stored under "policies" and per-mode breakdowns under "groups") into
// the v4 schema ("groups" = domain groups, "mode_stats" = per-mode breakdowns).
func (d *statsData) UnmarshalJSON(raw []byte) error {
	var probe struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return err
	}
	if probe.Version > 0 && probe.Version < 4 {
		type legacyModeData struct {
			Domains   map[string]*Rate `json:"domains,omitempty"`
			Policies  map[string]*Rate `json:"policies,omitempty"`
			Upstreams map[string]*Rate `json:"upstreams,omitempty"`
			IPs       map[string]*Rate `json:"ips,omitempty"`
		}
		var old struct {
			Version    int                        `json:"version"`
			UpdatedAt  time.Time                  `json:"updated_at,omitempty"`
			Modes      map[string]*Rate           `json:"modes,omitempty"`
			Domains    map[string]*Rate           `json:"domains"`
			Policies   map[string]*Rate           `json:"policies"`
			Strategies map[string]*Rate           `json:"strategies"`
			Upstreams  map[string]*Rate           `json:"upstreams"`
			IPs        map[string]*Rate           `json:"ips"`
			IPDomains  map[string][]string        `json:"ip_domains,omitempty"`
			Groups     map[string]*legacyModeData `json:"groups,omitempty"`
		}
		if err := json.Unmarshal(raw, &old); err != nil {
			return err
		}
		*d = statsData{
			Version:    statsVersion,
			UpdatedAt:  old.UpdatedAt,
			Modes:      old.Modes,
			Domains:    old.Domains,
			Groups:     old.Policies,
			Strategies: old.Strategies,
			Upstreams:  old.Upstreams,
			IPs:        old.IPs,
			IPDomains:  old.IPDomains,
			ModeStats:  make(map[string]*modeBreakdownData, len(old.Groups)),
		}
		for mode, g := range old.Groups {
			if g == nil {
				continue
			}
			d.ModeStats[mode] = &modeBreakdownData{
				Domains:   g.Domains,
				Groups:    g.Policies,
				Upstreams: g.Upstreams,
				IPs:       g.IPs,
			}
		}
		return nil
	}
	type alias statsData
	var cur alias
	if err := json.Unmarshal(raw, &cur); err != nil {
		return err
	}
	*d = statsData(cur)
	return nil
}

// Stats is a persistent success/failure, byte-count, and latency ledger for
// modes, domain groups, TLS strategies, upstreams, domains, and destination IPs.
// It is safe for concurrent use.
type Stats struct {
	mu       sync.Mutex
	path     string
	onSave   func() error
	onDirty  func()
	data     statsData
	lastSave time.Time
}

func (s *Stats) markDirty() {
	if s != nil && s.onDirty != nil {
		s.onDirty()
	}
}

func newStats(path string) *Stats {
	return &Stats{path: path, data: newStatsData()}
}

func (s *Stats) loadData(d *statsData) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d == nil {
		s.data = newStatsData()
		return
	}
	s.data = *d
	if s.data.Modes == nil {
		s.data.Modes = make(map[string]*Rate)
	}
	if s.data.Domains == nil {
		s.data.Domains = make(map[string]*Rate)
	}
	if s.data.Groups == nil {
		s.data.Groups = make(map[string]*Rate)
	}
	if s.data.Strategies == nil {
		s.data.Strategies = make(map[string]*Rate)
	}
	if s.data.Upstreams == nil {
		s.data.Upstreams = make(map[string]*Rate)
	}
	if s.data.IPs == nil {
		s.data.IPs = make(map[string]*Rate)
	}
	if s.data.IPDomains == nil {
		s.data.IPDomains = make(map[string][]string)
	}
	if s.data.IPGroups == nil {
		s.data.IPGroups = make(map[string][]string)
	}
	if s.data.ModeStats == nil {
		s.data.ModeStats = make(map[string]*modeBreakdownData)
	}
	for _, m := range s.data.ModeStats {
		if m != nil {
			m.ensureMaps()
		}
	}
	// Backfill IP -> Group associations for legacy v3 ledgers that only stored IPDomains.
	for ip, ds := range s.data.IPDomains {
		if len(s.data.IPGroups[ip]) > 0 {
			continue
		}
		for _, dom := range ds {
			s.recordIPGroupLocked(ip, inferGroupForDomain(dom))
		}
	}
	s.data.Version = statsVersion
}

func inferGroupForDomain(domain string) string {
	d := normalizeDomain(domain)
	if d == "" {
		return ""
	}
	if isDirectBypassTarget(d, defaultBlockedDomains) {
		return "bypass-direct"
	}
	if isFocusDomain(d, defaultForcedFallbackDomains) {
		return groupForcedFallback.Name
	}
	return domainGroupFor(d).Name
}

func cloneRateMap(src map[string]*Rate) map[string]*Rate {
	if len(src) == 0 {
		return make(map[string]*Rate)
	}
	out := make(map[string]*Rate, len(src))
	for k, v := range src {
		if v == nil {
			continue
		}
		cp := *v
		out[k] = &cp
	}
	return out
}

func (s *Stats) cloneData() *statsData {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := &statsData{
		Version:    statsVersion,
		UpdatedAt:  s.data.UpdatedAt,
		Modes:      cloneRateMap(s.data.Modes),
		Domains:    cloneRateMap(s.data.Domains),
		Groups:     cloneRateMap(s.data.Groups),
		Strategies: cloneRateMap(s.data.Strategies),
		Upstreams:  cloneRateMap(s.data.Upstreams),
		IPs:        cloneRateMap(s.data.IPs),
		IPDomains:  make(map[string][]string, len(s.data.IPDomains)),
		IPGroups:   make(map[string][]string, len(s.data.IPGroups)),
		ModeStats:  make(map[string]*modeBreakdownData, len(s.data.ModeStats)),
	}
	for ip, ds := range s.data.IPDomains {
		out.IPDomains[ip] = append([]string(nil), ds...)
	}
	for ip, gs := range s.data.IPGroups {
		out.IPGroups[ip] = append([]string(nil), gs...)
	}
	for mode, m := range s.data.ModeStats {
		if m == nil {
			continue
		}
		out.ModeStats[mode] = &modeBreakdownData{
			Domains:   cloneRateMap(m.Domains),
			Groups:    cloneRateMap(m.Groups),
			Upstreams: cloneRateMap(m.Upstreams),
			IPs:       cloneRateMap(m.IPs),
		}
	}
	return out
}

func newStatsData() statsData {
	return statsData{
		Version:    statsVersion,
		Modes:      make(map[string]*Rate),
		Domains:    make(map[string]*Rate),
		Groups:     make(map[string]*Rate),
		Strategies: make(map[string]*Rate),
		Upstreams:  make(map[string]*Rate),
		IPs:        make(map[string]*Rate),
		IPDomains:  make(map[string][]string),
		IPGroups:   make(map[string][]string),
		ModeStats:  make(map[string]*modeBreakdownData),
	}
}

// OpenStats loads a standalone ledger at path, returning an empty one if missing.
func OpenStats(path string) (*Stats, error) {
	s := newStats(path)
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	if len(b) == 0 {
		return s, nil
	}
	var d statsData
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("parse stats %s: %w", path, err)
	}
	s.loadData(&d)
	return s, nil
}

// Record adds one low-level TLS evasion attempt. domain/group/strategy/ip may be empty.
func (s *Stats) Record(domain, group, strategy, ip string, ok bool, latency time.Duration, errMsg string) {
	if s == nil {
		return
	}
	now := time.Now()
	d := normalizeDomain(domain)
	s.mu.Lock()
	s.data.UpdatedAt = now
	bumpRate(s.data.Domains, d, ok, latency, now, errMsg)
	bumpRate(s.data.Groups, group, ok, latency, now, errMsg)
	bumpRate(s.data.Strategies, strategy, ok, latency, now, errMsg)
	bumpRate(s.data.IPs, ip, ok, latency, now, errMsg)
	s.recordIPDomainLocked(ip, d)
	s.recordIPGroupLocked(ip, group)
	s.markDirty()
	due := time.Since(s.lastSave) >= statsSaveEvery
	if due {
		s.lastSave = now
	}
	s.mu.Unlock()
	if due {
		go func() { _ = s.Save() }()
	}
}

// RecordVisitMode adds one high-level visit attributed to a routing mode
// (bypass, break, fallback), domain, domain group, upstream, access IP, and latency.
func (s *Stats) RecordVisitMode(mode ConnectMode, domain, group, upstream, ip string, ok bool, latency time.Duration, errMsg string) {
	if s == nil {
		return
	}
	now := time.Now()
	d := normalizeDomain(domain)
	m := string(mode)
	s.mu.Lock()
	s.data.UpdatedAt = now
	bumpVisit(s.data.Modes, m, ok, latency, now, errMsg)
	bumpVisit(s.data.Domains, d, ok, latency, now, errMsg)
	bumpVisit(s.data.Groups, group, ok, latency, now, errMsg)
	bumpVisit(s.data.Upstreams, upstream, ok, latency, now, errMsg)
	bumpVisit(s.data.IPs, ip, ok, latency, now, errMsg)
	s.recordIPDomainLocked(ip, d)
	s.recordIPGroupLocked(ip, group)
	if m != "" {
		mb := s.ensureModeBreakdownLocked(m)
		bumpVisit(mb.Domains, d, ok, latency, now, errMsg)
		bumpVisit(mb.Groups, group, ok, latency, now, errMsg)
		bumpVisit(mb.Upstreams, upstream, ok, latency, now, errMsg)
		bumpVisit(mb.IPs, ip, ok, latency, now, errMsg)
	}
	s.markDirty()
	due := time.Since(s.lastSave) >= statsSaveEvery
	if due {
		s.lastSave = now
	}
	s.mu.Unlock()
	if due {
		go func() { _ = s.Save() }()
	}
}

// RecordTraffic adds transferred request/response byte counts to the mode,
// domain, domain group, upstream, access IP, and per-mode breakdown counters.
func (s *Stats) RecordTraffic(mode ConnectMode, domain, group, upstream, ip string, reqBytes, respBytes int64) {
	if s == nil || (reqBytes <= 0 && respBytes <= 0) {
		return
	}
	now := time.Now()
	d := normalizeDomain(domain)
	m := string(mode)
	s.mu.Lock()
	s.data.UpdatedAt = now
	bumpBytes(s.data.Modes, m, reqBytes, respBytes, now)
	bumpBytes(s.data.Domains, d, reqBytes, respBytes, now)
	bumpBytes(s.data.Groups, group, reqBytes, respBytes, now)
	bumpBytes(s.data.Upstreams, upstream, reqBytes, respBytes, now)
	bumpBytes(s.data.IPs, ip, reqBytes, respBytes, now)
	s.recordIPDomainLocked(ip, d)
	s.recordIPGroupLocked(ip, group)
	if m != "" {
		mb := s.ensureModeBreakdownLocked(m)
		bumpBytes(mb.Domains, d, reqBytes, respBytes, now)
		bumpBytes(mb.Groups, group, reqBytes, respBytes, now)
		bumpBytes(mb.Upstreams, upstream, reqBytes, respBytes, now)
		bumpBytes(mb.IPs, ip, reqBytes, respBytes, now)
	}
	s.markDirty()
	due := time.Since(s.lastSave) >= statsSaveEvery
	if due {
		s.lastSave = now
	}
	s.mu.Unlock()
	if due {
		go func() { _ = s.Save() }()
	}
}

func (s *Stats) recordIPDomainLocked(ip, domain string) {
	if ip == "" || domain == "" {
		return
	}
	if s.data.IPDomains == nil {
		s.data.IPDomains = make(map[string][]string)
	}
	list := s.data.IPDomains[ip]
	for _, existing := range list {
		if existing == domain {
			return
		}
	}
	list = append(list, domain)
	sort.Strings(list)
	s.data.IPDomains[ip] = list
}

func (s *Stats) recordIPGroupLocked(ip, group string) {
	if ip == "" || group == "" {
		return
	}
	if s.data.IPGroups == nil {
		s.data.IPGroups = make(map[string][]string)
	}
	list := s.data.IPGroups[ip]
	for _, existing := range list {
		if existing == group {
			return
		}
	}
	list = append(list, group)
	sort.Strings(list)
	s.data.IPGroups[ip] = list
}

func (s *Stats) ensureModeBreakdownLocked(mode string) *modeBreakdownData {
	mb := s.data.ModeStats[mode]
	if mb == nil {
		mb = newModeBreakdownData()
		s.data.ModeStats[mode] = mb
	}
	mb.ensureMaps()
	return mb
}

func addLatency(r *Rate, latency time.Duration) {
	if latency <= 0 {
		return
	}
	ms := latency.Milliseconds()
	if ms == 0 {
		ms = 1
	}
	r.LatencySumMs += ms
	r.LatencyCount++
}

func bumpRate(m map[string]*Rate, key string, ok bool, latency time.Duration, now time.Time, errMsg string) {
	if key == "" {
		return
	}
	r := m[key]
	if r == nil {
		r = &Rate{}
		m[key] = r
	}
	r.Attempts++
	r.LastUsed = now
	if ok {
		r.Successes++
		r.LastError = ""
		r.LastSuccess = now
		addLatency(r, latency)
	} else {
		r.Failures++
		if errMsg != "" {
			r.LastError = errMsg
		}
	}
}

func bumpVisit(m map[string]*Rate, key string, ok bool, latency time.Duration, now time.Time, errMsg string) {
	if key == "" {
		return
	}
	r := m[key]
	if r == nil {
		r = &Rate{}
		m[key] = r
	}
	r.Visits++
	r.LastUsed = now
	if ok {
		r.VisitOK++
		r.LastError = ""
		r.LastSuccess = now
		addLatency(r, latency)
	} else if errMsg != "" {
		r.LastError = errMsg
	}
}

func bumpBytes(m map[string]*Rate, key string, reqBytes, respBytes int64, now time.Time) {
	if key == "" {
		return
	}
	r := m[key]
	if r == nil {
		r = &Rate{}
		m[key] = r
	}
	if reqBytes > 0 {
		r.ReqBytes += reqBytes
	}
	if respBytes > 0 {
		r.RespBytes += respBytes
	}
	r.LastUsed = now
}

// Save atomically writes the ledger to disk (delegating to the unified
// StateStore when attached).
func (s *Stats) Save() error {
	if s == nil {
		return nil
	}
	if s.onSave != nil {
		return s.onSave()
	}
	s.mu.Lock()
	s.data.Version = statsVersion
	b, err := json.MarshalIndent(&s.data, "", "  ")
	path := s.path
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if path == "" {
		return errors.New("stats path is empty")
	}
	return atomicWritePrivateFile(path, append(b, '\n'))
}

// Reset clears all counters and saves the empty ledger.
func (s *Stats) Reset() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.data = newStatsData()
	s.data.UpdatedAt = time.Now()
	s.mu.Unlock()
	s.markDirty()
	return s.Save()
}

// ModeStats is the per-connect-mode breakdown used by the web UI.
type ModeStats struct {
	Mode      ConnectMode
	Summary   Rate
	Domains   []NamedRate
	Groups    []NamedRate
	Upstreams []NamedRate
	IPs       []NamedRate
}

// StatsSnapshot is a read-only copy used by the web UI.
type StatsSnapshot struct {
	UpdatedAt  time.Time
	Modes      []NamedRate
	ModeStats  []ModeStats
	Domains    []NamedRate
	Groups     []NamedRate
	Strategies []NamedRate
	Upstreams  []NamedRate
	IPs        []NamedRate
}

type NamedRate struct {
	Name    string
	Domains []string
	Groups  []string
	Rate
}

func (s *Stats) Snapshot() StatsSnapshot {
	if s == nil {
		return StatsSnapshot{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	modeOrder := []ConnectMode{ModeBypass, ModeBreak, ModeFallback}
	var modeStats []ModeStats
	for _, m := range modeOrder {
		var summary Rate
		if r := s.data.Modes[string(m)]; r != nil {
			summary = *r
		}
		ms := ModeStats{
			Mode:    m,
			Summary: summary,
		}
		if mb := s.data.ModeStats[string(m)]; mb != nil {
			ms.Domains = sortedRates(mb.Domains)
			ms.Groups = sortedRates(mb.Groups)
			ms.Upstreams = sortedRates(mb.Upstreams)
			ms.IPs = attachIPMeta(sortedRates(mb.IPs), s.data.IPDomains, s.data.IPGroups)
		}
		modeStats = append(modeStats, ms)
	}
	return StatsSnapshot{
		UpdatedAt:  s.data.UpdatedAt,
		Modes:      sortedRates(s.data.Modes),
		ModeStats:  modeStats,
		Domains:    sortedRates(s.data.Domains),
		Groups:     sortedRates(s.data.Groups),
		Strategies: sortedRates(s.data.Strategies),
		Upstreams:  sortedRates(s.data.Upstreams),
		IPs:        attachIPMeta(sortedRates(s.data.IPs), s.data.IPDomains, s.data.IPGroups),
	}
}

func attachIPMeta(rates []NamedRate, ipDomains, ipGroups map[string][]string) []NamedRate {
	if len(ipDomains) == 0 && len(ipGroups) == 0 {
		return rates
	}
	for i := range rates {
		if ds := ipDomains[rates[i].Name]; len(ds) > 0 {
			rates[i].Domains = append([]string(nil), ds...)
		}
		if gs := ipGroups[rates[i].Name]; len(gs) > 0 {
			rates[i].Groups = append([]string(nil), gs...)
		}
	}
	return rates
}

// DomainRate returns a copy of the outcome counters for one domain.
func (s *Stats) DomainRate(domain string) Rate {
	if s == nil {
		return Rate{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.data.Domains[normalizeDomain(domain)]; r != nil {
		return *r
	}
	return Rate{}
}

func sortedRates(m map[string]*Rate) []NamedRate {
	out := make([]NamedRate, 0, len(m))
	for name, r := range m {
		if r == nil {
			continue
		}
		out = append(out, NamedRate{Name: name, Rate: *r})
	}
	sort.Slice(out, func(i, j int) bool {
		vi, vj := out[i].Visits+out[i].Attempts, out[j].Visits+out[j].Attempts
		if vi == vj {
			return out[i].Name < out[j].Name
		}
		return vi > vj
	})
	return out
}

// globalStats lets deep code (FetchHTTPS, the SOCKS race) record without
// threading a *Stats through every signature. Commands set it at startup.
var globalStats atomic.Pointer[Stats]

// SetStats installs the process-wide stats ledger (nil disables recording).
func SetStats(s *Stats) { globalStats.Store(s) }

// CurrentStats returns the process-wide stats ledger, which may be nil.
func CurrentStats() *Stats { return globalStats.Load() }

// RecordAttempt records one attempt on the process-wide ledger.
func RecordAttempt(domain, group, strategy, ip string, ok bool, latency time.Duration, errMsg string) {
	if s := globalStats.Load(); s != nil {
		s.Record(domain, group, strategy, ip, ok, latency, errMsg)
	}
}

// RecordVisitMode records one high-level visit with mode, group, access IP, and latency.
func RecordVisitMode(mode ConnectMode, domain, group, upstream, ip string, ok bool, latency time.Duration, errMsg string) {
	if s := globalStats.Load(); s != nil {
		s.RecordVisitMode(mode, domain, group, upstream, ip, ok, latency, errMsg)
	}
}

// RecordTraffic records request/response bytes on the process-wide ledger.
func RecordTraffic(mode ConnectMode, domain, group, upstream, ip string, reqBytes, respBytes int64) {
	if s := globalStats.Load(); s != nil {
		s.RecordTraffic(mode, domain, group, upstream, ip, reqBytes, respBytes)
	}
}
