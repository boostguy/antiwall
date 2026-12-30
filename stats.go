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
	statsVersion   = 3
	statsSaveEvery = 5 * time.Second
)

// Rate counts attempts, visits, transferred bytes, and latency for one domain,
// strategy, policy, upstream proxy, mode, or destination IP.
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

type modeGroupData struct {
	Domains   map[string]*Rate `json:"domains,omitempty"`
	Policies  map[string]*Rate `json:"policies,omitempty"`
	Upstreams map[string]*Rate `json:"upstreams,omitempty"`
	IPs       map[string]*Rate `json:"ips,omitempty"`
}

func newModeGroupData() *modeGroupData {
	return &modeGroupData{
		Domains:   make(map[string]*Rate),
		Policies:  make(map[string]*Rate),
		Upstreams: make(map[string]*Rate),
		IPs:       make(map[string]*Rate),
	}
}

func (g *modeGroupData) ensureMaps() {
	if g.Domains == nil {
		g.Domains = make(map[string]*Rate)
	}
	if g.Policies == nil {
		g.Policies = make(map[string]*Rate)
	}
	if g.Upstreams == nil {
		g.Upstreams = make(map[string]*Rate)
	}
	if g.IPs == nil {
		g.IPs = make(map[string]*Rate)
	}
}

type statsData struct {
	Version    int                       `json:"version"`
	UpdatedAt  time.Time                 `json:"updated_at,omitempty"`
	Modes      map[string]*Rate          `json:"modes,omitempty"`
	Domains    map[string]*Rate          `json:"domains"`
	Policies   map[string]*Rate          `json:"policies"`
	Strategies map[string]*Rate          `json:"strategies"`
	Upstreams  map[string]*Rate          `json:"upstreams"`
	IPs        map[string]*Rate          `json:"ips"`
	IPDomains  map[string][]string       `json:"ip_domains,omitempty"`
	Groups     map[string]*modeGroupData `json:"groups,omitempty"`
}

// Stats is a persistent success/failure, byte-count, and latency ledger for
// domains, strategies, policies, upstreams, destination IPs, and connect modes.
// It is safe for concurrent use.
type Stats struct {
	mu       sync.Mutex
	path     string
	onSave   func() error
	data     statsData
	lastSave time.Time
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
	if s.data.Policies == nil {
		s.data.Policies = make(map[string]*Rate)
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
	if s.data.Groups == nil {
		s.data.Groups = make(map[string]*modeGroupData)
	}
	for _, g := range s.data.Groups {
		if g != nil {
			g.ensureMaps()
		}
	}
	s.data.Version = statsVersion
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
		Policies:   cloneRateMap(s.data.Policies),
		Strategies: cloneRateMap(s.data.Strategies),
		Upstreams:  cloneRateMap(s.data.Upstreams),
		IPs:        cloneRateMap(s.data.IPs),
		IPDomains:  make(map[string][]string, len(s.data.IPDomains)),
		Groups:     make(map[string]*modeGroupData, len(s.data.Groups)),
	}
	for ip, ds := range s.data.IPDomains {
		out.IPDomains[ip] = append([]string(nil), ds...)
	}
	for mode, g := range s.data.Groups {
		if g == nil {
			continue
		}
		out.Groups[mode] = &modeGroupData{
			Domains:   cloneRateMap(g.Domains),
			Policies:  cloneRateMap(g.Policies),
			Upstreams: cloneRateMap(g.Upstreams),
			IPs:       cloneRateMap(g.IPs),
		}
	}
	return out
}

func newStatsData() statsData {
	return statsData{
		Version:    statsVersion,
		Modes:      make(map[string]*Rate),
		Domains:    make(map[string]*Rate),
		Policies:   make(map[string]*Rate),
		Strategies: make(map[string]*Rate),
		Upstreams:  make(map[string]*Rate),
		IPs:        make(map[string]*Rate),
		IPDomains:  make(map[string][]string),
		Groups:     make(map[string]*modeGroupData),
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

// Record adds one low-level attempt. domain/policy/strategy/ip may be empty.
func (s *Stats) Record(domain, policy, strategy, ip string, ok bool, latency time.Duration, errMsg string) {
	if s == nil {
		return
	}
	now := time.Now()
	d := normalizeDomain(domain)
	s.mu.Lock()
	s.data.UpdatedAt = now
	bumpRate(s.data.Domains, d, ok, latency, now, errMsg)
	bumpRate(s.data.Policies, policy, ok, latency, now, errMsg)
	bumpRate(s.data.Strategies, strategy, ok, latency, now, errMsg)
	bumpRate(s.data.IPs, ip, ok, latency, now, errMsg)
	s.recordIPDomainLocked(ip, d)
	due := time.Since(s.lastSave) >= statsSaveEvery
	if due {
		s.lastSave = now
	}
	s.mu.Unlock()
	if due {
		go func() { _ = s.Save() }()
	}
}

// RecordVisitMode adds one high-level visit attributed to a connect mode
// (bypass, break, fallback), domain, policy, upstream, access IP, and latency.
func (s *Stats) RecordVisitMode(mode ConnectMode, domain, policy, upstream, ip string, ok bool, latency time.Duration, errMsg string) {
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
	bumpVisit(s.data.Policies, policy, ok, latency, now, errMsg)
	bumpVisit(s.data.Upstreams, upstream, ok, latency, now, errMsg)
	bumpVisit(s.data.IPs, ip, ok, latency, now, errMsg)
	s.recordIPDomainLocked(ip, d)
	if m != "" {
		g := s.ensureGroupLocked(m)
		bumpVisit(g.Domains, d, ok, latency, now, errMsg)
		bumpVisit(g.Policies, policy, ok, latency, now, errMsg)
		bumpVisit(g.Upstreams, upstream, ok, latency, now, errMsg)
		bumpVisit(g.IPs, ip, ok, latency, now, errMsg)
	}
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
// domain, policy, upstream, access IP, and mode-grouped counters.
func (s *Stats) RecordTraffic(mode ConnectMode, domain, policy, upstream, ip string, reqBytes, respBytes int64) {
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
	bumpBytes(s.data.Policies, policy, reqBytes, respBytes, now)
	bumpBytes(s.data.Upstreams, upstream, reqBytes, respBytes, now)
	bumpBytes(s.data.IPs, ip, reqBytes, respBytes, now)
	s.recordIPDomainLocked(ip, d)
	if m != "" {
		g := s.ensureGroupLocked(m)
		bumpBytes(g.Domains, d, reqBytes, respBytes, now)
		bumpBytes(g.Policies, policy, reqBytes, respBytes, now)
		bumpBytes(g.Upstreams, upstream, reqBytes, respBytes, now)
		bumpBytes(g.IPs, ip, reqBytes, respBytes, now)
	}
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

func (s *Stats) ensureGroupLocked(mode string) *modeGroupData {
	g := s.data.Groups[mode]
	if g == nil {
		g = newModeGroupData()
		s.data.Groups[mode] = g
	}
	g.ensureMaps()
	return g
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
	return s.Save()
}

// ModeGroupSnapshot is the per-connect-mode breakdown used by the web UI.
type ModeGroupSnapshot struct {
	Mode      ConnectMode
	Summary   Rate
	Domains   []NamedRate
	Policies  []NamedRate
	Upstreams []NamedRate
	IPs       []NamedRate
}

// StatsSnapshot is a read-only copy used by the web UI.
type StatsSnapshot struct {
	UpdatedAt  time.Time
	Modes      []NamedRate
	Groups     []ModeGroupSnapshot
	Domains    []NamedRate
	Policies   []NamedRate
	Strategies []NamedRate
	Upstreams  []NamedRate
	IPs        []NamedRate
}

type NamedRate struct {
	Name    string
	Domains []string
	Rate
}

func (s *Stats) Snapshot() StatsSnapshot {
	if s == nil {
		return StatsSnapshot{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	modeOrder := []ConnectMode{ModeBypass, ModeBreak, ModeFallback}
	var groups []ModeGroupSnapshot
	for _, m := range modeOrder {
		var summary Rate
		if r := s.data.Modes[string(m)]; r != nil {
			summary = *r
		}
		mg := ModeGroupSnapshot{
			Mode:    m,
			Summary: summary,
		}
		if g := s.data.Groups[string(m)]; g != nil {
			mg.Domains = sortedRates(g.Domains)
			mg.Policies = sortedRates(g.Policies)
			mg.Upstreams = sortedRates(g.Upstreams)
			mg.IPs = attachIPDomains(sortedRates(g.IPs), s.data.IPDomains)
		}
		groups = append(groups, mg)
	}
	return StatsSnapshot{
		UpdatedAt:  s.data.UpdatedAt,
		Modes:      sortedRates(s.data.Modes),
		Groups:     groups,
		Domains:    sortedRates(s.data.Domains),
		Policies:   sortedRates(s.data.Policies),
		Strategies: sortedRates(s.data.Strategies),
		Upstreams:  sortedRates(s.data.Upstreams),
		IPs:        attachIPDomains(sortedRates(s.data.IPs), s.data.IPDomains),
	}
}

func attachIPDomains(rates []NamedRate, ipDomains map[string][]string) []NamedRate {
	if len(ipDomains) == 0 {
		return rates
	}
	for i := range rates {
		if ds := ipDomains[rates[i].Name]; len(ds) > 0 {
			rates[i].Domains = append([]string(nil), ds...)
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
func RecordAttempt(domain, policy, strategy, ip string, ok bool, latency time.Duration, errMsg string) {
	if s := globalStats.Load(); s != nil {
		s.Record(domain, policy, strategy, ip, ok, latency, errMsg)
	}
}

// RecordVisitMode records one high-level visit with mode, access IP, and latency.
func RecordVisitMode(mode ConnectMode, domain, policy, upstream, ip string, ok bool, latency time.Duration, errMsg string) {
	if s := globalStats.Load(); s != nil {
		s.RecordVisitMode(mode, domain, policy, upstream, ip, ok, latency, errMsg)
	}
}

// RecordTraffic records request/response bytes on the process-wide ledger.
func RecordTraffic(mode ConnectMode, domain, policy, upstream, ip string, reqBytes, respBytes int64) {
	if s := globalStats.Load(); s != nil {
		s.RecordTraffic(mode, domain, policy, upstream, ip, reqBytes, respBytes)
	}
}
