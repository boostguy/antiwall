package edgeway

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultStatePath is the unified persistent file storing both the IP
	// reachability cache and cumulative statistics.
	DefaultStatePath = "state.json"
	stateVersion     = 1
)

// AppSettings holds persistent runtime settings stored in the owner-only (0600)
// state.json file alongside the IP cache and statistics.
type AppSettings struct {
	Region         string   `json:"region,omitempty"`
	Policy         string   `json:"policy,omitempty"`
	SS             string   `json:"ss,omitempty"`
	SSEnabled      *bool    `json:"ss_enabled,omitempty"`
	Addr           string   `json:"addr,omitempty"`
	ForcedFallback []string `json:"forced_fallback,omitempty"`
}

// BoolPtr returns a pointer to v.
func BoolPtr(v bool) *bool { return &v }

// IsSSEnabled reports whether Shadowsocks is enabled in settings. When
// SSEnabled is omitted (nil), it defaults to true (effective only if SS != "").
func (a AppSettings) IsSSEnabled() bool {
	if a.SSEnabled == nil {
		return true
	}
	return *a.SSEnabled
}

func (a AppSettings) clone() AppSettings {
	out := a
	if a.SSEnabled != nil {
		v := *a.SSEnabled
		out.SSEnabled = &v
	}
	if len(a.ForcedFallback) > 0 {
		out.ForcedFallback = append([]string(nil), a.ForcedFallback...)
	}
	return out
}

func (a AppSettings) isZero() bool {
	return a.Region == "" && a.Policy == "" && a.SS == "" && a.SSEnabled == nil && a.Addr == "" && len(a.ForcedFallback) == 0
}

func settingsEqual(a, b AppSettings) bool {
	if a.Region != b.Region || a.Policy != b.Policy || a.SS != b.SS || a.Addr != b.Addr {
		return false
	}
	if (a.SSEnabled == nil) != (b.SSEnabled == nil) {
		return false
	}
	if a.SSEnabled != nil && *a.SSEnabled != *b.SSEnabled {
		return false
	}
	if len(a.ForcedFallback) != len(b.ForcedFallback) {
		return false
	}
	for i := range a.ForcedFallback {
		if a.ForcedFallback[i] != b.ForcedFallback[i] {
			return false
		}
	}
	return true
}

type stateFile struct {
	Version   int          `json:"version"`
	UpdatedAt time.Time    `json:"updated_at,omitempty"`
	Settings  *AppSettings `json:"settings,omitempty"`
	Cache     *cacheData   `json:"cache"`
	Stats     *statsData   `json:"stats"`
}

// StateStore persists settings, the IP reachability cache, and cumulative
// statistics in a single owner-readable (0600), atomically written JSON file.
type StateStore struct {
	path       string
	saveMu     sync.Mutex
	gen        atomic.Uint64 // incremented on every state mutation
	savedGen   atomic.Uint64 // generation last persisted successfully
	settingsMu sync.RWMutex
	settings   AppSettings
	cache      *IPCache
	stats      *Stats
}

// markDirty advances the mutation generation counter so the next Save writes
// to disk. Using a counter (instead of a bare bool) keeps concurrent mutations
// arriving mid-write from being lost when Save finishes.
func (s *StateStore) markDirty() {
	if s == nil {
		return
	}
	s.gen.Add(1)
}

// IsDirty reports whether in-memory state has unsaved changes.
func (s *StateStore) IsDirty() bool {
	if s == nil {
		return false
	}
	return s.gen.Load() != s.savedGen.Load()
}

// OpenState loads a unified state file at path, returning a fresh empty store
// if the file does not exist yet.
func OpenState(path string) (*StateStore, error) {
	st := &StateStore{
		path:  path,
		cache: newIPCache(""),
		stats: newStats(""),
	}
	st.cache.onSave = st.Save
	st.cache.onDirty = st.markDirty
	st.stats.onSave = st.Save
	st.stats.onDirty = st.markDirty

	if path == "" {
		return st, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return nil, err
	}
	if len(b) == 0 {
		return st, nil
	}
	var sf stateFile
	if err := json.Unmarshal(b, &sf); err != nil {
		return nil, fmt.Errorf("parse state %s: %w", path, err)
	}
	if sf.Settings != nil {
		st.settings = *sf.Settings
	}
	if sf.Cache != nil {
		st.cache.loadData(sf.Cache)
	}
	if sf.Stats != nil {
		st.stats.loadData(sf.Stats)
	}
	return st, nil
}

// Path returns the backing file path.
func (s *StateStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Cache returns the IPCache backed by this unified state file.
func (s *StateStore) Cache() *IPCache {
	if s == nil {
		return nil
	}
	return s.cache
}

// Stats returns the Stats ledger backed by this unified state file.
func (s *StateStore) Stats() *Stats {
	if s == nil {
		return nil
	}
	return s.stats
}

// Settings returns a copy of the persisted runtime settings.
func (s *StateStore) Settings() AppSettings {
	if s == nil {
		return AppSettings{}
	}
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.settings.clone()
}

// SetSettings updates the in-memory runtime settings. Call Save to flush to disk.
func (s *StateStore) SetSettings(cfg AppSettings) {
	if s == nil {
		return
	}
	s.settingsMu.Lock()
	changed := !settingsEqual(s.settings, cfg)
	if changed {
		s.settings = cfg.clone()
	}
	s.settingsMu.Unlock()
	if changed {
		s.markDirty()
	}
}

// Save atomically writes settings, the IP cache, and statistics to the unified
// state file with owner-only (0600) permissions. If nothing has changed since
// OpenState or the last successful Save, it returns immediately with zero I/O.
func (s *StateStore) Save() error {
	if s == nil {
		return nil
	}
	if s.path == "" {
		return errors.New("state path is empty")
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	curGen := s.gen.Load()
	if curGen == s.savedGen.Load() {
		return nil
	}

	var settingsPtr *AppSettings
	cur := s.Settings()
	if !cur.isZero() {
		settingsPtr = &cur
	}
	sf := stateFile{
		Version:   stateVersion,
		UpdatedAt: time.Now(),
		Settings:  settingsPtr,
		Cache:     s.cache.cloneData(),
		Stats:     s.stats.cloneData(),
	}
	b, err := json.MarshalIndent(&sf, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicWritePrivateFile(s.path, append(b, '\n')); err != nil {
		return err
	}
	s.savedGen.Store(curGen)
	return nil
}

// atomicWritePrivateFile writes data to a unique temp file in the destination
// directory with 0600 permissions, syncs it, and atomically renames it into
// place.
func atomicWritePrivateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".edgeway-state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpName)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	var renameErr error
	attempts := 1
	if runtime.GOOS == "windows" {
		attempts = 4
	}
	for i := 0; i < attempts; i++ {
		if renameErr = os.Rename(tmpName, path); renameErr == nil {
			return nil
		}
		if i+1 < attempts {
			time.Sleep(20 * time.Millisecond)
		}
	}
	_ = os.Remove(tmpName)
	return renameErr
}
