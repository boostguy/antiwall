package main

import (
	"reflect"
	"testing"

	"github.com/boostguy/edgeway"
)

func TestResolveStartupSettings(t *testing.T) {
	const savedSS = "ss://chacha20-ietf-poly1305:saved-secret@203.0.113.5:443"
	const cliSS = "ss://aes-256-gcm:cli-secret@203.0.113.6:8388"

	saved := edgeway.AppSettings{
		Region:         "overseas",
		Policy:         "work",
		SS:             savedSS,
		SSEnabled:      edgeway.BoolPtr(false),
		Addr:           "0.0.0.0:1080",
		ForcedFallback: []string{"api.example.com"},
	}

	// 1. No explicit CLI flags -> restore region, SS link, stopped state, addr, and forced domains.
	reg, pol, ss, up, ssEn, addr, forced, err := resolveStartupSettings(saved, map[string]bool{}, "china", "work", "", "127.0.0.1:1080")
	if err != nil {
		t.Fatalf("restore from saved: %v", err)
	}
	if reg != edgeway.RegionOverseas || pol != edgeway.PolicyWork || ss != savedSS || up == nil || ssEn || addr != "0.0.0.0:1080" || !reflect.DeepEqual(forced, []string{"api.example.com"}) {
		t.Fatalf("got reg=%q pol=%q ss=%q up=%v ssEn=%v addr=%q forced=%v", reg, pol, ss, up, ssEn, addr, forced)
	}

	// 2. Legacy saved state without ss_enabled defaults ss_enabled to true and region to china.
	legacy := edgeway.AppSettings{SS: savedSS}
	reg, _, ss, up, ssEn, _, _, err = resolveStartupSettings(legacy, map[string]bool{}, "china", "work", "", "127.0.0.1:1080")
	if err != nil {
		t.Fatalf("legacy saved: %v", err)
	}
	if reg != edgeway.RegionChina || ss != savedSS || up == nil || !ssEn {
		t.Fatalf("legacy should default region=china & ss_enabled=true, got reg=%q ss=%q up=%v ssEn=%v", reg, ss, up, ssEn)
	}

	// 3. Explicit -region & -ss override saved values and default ss_enabled=true.
	reg, pol, ss, up, ssEn, addr, _, err = resolveStartupSettings(saved, map[string]bool{"region": true, "ss": true, "addr": true}, "china", "work", cliSS, "127.0.0.1:2080")
	if err != nil {
		t.Fatalf("cli override: %v", err)
	}
	if reg != edgeway.RegionChina || pol != edgeway.PolicyWork || ss != cliSS || up == nil || !ssEn || addr != "127.0.0.1:2080" {
		t.Fatalf("got reg=%q pol=%q ss=%q up=%v ssEn=%v addr=%q", reg, pol, ss, up, ssEn, addr)
	}

	// 4. Explicit -ss "" clears saved SS link (Shadowsocks cannot start without a link).
	_, _, ss, up, _, _, _, err = resolveStartupSettings(saved, map[string]bool{"ss": true}, "china", "work", "", "127.0.0.1:1080")
	if err != nil {
		t.Fatalf("explicit empty ss: %v", err)
	}
	if ss != "" || up != nil {
		t.Fatalf("explicit empty -ss should clear upstream, got ss=%q up=%v", ss, up)
	}

	// 5. Corrupt saved settings degrade gracefully instead of crashing startup.
	corrupt := edgeway.AppSettings{Region: "mars", Policy: "bogus", SS: "ss://bad-uri"}
	reg, pol, ss, up, ssEn, addr, _, err = resolveStartupSettings(corrupt, map[string]bool{}, "china", "work", "", "127.0.0.1:1080")
	if err != nil {
		t.Fatalf("corrupt saved settings should degrade safely, got err: %v", err)
	}
	if reg != edgeway.RegionChina || pol != edgeway.PolicyWork || ss != "" || up != nil || !ssEn || addr != "127.0.0.1:1080" {
		t.Fatalf("unexpected fallback: reg=%q pol=%q ss=%q up=%v ssEn=%v addr=%q", reg, pol, ss, up, ssEn, addr)
	}

	// 6. Invalid explicit CLI flags still return an error.
	if _, _, _, _, _, _, _, err := resolveStartupSettings(edgeway.AppSettings{}, map[string]bool{"ss": true}, "china", "work", "ss://bad-uri", "127.0.0.1:1080"); err == nil {
		t.Fatalf("invalid explicit -ss must fail")
	}
	if _, _, _, _, _, _, _, err := resolveStartupSettings(edgeway.AppSettings{}, map[string]bool{"region": true}, "mars", "work", "", "127.0.0.1:1080"); err == nil {
		t.Fatalf("invalid explicit -region must fail")
	}
}
