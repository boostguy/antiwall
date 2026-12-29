package main

import (
	"testing"

	aaw "github.com/boostguy/antiwall"
)

func TestResolveStartupSettings(t *testing.T) {
	const savedSS = "ss://chacha20-ietf-poly1305:saved-secret@203.0.113.5:443"
	const cliSS = "ss://aes-256-gcm:cli-secret@203.0.113.6:8388"

	saved := aaw.AppSettings{
		Policy: "none",
		SS:     savedSS,
		Addr:   "0.0.0.0:1080",
	}

	// 1. No explicit CLI flags -> restore everything from state.json.
	pol, ss, up, addr, err := resolveStartupSettings(saved, map[string]bool{}, "work", "", "127.0.0.1:1080")
	if err != nil {
		t.Fatalf("restore from saved: %v", err)
	}
	if pol != aaw.PolicyNone || ss != savedSS || up == nil || addr != "0.0.0.0:1080" {
		t.Fatalf("got pol=%q ss=%q up=%v addr=%q", pol, ss, up, addr)
	}

	// 2. Explicit CLI flags override saved settings.
	pol, ss, up, addr, err = resolveStartupSettings(saved, map[string]bool{"policy": true, "ss": true, "addr": true}, "work", cliSS, "127.0.0.1:2080")
	if err != nil {
		t.Fatalf("cli override: %v", err)
	}
	if pol != aaw.PolicyWork || ss != cliSS || up == nil || addr != "127.0.0.1:2080" {
		t.Fatalf("got pol=%q ss=%q up=%v addr=%q", pol, ss, up, addr)
	}

	// 3. Explicit -ss "" clears saved SS link.
	_, ss, up, _, err = resolveStartupSettings(saved, map[string]bool{"ss": true}, "work", "", "127.0.0.1:1080")
	if err != nil {
		t.Fatalf("explicit empty ss: %v", err)
	}
	if ss != "" || up != nil {
		t.Fatalf("explicit empty -ss should disable upstream, got ss=%q up=%v", ss, up)
	}

	// 4. Corrupt saved settings degrade gracefully instead of crashing startup.
	corrupt := aaw.AppSettings{Policy: "bogus", SS: "ss://bad-uri"}
	pol, ss, up, addr, err = resolveStartupSettings(corrupt, map[string]bool{}, "work", "", "127.0.0.1:1080")
	if err != nil {
		t.Fatalf("corrupt saved settings should degrade safely, got err: %v", err)
	}
	if pol != aaw.PolicyWork || ss != "" || up != nil || addr != "127.0.0.1:1080" {
		t.Fatalf("unexpected fallback: pol=%q ss=%q up=%v addr=%q", pol, ss, up, addr)
	}

	// 5. Invalid explicit CLI flag still returns an error.
	if _, _, _, _, err := resolveStartupSettings(aaw.AppSettings{}, map[string]bool{"ss": true}, "work", "ss://bad-uri", "127.0.0.1:1080"); err == nil {
		t.Fatalf("invalid explicit -ss must fail")
	}
}
