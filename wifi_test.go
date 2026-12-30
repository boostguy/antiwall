package edgeway

import (
	"slices"
	"testing"
)

func TestParseNetworkProxy(t *testing.T) {
	p := parseNetworkProxy("Enabled: Yes\nServer: 127.0.0.1\nPort: 1080\nAuthenticated Proxy Enabled: 0\n")
	if !p.Enabled || p.Server != "127.0.0.1" || p.Port != 1080 {
		t.Fatalf("parsed %+v", p)
	}

	p = parseNetworkProxy("Enabled: No\nServer: \nPort: 0\n")
	if p.Enabled || p.Server != "" || p.Port != 0 {
		t.Fatalf("disabled parsed %+v", p)
	}

	p = parseNetworkProxy("")
	if p.Enabled || p.Server != "" || p.Port != 0 {
		t.Fatalf("empty parsed %+v", p)
	}
}

func TestWiFiHTTPProxyCommandsSetAllProxies(t *testing.T) {
	cmds := wifiHTTPProxyCommands("Wi-Fi", "127.0.0.1", "1080", true)
	want := map[string][]string{
		"-setwebproxy":            {"Wi-Fi", "127.0.0.1", "1080"},
		"-setwebproxystate":       {"Wi-Fi", "on"},
		"-setsecurewebproxy":      {"Wi-Fi", "127.0.0.1", "1080"},
		"-setsecurewebproxystate": {"Wi-Fi", "on"},
	}
	seen := make(map[string][]string, len(cmds))
	for _, argv := range cmds {
		if len(argv) < 2 {
			t.Fatalf("short command %q", argv)
		}
		seen[argv[1]] = argv[2:]
	}
	for flag, args := range want {
		if !slices.Equal(seen[flag], args) {
			t.Errorf("%s args = %q, want %q", flag, seen[flag], args)
		}
	}
	if len(seen) != len(want) {
		t.Errorf("commands = %v, want %v", seen, want)
	}
}

func TestWiFiHTTPProxyCommandsDisableAllProxies(t *testing.T) {
	cmds := wifiHTTPProxyCommands("Wi-Fi", "127.0.0.1", "1080", false)
	want := map[string]bool{
		"-setwebproxystate":       true,
		"-setsecurewebproxystate": true,
	}
	seen := make(map[string]bool, len(cmds))
	for _, argv := range cmds {
		if len(argv) < 2 {
			t.Fatalf("short command %q", argv)
		}
		seen[argv[1]] = true
		if argv[len(argv)-1] != "off" {
			t.Errorf("%s should turn the proxy off, got %q", argv[1], argv[len(argv)-1])
		}
	}
	for flag := range want {
		if !seen[flag] {
			t.Errorf("missing %s in %v", flag, cmds)
		}
	}
	if len(seen) != len(want) {
		t.Errorf("disable touched unexpected settings: %v", seen)
	}
}

func TestWinProxyServerFormatAndParse(t *testing.T) {
	got := formatWinProxyServer("127.0.0.1", 1080)
	if got != "http=127.0.0.1:1080;https=127.0.0.1:1080" {
		t.Fatalf("formatWinProxyServer = %q", got)
	}

	st := parseWinProxyServer(true, got)
	if !st.Enabled || st.Server != "127.0.0.1" || st.Port != 1080 || !st.SecureEnabled || st.SecureServer != "127.0.0.1" || st.SecurePort != 1080 {
		t.Fatalf("per-scheme enabled parsed %+v", st)
	}

	stOff := parseWinProxyServer(false, got)
	if stOff.Enabled || stOff.SecureEnabled {
		t.Fatalf("disabled parsed %+v, want Enabled=false SecureEnabled=false", stOff)
	}

	stGlobal := parseWinProxyServer(true, "127.0.0.1:7890")
	if !stGlobal.Enabled || stGlobal.Server != "127.0.0.1" || stGlobal.Port != 7890 || !stGlobal.SecureEnabled || stGlobal.SecurePort != 7890 {
		t.Fatalf("global format parsed %+v", stGlobal)
	}

	stPrefixed := parseWinProxyServer(true, "http=http://127.0.0.1:8080;https=https://127.0.0.1:8443;socks=127.0.0.1:1080")
	if !stPrefixed.Enabled || stPrefixed.Server != "127.0.0.1" || stPrefixed.Port != 8080 ||
		!stPrefixed.SecureEnabled || stPrefixed.SecureServer != "127.0.0.1" || stPrefixed.SecurePort != 8443 {
		t.Fatalf("prefixed per-scheme parsed %+v", stPrefixed)
	}
}
