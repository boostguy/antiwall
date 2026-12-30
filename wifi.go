package edgeway

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// WiFiHTTPProxyStatus describes the OS system HTTP and HTTPS proxy settings
// (macOS Wi-Fi network service or Windows HKCU Internet Settings).
type WiFiHTTPProxyStatus struct {
	Service       string
	Enabled       bool // HTTP proxy
	Server        string
	Port          int
	SecureEnabled bool // HTTPS proxy
	SecureServer  string
	SecurePort    int
	Detail        string
}

// WiFiHTTPProxy reads the current OS system HTTP and HTTPS proxy settings.
func WiFiHTTPProxy() (WiFiHTTPProxyStatus, error) {
	return readSystemHTTPProxy()
}

// SetWiFiHTTPProxy enables or disables the OS system HTTP and HTTPS proxy
// settings (macOS Wi-Fi via networksetup; Windows HKCU Internet Settings +
// WinINET refresh without requiring a UAC prompt).
func SetWiFiHTTPProxy(host string, port int, enable bool) error {
	if port <= 0 {
		port = 1080
	}
	return setSystemHTTPProxy(host, port, enable)
}

// SetWiFiHTTPProxyForAddr parses "host:port" and applies it to the OS system
// HTTP and HTTPS proxy settings.
func SetWiFiHTTPProxyForAddr(addr string, enable bool) error {
	host, port, err := SplitHostPortDefault(addr, 1080)
	if err != nil {
		return err
	}
	return SetWiFiHTTPProxy(host, port, enable)
}

func SplitHostPortDefault(addr string, defPort int) (string, int, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "127.0.0.1", defPort, nil
	}
	if !strings.Contains(addr, ":") {
		return addr, defPort, nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		i := strings.LastIndex(addr, ":")
		host = addr[:i]
		portStr = addr[i+1:]
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid address %q: %w", addr, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return host, port, nil
}

type networkProxy struct {
	Enabled bool
	Server  string
	Port    int
}

// parseNetworkProxy parses the "Enabled/Server/Port" output shared by macOS
// networksetup's -getwebproxy and -getsecurewebproxy.
func parseNetworkProxy(out string) networkProxy {
	var p networkProxy
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch strings.TrimSpace(key) {
		case "Enabled":
			p.Enabled = strings.EqualFold(val, "yes")
		case "Server":
			p.Server = val
		case "Port":
			p.Port, _ = strconv.Atoi(val)
		}
	}
	return p
}

// wifiHTTPProxyCommands returns the macOS networksetup commands for the HTTP
// (-setwebproxy) and HTTPS (-setsecurewebproxy) entries.
func wifiHTTPProxyCommands(svc, host, port string, enable bool) [][]string {
	if enable {
		return [][]string{
			{"/usr/sbin/networksetup", "-setwebproxy", svc, host, port},
			{"/usr/sbin/networksetup", "-setwebproxystate", svc, "on"},
			{"/usr/sbin/networksetup", "-setsecurewebproxy", svc, host, port},
			{"/usr/sbin/networksetup", "-setsecurewebproxystate", svc, "on"},
		}
	}
	return [][]string{
		{"/usr/sbin/networksetup", "-setwebproxystate", svc, "off"},
		{"/usr/sbin/networksetup", "-setsecurewebproxystate", svc, "off"},
	}
}

const defaultWinProxyOverride = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"

// formatWinProxyServer formats the Windows HKCU Internet Settings ProxyServer
// string so only HTTP and HTTPS traffic uses the proxy.
func formatWinProxyServer(host string, port int) string {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	return "http=" + addr + ";https=" + addr
}

// parseWinProxyServer parses Windows HKCU ProxyEnable + ProxyServer values
// (both global "host:port" and per-scheme "http=host:port;https=host:port").
func parseWinProxyServer(enabled bool, raw string) WiFiHTTPProxyStatus {
	st := WiFiHTTPProxyStatus{
		Service: "Windows Internet Settings",
		Detail:  strings.TrimSpace(raw),
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return st
	}
	if !strings.Contains(raw, "=") {
		h, p, err := splitWinProxyEndpoint(raw)
		if err == nil {
			st.Server, st.Port = h, p
			st.SecureServer, st.SecurePort = h, p
			if enabled {
				st.Enabled = true
				st.SecureEnabled = true
			}
		}
		return st
	}
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		scheme, ep, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		h, p, err := splitWinProxyEndpoint(ep)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(scheme)) {
		case "http":
			st.Server, st.Port = h, p
			st.Enabled = enabled
		case "https":
			st.SecureServer, st.SecurePort = h, p
			st.SecureEnabled = enabled
		}
	}
	return st
}

func splitWinProxyEndpoint(ep string) (string, int, error) {
	ep = strings.TrimSpace(ep)
	for _, prefix := range []string{"http://", "https://"} {
		if len(ep) > len(prefix) && strings.EqualFold(ep[:len(prefix)], prefix) {
			ep = ep[len(prefix):]
			break
		}
	}
	ep = strings.TrimSuffix(ep, "/")
	return SplitHostPortDefault(ep, 80)
}
