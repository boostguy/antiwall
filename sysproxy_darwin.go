//go:build darwin

package edgeway

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// WiFiService returns the macOS network service that represents Wi-Fi.
func WiFiService() (string, error) {
	out, err := exec.Command("/usr/sbin/networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return "", fmt.Errorf("networksetup -listallnetworkservices: %w", err)
	}
	var fallback string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") {
			continue
		}
		l := strings.ToLower(line)
		if strings.Contains(l, "wi-fi") || strings.Contains(l, "wifi") || strings.Contains(l, "airport") {
			return line, nil
		}
		if fallback == "" {
			fallback = line
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("no network service found")
}

func readSystemHTTPProxy() (WiFiHTTPProxyStatus, error) {
	svc, err := WiFiService()
	if err != nil {
		return WiFiHTTPProxyStatus{}, err
	}
	web, webDetail, err := readNetworkProxy(svc, "-getwebproxy")
	if err != nil {
		return WiFiHTTPProxyStatus{Service: svc}, err
	}
	secure, secureDetail, err := readNetworkProxy(svc, "-getsecurewebproxy")
	if err != nil {
		return WiFiHTTPProxyStatus{Service: svc}, err
	}
	return WiFiHTTPProxyStatus{
		Service:       svc,
		Enabled:       web.Enabled,
		Server:        web.Server,
		Port:          web.Port,
		SecureEnabled: secure.Enabled,
		SecureServer:  secure.Server,
		SecurePort:    secure.Port,
		Detail:        strings.TrimSpace(webDetail + "\n" + secureDetail),
	}, nil
}

func readNetworkProxy(svc, flag string) (networkProxy, string, error) {
	out, err := exec.Command("/usr/sbin/networksetup", flag, svc).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return networkProxy{}, text, fmt.Errorf("networksetup %s: %s: %w", flag, text, err)
	}
	return parseNetworkProxy(text), text, nil
}

func setSystemHTTPProxy(host string, port int, enable bool) error {
	svc, err := WiFiService()
	if err != nil {
		return err
	}
	portStr := strconv.Itoa(port)
	cmds := wifiHTTPProxyCommands(svc, host, portStr, enable)

	for _, argv := range cmds {
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		if err == nil {
			continue
		}
		adminErr := runAdminSequence(cmds)
		if adminErr != nil {
			return fmt.Errorf("%s: %s (admin retry: %v)",
				strings.Join(argv, " "), strings.TrimSpace(string(out)), adminErr)
		}
		return nil
	}
	return nil
}

func runAdminSequence(cmds [][]string) error {
	parts := make([]string, len(cmds))
	for i, argv := range cmds {
		quoted := make([]string, len(argv))
		for j, arg := range argv {
			quoted[j] = shellQuote(arg)
		}
		parts[i] = strings.Join(quoted, " ")
	}
	shellCmd := strings.Join(parts, " && ")
	script := fmt.Sprintf("do shell script %s with administrator privileges", appleScriptQuote(shellCmd))
	out, err := exec.Command("/usr/bin/osascript", "-e", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("admin prompt failed: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func appleScriptQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}
