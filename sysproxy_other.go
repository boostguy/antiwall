//go:build !darwin && !windows

package edgeway

import (
	"fmt"
	"runtime"
)

// WiFiService is only supported on macOS and Windows.
func WiFiService() (string, error) {
	return "", fmt.Errorf("system HTTP proxy configuration is only implemented on macOS and Windows (current OS: %s)", runtime.GOOS)
}

func readSystemHTTPProxy() (WiFiHTTPProxyStatus, error) {
	return WiFiHTTPProxyStatus{}, fmt.Errorf("system HTTP proxy configuration is only implemented on macOS and Windows (current OS: %s)", runtime.GOOS)
}

func setSystemHTTPProxy(string, int, bool) error {
	return fmt.Errorf("system HTTP proxy configuration is only implemented on macOS and Windows (current OS: %s)", runtime.GOOS)
}
