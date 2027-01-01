//go:build windows

package edgeway

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	winInternetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

var (
	modAdvapi32         = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKeyExW = modAdvapi32.NewProc("RegCreateKeyExW")
	procRegSetValueExW  = modAdvapi32.NewProc("RegSetValueExW")

	modWininet             = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW = modWininet.NewProc("InternetSetOptionW")
)

// WiFiService returns the Windows system proxy target label.
func WiFiService() (string, error) {
	return "Windows Internet Settings", nil
}

func readSystemHTTPProxy() (WiFiHTTPProxyStatus, error) {
	subkey, err := syscall.UTF16PtrFromString(winInternetSettingsKey)
	if err != nil {
		return WiFiHTTPProxyStatus{}, err
	}
	var hKey syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, subkey, 0, syscall.KEY_READ, &hKey); err != nil {
		return WiFiHTTPProxyStatus{Service: "Windows Internet Settings"}, fmt.Errorf("open HKCU Internet Settings: %w", err)
	}
	defer syscall.RegCloseKey(hKey)

	enabledVal, _ := regQueryDWORD(hKey, "ProxyEnable")
	serverVal, _ := regQueryString(hKey, "ProxyServer")
	return parseWinProxyServer(enabledVal != 0, serverVal), nil
}

// setSystemHTTPProxy updates HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings
// and notifies WinINET immediately. Because it writes to HKEY_CURRENT_USER,
// Windows applies the change for the signed-in user with no UAC/admin prompt.
func setSystemHTTPProxy(host string, port int, enable bool) error {
	subkey, err := syscall.UTF16PtrFromString(winInternetSettingsKey)
	if err != nil {
		return err
	}
	var hKey syscall.Handle
	r0, _, _ := procRegCreateKeyExW.Call(
		uintptr(syscall.HKEY_CURRENT_USER),
		uintptr(unsafe.Pointer(subkey)),
		0,
		0,
		0,
		uintptr(syscall.KEY_SET_VALUE|syscall.KEY_QUERY_VALUE),
		0,
		uintptr(unsafe.Pointer(&hKey)),
		0,
	)
	if r0 != 0 {
		return fmt.Errorf("open HKCU Internet Settings: %w", syscall.Errno(r0))
	}
	defer syscall.RegCloseKey(hKey)

	if enable {
		if err := regSetString(hKey, "ProxyServer", formatWinProxyServer(host, port)); err != nil {
			return fmt.Errorf("set ProxyServer: %w", err)
		}
		if curOverride, err := regQueryString(hKey, "ProxyOverride"); err != nil || curOverride == "" {
			if err := regSetString(hKey, "ProxyOverride", defaultWinProxyOverride); err != nil {
				return fmt.Errorf("set ProxyOverride: %w", err)
			}
		}
		if err := regSetDWORD(hKey, "ProxyEnable", 1); err != nil {
			return fmt.Errorf("set ProxyEnable: %w", err)
		}
	} else {
		if err := regSetDWORD(hKey, "ProxyEnable", 0); err != nil {
			return fmt.Errorf("disable ProxyEnable: %w", err)
		}
	}

	// Notify WinINET, Chromium/Edge, and Windows Settings immediately.
	if err := wininetNotifyChange(); err != nil {
		return err
	}
	// Verify the registry change actually stuck (some security suites silently
	// block or revert HKCU Internet Settings writes without returning an error).
	if enable {
		st, err := readSystemHTTPProxy()
		if err != nil {
			return fmt.Errorf("verify system proxy: %w", err)
		}
		if !st.Enabled || st.Port != port {
			return fmt.Errorf("registry update did not persist (ProxyEnable=%v, port=%d; may be blocked by security software or policy)", st.Enabled, st.Port)
		}
	}
	return nil
}

func regSetDWORD(hKey syscall.Handle, name string, val uint32) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r0, _, _ := procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(syscall.REG_DWORD),
		uintptr(unsafe.Pointer(&val)),
		4,
	)
	if r0 != 0 {
		return syscall.Errno(r0)
	}
	return nil
}

func regSetString(hKey syscall.Handle, name, val string) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	u16, err := syscall.UTF16FromString(val)
	if err != nil {
		return err
	}
	r0, _, _ := procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(syscall.REG_SZ),
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)*2),
	)
	if r0 != 0 {
		return syscall.Errno(r0)
	}
	return nil
}

func regQueryDWORD(hKey syscall.Handle, name string) (uint32, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var typ uint32
	var buf [4]byte
	bufLen := uint32(len(buf))
	if err := syscall.RegQueryValueEx(hKey, namePtr, nil, &typ, &buf[0], &bufLen); err != nil {
		return 0, err
	}
	if typ != syscall.REG_DWORD || bufLen < 4 {
		return 0, fmt.Errorf("unexpected registry type %d", typ)
	}
	return binary.LittleEndian.Uint32(buf[:]), nil
}

func regQueryString(hKey syscall.Handle, name string) (string, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	var typ uint32
	var bufLen uint32
	if err := syscall.RegQueryValueEx(hKey, namePtr, nil, &typ, nil, &bufLen); err != nil {
		return "", err
	}
	if bufLen == 0 {
		return "", nil
	}
	u16 := make([]uint16, (bufLen+1)/2)
	if err := syscall.RegQueryValueEx(hKey, namePtr, nil, &typ, (*byte)(unsafe.Pointer(&u16[0])), &bufLen); err != nil {
		return "", err
	}
	return syscall.UTF16ToString(u16), nil
}

func wininetNotifyChange() error {
	if r1, _, e1 := procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0); r1 == 0 {
		return fmt.Errorf("InternetSetOptionW(SETTINGS_CHANGED): %w", e1)
	}
	if r1, _, e1 := procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0); r1 == 0 {
		return fmt.Errorf("InternetSetOptionW(REFRESH): %w", e1)
	}
	return nil
}
