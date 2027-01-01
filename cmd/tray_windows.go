//go:build windows

package main

import (
	_ "embed"
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"
)

//go:embed tray_icon.ico
var embeddedTrayIconICO []byte

const (
	swShowNormal = 1

	mbOK          = 0x00000000
	mbIconError   = 0x00000010
	mbIconWarning = 0x00000030

	attachParentProcess = ^uint32(0)
	stdOutputHandle     = ^uint32(10) // -11
	stdErrorHandle      = ^uint32(11) // -12
)

var (
	modKernel32       = syscall.NewLazyDLL("kernel32.dll")
	procAttachConsole = modKernel32.NewProc("AttachConsole")
	procGetStdHandle  = modKernel32.NewProc("GetStdHandle")

	modUser32       = syscall.NewLazyDLL("user32.dll")
	procMessageBoxW = modUser32.NewProc("MessageBoxW")

	modShell32        = syscall.NewLazyDLL("shell32.dll")
	procShellExecuteW = modShell32.NewProc("ShellExecuteW")

	consoleAttached atomic.Bool
)

func trayIconBytes() []byte {
	return embeddedTrayIconICO
}

// attachParentConsole re-attaches stdout/stderr to the parent cmd/PowerShell
// console when edgeway.exe is built with -H=windowsgui and invoked from a
// terminal. When double-clicked from Explorer, AttachConsole returns false and
// no console window is created.
func attachParentConsole() bool {
	if hasValidStdHandle(stdOutputHandle) || hasValidStdHandle(stdErrorHandle) {
		consoleAttached.Store(true)
		return true
	}
	r, _, _ := procAttachConsole.Call(uintptr(attachParentProcess))
	if r == 0 {
		return false
	}
	if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stdout = f
		os.Stderr = f
	}
	consoleAttached.Store(true)
	return true
}

func hasValidStdHandle(which uint32) bool {
	h, _, _ := procGetStdHandle.Call(uintptr(which))
	return h != 0 && h != uintptr(syscall.InvalidHandle)
}

func showFatalError(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	showMessageBox("edgeway", msg, mbOK|mbIconError)
}

func showWarning(msg string) {
	showMessageBox("edgeway — System Proxy Warning", msg, mbOK|mbIconWarning)
}

func showMessageBox(title, msg string, flags uint32) {
	if consoleAttached.Load() {
		return
	}
	titlePtr, _ := syscall.UTF16PtrFromString(title)
	msgPtr, _ := syscall.UTF16PtrFromString(msg)
	if titlePtr != nil && msgPtr != nil {
		_, _, _ = procMessageBoxW.Call(
			0,
			uintptr(unsafe.Pointer(msgPtr)),
			uintptr(unsafe.Pointer(titlePtr)),
			uintptr(flags),
		)
	}
}

func openBrowserURL(rawURL string) {
	if !isAllowedBrowserURL(rawURL) {
		return
	}
	verb, err := syscall.UTF16PtrFromString("open")
	if err != nil {
		return
	}
	target, err := syscall.UTF16PtrFromString(rawURL)
	if err != nil {
		return
	}
	_, _, _ = procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		0,
		0,
		swShowNormal,
	)
}
