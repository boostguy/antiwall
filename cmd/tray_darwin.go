//go:build darwin

package main

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
)

//go:embed tray_icon.png
var embeddedTrayIconPNG []byte

func trayIconBytes() []byte {
	return embeddedTrayIconPNG
}

func attachParentConsole() bool {
	return true
}

func showFatalError(msg string) {
	fmt.Fprintln(os.Stderr, msg)
}

func showWarning(string) {}

func openBrowserURL(rawURL string) {
	if !isAllowedBrowserURL(rawURL) {
		return
	}
	_ = exec.Command("/usr/bin/open", rawURL).Start()
}
