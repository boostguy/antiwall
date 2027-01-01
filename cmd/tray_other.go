//go:build !windows && !darwin

package main

import (
	"fmt"
	"os"
)

const defaultTrayEnabled = false

type trayConfig struct {
	Enabled     bool
	Tooltip     string
	SettingsURL string
	LogsURL     string
	OnQuit      func()
}

func attachParentConsole() bool {
	return true
}

func showFatalError(msg string) {
	fmt.Fprintln(os.Stderr, msg)
}

func showWarning(string) {}

func stopTrayUI() {}

func runWithTray(cfg trayConfig, runServer func() error) error {
	return runServer()
}
