//go:build windows || darwin

package main

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fyne.io/systray"
)

const defaultTrayEnabled = true

type trayConfig struct {
	Enabled     bool
	Tooltip     string
	SettingsURL string
	LogsURL     string
	OnQuit      func()
}

var trayActive atomic.Bool

func stopTrayUI() {
	if trayActive.CompareAndSwap(true, false) {
		systray.Quit()
	}
}

func runWithTray(cfg trayConfig, runServer func() error) error {
	if !cfg.Enabled {
		return runServer()
	}

	srvErrCh := make(chan error, 1)
	go func() {
		err := runServer()
		srvErrCh <- err
		stopTrayUI()
	}()

	var menuStopOnce sync.Once
	menuStop := make(chan struct{})
	closeMenuStop := func() {
		menuStopOnce.Do(func() { close(menuStop) })
	}

	onReady := func() {
		trayActive.Store(true)
		if icon := trayIconBytes(); len(icon) > 0 {
			systray.SetTemplateIcon(icon, icon)
		}
		systray.SetTooltip(cfg.Tooltip)

		mSetting := systray.AddMenuItem("Open Setting", "Open edgeway stats & settings in browser")
		mLog := systray.AddMenuItem("Log", "Open edgeway live logs in browser")
		systray.AddSeparator()
		mQuit := systray.AddMenuItem("Quit", "Stop edgeway and restore system proxy")

		go func() {
			for {
				select {
				case <-mSetting.ClickedCh:
					go openBrowserURL(cfg.SettingsURL)
				case <-mLog.ClickedCh:
					go openBrowserURL(cfg.LogsURL)
				case <-mQuit.ClickedCh:
					if cfg.OnQuit != nil {
						cfg.OnQuit()
					}
					stopTrayUI()
					return
				case <-menuStop:
					return
				}
			}
		}()
	}

	onExit := func() {
		trayActive.Store(false)
		closeMenuStop()
		if cfg.OnQuit != nil {
			cfg.OnQuit()
		}
	}

	// systray.Run must execute on the main OS thread on macOS (AppKit) and works
	// cleanly on the main thread on Windows as well.
	systray.Run(onReady, onExit)

	select {
	case err := <-srvErrCh:
		return err
	case <-time.After(2 * time.Second):
		return nil
	}
}

func isAllowedBrowserURL(rawURL string) bool {
	return strings.HasPrefix(rawURL, "http://") || strings.HasPrefix(rawURL, "https://")
}
