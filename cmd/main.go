package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/boostguy/edgeway"
)

var version = "1.2.dev"

func main() {
	attachParentConsole()
	flag.CommandLine.SetOutput(os.Stderr)

	showVersion := flag.Bool("version", false, "print edgeway version and exit")
	regionFlag := flag.String("region", "china", "user region: china (break DPI for foreign sites) or overseas (accelerate China sites from abroad)")
	policyFlag := flag.String("policy", "work", "routing policy: 1|work (3-tier + forced-fallback domains) or 2|none (3-tier without forced-fallback domains)")
	ssFlag := flag.String("ss", "", "fallback proxy link: ss://BASE64@host:port#tag, ss://method:pass@host:port (AEAD), or socks5://host:port (empty disables fallback)")
	updateFlag := flag.Bool("update", true, "update OS system HTTP and HTTPS proxy (macOS Wi-Fi / Windows Internet Settings) to -addr on startup and disable on exit")
	trayFlag := flag.Bool("tray", defaultTrayEnabled, "show system tray / menu bar icon with Open Setting / Log / Quit menu (Windows & macOS)")
	logLines := flag.Int("log", edgeway.DefaultMaxLogLines, "maximum number of log lines retained in memory (viewable at /logs; 0 disables buffering)")
	addr := flag.String("addr", "127.0.0.1:1080", "listen address for HTTP/HTTPS/SOCKS5 proxy and web UI (/stats, /logs)")
	stateFile := flag.String("state", edgeway.DefaultStatePath, "unified state file storing IP cache and statistics (0600)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("edgeway %s\n", version)
		return
	}

	explicit := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	resolvedStateFile := resolveStatePath(*stateFile)
	state, err := edgeway.OpenState(resolvedStateFile)
	if err != nil {
		showFatalError(fmt.Sprintf("open state: %v", err))
		os.Exit(1)
	}
	edgeway.SetStats(state.Stats())
	defer func() { _ = state.Save() }()

	region, policyMode, upstreamSpec, upstream, ssEnabled, listenAddr, forcedDomains, err := resolveStartupSettings(
		state.Settings(), explicit, *regionFlag, *policyFlag, *ssFlag, *addr,
	)
	if err != nil {
		showFatalError(err.Error())
		os.Exit(1)
	}

	focus := edgeway.DefaultFocusDomains()

	const cacheTTL = 10 * time.Minute
	rc, err := edgeway.OpenResolverCache(edgeway.CacheConfig{
		Cache:          state.Cache(),
		DNSServers:     edgeway.DefaultDNSServers,
		Port:           443,
		ConnectTimeout: 1500 * time.Millisecond,
		DNSTimeout:     800 * time.Millisecond,
		Concurrency:    64,
		TTL:            cacheTTL,
	})
	if err != nil {
		showFatalError(fmt.Sprintf("open resolver cache: %v", err))
		os.Exit(1)
	}

	memLog := edgeway.NewMemLog(*logLines, os.Stderr)

	host, port, err := edgeway.SplitHostPortDefault(listenAddr, 1080)
	if err != nil {
		showFatalError(fmt.Sprintf("addr: %v", err))
		os.Exit(1)
	}

	// Bind the listener before touching OS proxy settings or creating the tray
	// icon so a duplicate launch or busy port fails cleanly without clobbering
	// an active proxy configuration.
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		showFatalError(fmt.Sprintf("listen %s: %v", listenAddr, err))
		os.Exit(1)
	}

	activeFallback := "direct"
	if upstream != nil && ssEnabled {
		activeFallback = upstream.String()
	} else if upstream != nil {
		activeFallback = fmt.Sprintf("stopped (%s)", upstream.String())
	}

	webSrv := edgeway.NewWebServer(edgeway.WebConfig{
		Version:    version,
		State:      state,
		Resolver:   rc,
		Stats:      state.Stats(),
		Logs:       memLog,
		Region:     region,
		PolicyMode: policyMode,
		Upstream:   activeFallback,
		StateFile:  resolvedStateFile,
		AutoUpdate: *updateFlag,
		CacheTTL:   cacheTTL,
		DNSServers: edgeway.DefaultDNSServers,
		SOCKSHost:  host,
		SOCKSPort:  port,
	})

	localAddr := edgeway.LocalDialAddr(listenAddr)
	proxyUpdated := false
	if *updateFlag {
		if err := edgeway.SetWiFiHTTPProxyForAddr(localAddr, true); err != nil {
			msg := fmt.Sprintf("Failed to update system HTTP/HTTPS proxy: %v\n\n"+
				"Security software or group policy may have blocked the registry change.\n"+
				"edgeway is still running — you can click Enable at http://%s/ or set your OS proxy manually to %s.",
				err, localAddr, localAddr)
			fmt.Fprintf(memLog, "system HTTP/HTTPS proxy: %v\n", err)
			go showWarning(msg)
		} else {
			proxyUpdated = true
			fmt.Printf("system HTTP/HTTPS proxy -> %s\n", localAddr)
		}
	}

	fmt.Printf("edgeway %s listening on %s (region=%s, ss=%s, log=%d lines, state=%s)\n",
		version, listenAddr, region, activeFallback, *logLines, resolvedStateFile)
	if lan := edgeway.LANProxyAddrs(listenAddr); len(lan) > 0 {
		fmt.Printf("Wi-Fi / LAN proxy: %s\n", strings.Join(lan, ", "))
	}
	fmt.Printf("web UI: http://%s/ (stats & test) | http://%s/logs\n",
		localAddr, localAddr)

	srv := edgeway.NewSOCKSServer(edgeway.SOCKSConfig{
		Addr:                 listenAddr,
		Resolver:             rc,
		Seeds:                edgeway.DefaultGoogleSeeds,
		FocusDomains:         focus,
		Region:               region,
		PolicyMode:           policyMode,
		CustomForcedFallback: forcedDomains,
		DialTimeout:          5 * time.Second,
		HelloTimeout:         3 * time.Second,
		TLSRaceTimeout:       2500 * time.Millisecond,
		CacheTTL:             cacheTTL,
		DNSServers:           edgeway.DefaultDNSServers,
		DNSTimeout:           800 * time.Millisecond,
		UpstreamProxy:        upstreamSpec,
		UpstreamEnabled:      edgeway.BoolPtr(ssEnabled),
		WebHandler:           webSrv.Handler(),
		LogWriter:            memLog,
	})
	webSrv.SetProxy(srv)

	persistLiveSettings := func() {
		cfg := edgeway.AppSettings{
			SS:             srv.UpstreamSpec(),
			SSEnabled:      edgeway.BoolPtr(srv.SSEnabledSetting()),
			Addr:           srv.ListenAddr(),
			ForcedFallback: srv.CustomForcedFallbackDomains(),
		}
		if srv.Region() != edgeway.RegionChina {
			cfg.Region = string(srv.Region())
		}
		if srv.PolicyMode() != edgeway.PolicyWork {
			cfg.Policy = string(srv.PolicyMode())
		}
		state.SetSettings(cfg)
		_ = state.Save()
	}
	persistLiveSettings()

	var shuttingDown atomic.Bool
	var cleanupOnce sync.Once
	triggerShutdown := func() {
		cleanupOnce.Do(func() {
			shuttingDown.Store(true)
			if proxyUpdated {
				_ = edgeway.SetWiFiHTTPProxyForAddr(localAddr, false)
			}
			persistLiveSettings()
			_ = srv.Close()
		})
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		triggerShutdown()
		stopTrayUI()
	}()

	err = runWithTray(trayConfig{
		Enabled:     *trayFlag,
		Tooltip:     fmt.Sprintf("edgeway %s (%s)", version, localAddr),
		SettingsURL: fmt.Sprintf("http://%s/", localAddr),
		LogsURL:     fmt.Sprintf("http://%s/logs", localAddr),
		OnQuit:      triggerShutdown,
	}, func() error {
		return srv.Serve(ln)
	})
	triggerShutdown()
	if err != nil && !shuttingDown.Load() {
		showFatalError(fmt.Sprintf("proxy: %v", err))
		os.Exit(1)
	}
}

// resolveStartupSettings merges saved settings from state.json with CLI flags.
// Any explicitly supplied CLI flag takes precedence; omitted flags fall back to
// persisted settings from state.json (ignoring corrupt saved entries safely).
// There is no -ss_enabled CLI flag: ss_enabled defaults to true (effective only
// when an SS link is configured), while a saved ss_enabled=false is preserved
// unless -ss is explicitly supplied on the command line.
func resolveStartupSettings(
	saved edgeway.AppSettings,
	explicit map[string]bool,
	regionFlag, policyFlag, ssFlag, addrFlag string,
) (edgeway.Region, edgeway.PolicyMode, string, *edgeway.UpstreamProxy, bool, string, []string, error) {
	regionStr := regionFlag
	if !explicit["region"] && strings.TrimSpace(saved.Region) != "" {
		regionStr = saved.Region
	}
	region, err := edgeway.ParseRegion(regionStr)
	if err != nil {
		if explicit["region"] {
			return "", "", "", nil, false, "", nil, fmt.Errorf("region: %w", err)
		}
		fmt.Fprintf(os.Stderr, "ignoring invalid saved region %q: %v\n", saved.Region, err)
		region = edgeway.RegionChina
	}

	policyStr := policyFlag
	if !explicit["policy"] && strings.TrimSpace(saved.Policy) != "" {
		policyStr = saved.Policy
	}
	policyMode, err := edgeway.ParsePolicyMode(policyStr)
	if err != nil {
		if explicit["policy"] {
			return "", "", "", nil, false, "", nil, fmt.Errorf("policy: %w", err)
		}
		fmt.Fprintf(os.Stderr, "ignoring invalid saved policy %q: %v\n", saved.Policy, err)
		policyMode, err = edgeway.ParsePolicyMode(policyFlag)
		if err != nil {
			return "", "", "", nil, false, "", nil, fmt.Errorf("policy: %w", err)
		}
	}

	upstreamSpec := strings.TrimSpace(ssFlag)
	ssEnabled := true
	if !explicit["ss"] {
		if strings.TrimSpace(saved.SS) != "" {
			upstreamSpec = strings.TrimSpace(saved.SS)
			ssEnabled = saved.IsSSEnabled()
		}
	}
	upstream, err := edgeway.ParseUpstreamProxy(upstreamSpec)
	if err != nil {
		if explicit["ss"] {
			return "", "", "", nil, false, "", nil, fmt.Errorf("ss: %w", err)
		}
		fmt.Fprintf(os.Stderr, "ignoring invalid saved ss link: %v\n", err)
		upstreamSpec = ""
		upstream = nil
		ssEnabled = true
	}

	listenAddr := strings.TrimSpace(addrFlag)
	if !explicit["addr"] && strings.TrimSpace(saved.Addr) != "" {
		listenAddr = strings.TrimSpace(saved.Addr)
	}

	forcedDomains := append([]string(nil), saved.ForcedFallback...)
	return region, policyMode, upstreamSpec, upstream, ssEnabled, listenAddr, forcedDomains, nil
}

// resolveStatePath resolves the default relative state.json path cleanly when
// launched from a GUI app bundle (macOS Finder sets cwd to "/") or a Windows
// shortcut whose working directory is non-writable (e.g. C:\Windows\System32).
func resolveStatePath(p string) string {
	if p != edgeway.DefaultStatePath {
		return p
	}
	if f, err := os.CreateTemp(".", ".edgeway-probe-*.tmp"); err == nil {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		return p
	}
	if runtime.GOOS == "darwin" {
		if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
			return filepath.Join(cfgDir, "edgeway", edgeway.DefaultStatePath)
		}
	}
	if runtime.GOOS == "windows" {
		if exe, err := os.Executable(); err == nil {
			exeDir := filepath.Dir(exe)
			if f, err := os.CreateTemp(exeDir, ".edgeway-probe-*.tmp"); err == nil {
				name := f.Name()
				_ = f.Close()
				_ = os.Remove(name)
				return filepath.Join(exeDir, edgeway.DefaultStatePath)
			}
		}
		if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
			return filepath.Join(cfgDir, "edgeway", edgeway.DefaultStatePath)
		}
	}
	return p
}
