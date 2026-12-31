//go:build ignore

// bench_overseas benchmarks overseas-to-China HTTPS connection latency:
//   - Baseline: direct Go net/http using the host's default OS DNS resolver.
//   - Edgeway Overseas (Cold): first request via edgeway SOCKS5h with empty IPCache
//     (multi-resolver streaming DNS + parallel TCP edge racing).
//   - Edgeway Overseas (Warm): subsequent requests via edgeway SOCKS5h using
//     cached lowest-RTT CDN edge IPs + hedged failover.
//
// Usage:
//
//	go run tools/bench_overseas.go
//	go run tools/bench_overseas.go -runs 4 -md-out summary.md
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/boostguy/edgeway"
)

var defaultBenchDomains = []string{
	"www.baidu.com",
	"www.taobao.com",
	"www.bilibili.com",
	"www.qq.com",
	"www.jd.com",
	"www.163.com",
	"www.zhihu.com",
	"www.weibo.com",
	"www.aliyun.com",
	"www.csdn.net",
	"www.douban.com",
	"www.cctv.com",
}

type sample struct {
	ok       bool
	status   int
	totalMs  float64
	dnsMs    float64
	tcpMs    float64
	tlsMs    float64
	ttfbMs   float64
	remoteIP string
	err      string
}

type domainReport struct {
	domain     string
	baseMedMs  float64
	baseOK     int
	baseIP     string
	coldMs     float64
	coldOK     bool
	warmMedMs  float64
	warmOK     int
	edgeIP     string
	edgeCount  int
	coldSpeed  string
	warmSpeed  string
	baseErr    string
	edgeErr    string
}

func main() {
	runs := flag.Int("runs", 3, "number of iterations per domain for baseline and warm edgeway")
	timeout := flag.Duration("timeout", 8*time.Second, "per-request timeout")
	domainsFlag := flag.String("domains", "", "comma-separated override list of China domains")
	mdOut := flag.String("md-out", "", "optional path to write Markdown report (e.g. $GITHUB_STEP_SUMMARY)")
	flag.Parse()

	if *runs < 1 {
		*runs = 1
	}

	domains := defaultBenchDomains
	if strings.TrimSpace(*domainsFlag) != "" {
		domains = nil
		for _, part := range strings.Split(*domainsFlag, ",") {
			if d := strings.TrimSpace(part); d != "" {
				domains = append(domains, d)
			}
		}
	}

	// Start an in-process edgeway server in RegionOverseas with a clean temp state.
	tmpDir, err := os.MkdirTemp("", "edgeway-bench-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mktemp: %v\n", err)
		os.Exit(1)
	}
	defer os.RemoveAll(tmpDir)

	st, err := edgeway.OpenState(filepath.Join(tmpDir, "state.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "open state: %v\n", err)
		os.Exit(1)
	}
	rc, err := edgeway.OpenResolverCache(edgeway.CacheConfig{
		Cache: st.Cache(),
		TTL:   10 * time.Minute,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "open cache: %v\n", err)
		os.Exit(1)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(1)
	}
	srv := edgeway.NewSOCKSServer(edgeway.SOCKSConfig{
		Addr:         ln.Addr().String(),
		Region:       edgeway.RegionOverseas,
		Resolver:     rc,
		DialTimeout:  3 * time.Second,
		HelloTimeout: 3 * time.Second,
		CacheTTL:     10 * time.Minute,
		Quiet:        true,
	})
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	socksProxy, err := edgeway.ParseUpstreamProxy("socks5h://" + ln.Addr().String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse proxy: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("edgeway Overseas Benchmark (%s/%s, runs=%d, timeout=%s, proxy=%s)\n\n",
		runtime.GOOS, runtime.GOARCH, *runs, *timeout, ln.Addr().String())

	var reports []domainReport
	for _, dom := range domains {
		fmt.Printf("Benchmarking %-20s ... ", dom)

		// 1. Baseline: Direct OS DNS + HTTPS HEAD (fresh TCP+TLS each run).
		var baseTimes []float64
		var baseIP, baseErr string
		baseOK := 0
		for i := 0; i < *runs; i++ {
			s := probeHTTPS(dom, *timeout, nil)
			if s.ok {
				baseOK++
				baseTimes = append(baseTimes, s.totalMs)
				if baseIP == "" {
					baseIP = s.remoteIP
				}
			} else if baseErr == "" {
				baseErr = s.err
			}
		}

		// 2. Edgeway Overseas Cold (first request with empty cache for this domain).
		cold := probeHTTPS(dom, *timeout, socksProxy)
		var edgeErr string
		if !cold.ok {
			edgeErr = cold.err
		}

		// 3. Edgeway Overseas Warm (subsequent runs using cached fastest CDN edge).
		var warmTimes []float64
		warmOK := 0
		for i := 0; i < *runs; i++ {
			s := probeHTTPS(dom, *timeout, socksProxy)
			if s.ok {
				warmOK++
				warmTimes = append(warmTimes, s.totalMs)
			} else if edgeErr == "" {
				edgeErr = s.err
			}
		}

		// Inspect IPCache to see which winning CDN IP edgeway selected.
		edgeIP := "-"
		edgeCount := 0
		if rec := rc.Cache().Record(dom); rec != nil {
			edgeCount = len(rec.IPs)
			if reach := rec.Reachable(10*time.Minute, time.Now()); len(reach) > 0 {
				edgeIP = reach[0]
			}
		}

		rep := domainReport{
			domain:    dom,
			baseMedMs: median(baseTimes),
			baseOK:    baseOK,
			baseIP:    baseIP,
			coldMs:    cold.totalMs,
			coldOK:    cold.ok,
			warmMedMs: median(warmTimes),
			warmOK:    warmOK,
			edgeIP:    edgeIP,
			edgeCount: edgeCount,
			baseErr:   baseErr,
			edgeErr:   edgeErr,
		}
		if rep.baseOK > 0 && rep.coldOK {
			rep.coldSpeed = fmtDelta(rep.baseMedMs, rep.coldMs)
		} else {
			rep.coldSpeed = "-"
		}
		if rep.baseOK > 0 && rep.warmOK > 0 {
			rep.warmSpeed = fmtDelta(rep.baseMedMs, rep.warmMedMs)
		} else {
			rep.warmSpeed = "-"
		}
		reports = append(reports, rep)
		fmt.Printf("direct=%s  cold=%s (%s)  warm=%s (%s)  ip=%s (%d cands)\n",
			fmtMs(rep.baseOK > 0, rep.baseMedMs),
			fmtMs(rep.coldOK, rep.coldMs), rep.coldSpeed,
			fmtMs(rep.warmOK > 0, rep.warmMedMs), rep.warmSpeed,
			rep.edgeIP, rep.edgeCount)
	}

	md := renderMarkdown(reports, *runs)
	fmt.Println()
	fmt.Println(md)

	if *mdOut != "" {
		if err := os.WriteFile(*mdOut, []byte(md+"\n"), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", *mdOut, err)
			os.Exit(1)
		}
	}
}

// probeHTTPS performs one fresh HTTPS HEAD request (no connection reuse) either
// directly (proxy == nil) or via edgeway SOCKS5h (proxy != nil).
func probeHTTPS(host string, timeout time.Duration, proxy *edgeway.UpstreamProxy) sample {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var (
		tDNSStart, tConnectStart, tTLSStart, tReqStart time.Time
		dnsMs, tcpMs, tlsMs, ttfbMs                    float64
		remoteIP                                       string
	)
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { tDNSStart = time.Now() },
		DNSDone: func(httptrace.DNSDoneInfo) {
			if !tDNSStart.IsZero() {
				dnsMs = msSince(tDNSStart)
			}
		},
		ConnectStart: func(_, _ string) { tConnectStart = time.Now() },
		ConnectDone: func(_, addr string, err error) {
			if !tConnectStart.IsZero() {
				tcpMs = msSince(tConnectStart)
			}
			if err == nil && remoteIP == "" {
				if h, _, serr := net.SplitHostPort(addr); serr == nil {
					remoteIP = h
				}
			}
		},
		TLSHandshakeStart: func() { tTLSStart = time.Now() },
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			if !tTLSStart.IsZero() {
				tlsMs = msSince(tTLSStart)
			}
		},
		WroteRequest: func(httptrace.WroteRequestInfo) { tReqStart = time.Now() },
		GotFirstResponseByte: func() {
			if !tReqStart.IsZero() {
				ttfbMs = msSince(tReqStart)
			}
		},
	}

	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
		ForceAttemptHTTP2:   false,
	}
	if proxy != nil {
		tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
			return proxy.Dial(network, addr, timeout)
		}
	} else {
		tr.DialContext = (&net.Dialer{Timeout: timeout}).DialContext
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodHead, "https://"+host+"/", nil)
	if err != nil {
		return sample{err: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; edgeway-bench/1.0)")

	start := time.Now()
	resp, err := (&http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}).Do(req)
	if err != nil {
		return sample{totalMs: msSince(start), err: err.Error()}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	return sample{
		ok:       true,
		status:   resp.StatusCode,
		totalMs:  msSince(start),
		dnsMs:    dnsMs,
		tcpMs:    tcpMs,
		tlsMs:    tlsMs,
		ttfbMs:   ttfbMs,
		remoteIP: remoteIP,
	}
}

func msSince(t time.Time) float64 {
	return float64(time.Since(t).Microseconds()) / 1000.0
}

func median(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	m := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[m]
	}
	return (cp[m-1] + cp[m]) / 2
}

func fmtMs(ok bool, v float64) string {
	if !ok {
		return "ERR"
	}
	return fmt.Sprintf("%.0fms", v)
}

func fmtDelta(base, cur float64) string {
	if base <= 0 {
		return "-"
	}
	pct := (base - cur) / base * 100
	if pct >= 0 {
		return fmt.Sprintf("-%.0f%% faster", pct)
	}
	return fmt.Sprintf("+%.0f%% slower", -pct)
}

func renderMarkdown(reports []domainReport, runs int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Overseas → China Benchmark (`%s/%s`, %d runs/domain)\n\n", runtime.GOOS, runtime.GOARCH, runs)
	b.WriteString("| Domain | Direct OS DNS (med) | Edgeway Cold | Edgeway Warm (med) | Warm vs Direct | Direct IP | Edgeway Winner IP (Cands) |\n")
	b.WriteString("|---|---:|---:|---:|---:|---|---|\n")

	var baseAll, coldAll, warmAll []float64
	wins, totalBoth := 0, 0
	for _, r := range reports {
		baseStr := fmtMs(r.baseOK > 0, r.baseMedMs)
		coldStr := fmtMs(r.coldOK, r.coldMs)
		warmStr := fmtMs(r.warmOK > 0, r.warmMedMs)
		baseIP := r.baseIP
		if baseIP == "" {
			baseIP = "-"
		}
		edgeCol := fmt.Sprintf("`%s` (%d)", r.edgeIP, r.edgeCount)
		if r.edgeIP == "-" {
			edgeCol = "-"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | `%s` | %s |\n",
			r.domain, baseStr, coldStr, warmStr, r.warmSpeed, baseIP, edgeCol)

		if r.baseOK > 0 && r.warmOK > 0 {
			totalBoth++
			baseAll = append(baseAll, r.baseMedMs)
			warmAll = append(warmAll, r.warmMedMs)
			if r.coldOK {
				coldAll = append(coldAll, r.coldMs)
			}
			if r.warmMedMs < r.baseMedMs {
				wins++
			}
		}
	}

	if totalBoth > 0 {
		bMed, wMed := median(baseAll), median(warmAll)
		cMed := median(coldAll)
		fmt.Fprintf(&b, "\n**Summary across %d domains:** Direct median `%.0fms` · Edgeway Cold median `%.0fms` (%s) · Edgeway Warm median `%.0fms` (%s) · Warm faster on **%d/%d** domains.\n",
			totalBoth, bMed, cMed, fmtDelta(bMed, cMed), wMed, fmtDelta(bMed, wMed), wins, totalBoth)
	}
	return b.String()
}
