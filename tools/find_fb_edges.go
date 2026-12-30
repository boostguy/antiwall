//go:build ignore

// find_fb_edges discovers reachable Facebook / Meta (AS32934) edge IPs (IPv4 &
// IPv6) using edgeway's FindFacebookEdges engine.
//
// Usage:
//
//	go run tools/find_fb_edges.go
//	go run tools/find_fb_edges.go -max 30 -out fb_edges.json
//	go run tools/find_fb_edges.go -cidr 157.240.7.0/24,31.13.79.0/24 -all-hosts
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/boostguy/edgeway"
)

func main() {
	opts := edgeway.DefaultFBEdgeOptions()
	sni := flag.String("sni", opts.SNI, "SNI and HTTP Host header to probe")
	dnsFlag := flag.String("dns", strings.Join(opts.DNSServers, ","), "comma-separated DNS servers for evasion lookup")
	useDNS := flag.Bool("use-dns", opts.UseDNS, "discover candidates via DNS evasion queries")
	scanCIDRs := flag.Bool("scan-cidrs", opts.ScanCIDRs, "include built-in Meta AS32934 IPv4/IPv6 edge PoP candidates")
	extraCIDRs := flag.String("cidr", "", "comma-separated extra IPv4/IPv6 CIDRs to scan")
	ipsFile := flag.String("ips", "", "optional file containing candidate IPs (one per line)")
	allHosts := flag.Bool("all-hosts", false, "scan every host IP in custom/small CIDRs instead of Meta VIP offsets")
	enableV4 := flag.Bool("v4", true, "probe IPv4 candidates")
	enableV6 := flag.Bool("v6", true, "probe IPv6 candidates")
	concurrency := flag.Int("concurrency", opts.Concurrency, "concurrent TCP/TLS probe workers")
	tcpTimeout := flag.Duration("tcp-timeout", opts.TCPTimeout, "Stage-1 TCP:443 connect timeout")
	tlsTimeout := flag.Duration("tls-timeout", opts.TLSTimeout, "Stage-2/3 TLS + HTTPS HEAD timeout")
	dnsTimeout := flag.Duration("dns-timeout", opts.DNSTimeout, "DNS evasion query timeout")
	maxFound := flag.Int("max", 25, "stop early once this many verified edges are found (0 = scan all)")
	outJSON := flag.String("out", "", "optional path to write verified results as JSON")
	flag.Parse()

	opts.SNI = *sni
	opts.UseDNS = *useDNS
	opts.ScanCIDRs = *scanCIDRs
	opts.AllHostsInCIDRs = *allHosts
	opts.IncludeV4 = *enableV4
	opts.IncludeV6 = *enableV6
	opts.CheckLocalIPv6 = false
	opts.Concurrency = *concurrency
	opts.TCPTimeout = *tcpTimeout
	opts.TLSTimeout = *tlsTimeout
	opts.DNSTimeout = *dnsTimeout
	opts.MaxFound = *maxFound
	opts.LogWriter = os.Stdout

	opts.DNSServers = nil
	for _, s := range strings.Split(*dnsFlag, ",") {
		if s = strings.TrimSpace(s); s != "" {
			opts.DNSServers = append(opts.DNSServers, s)
		}
	}
	for _, c := range strings.Split(*extraCIDRs, ",") {
		if c = strings.TrimSpace(c); c != "" {
			opts.ExtraCIDRs = append(opts.ExtraCIDRs, c)
		}
	}
	if *ipsFile != "" {
		f, err := os.Open(*ipsFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open %s: %v\n", *ipsFile, err)
			os.Exit(1)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			opts.ExtraIPs = append(opts.ExtraIPs, line)
		}
		_ = f.Close()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	rep := edgeway.FindFacebookEdges(ctx, opts)
	if len(rep.Edges) > 0 {
		var v4s, v6s []edgeway.FBEdgeResult
		for _, e := range rep.Edges {
			if e.Family == "v6" {
				v6s = append(v6s, e)
			} else {
				v4s = append(v4s, e)
			}
		}
		if len(v4s) > 0 {
			fmt.Println("\n// Verified Facebook IPv4 edge seeds:")
			fmt.Println("var facebookEdgeSeeds = []string{")
			for _, e := range v4s {
				fmt.Printf("\t%q, // %.0fms %s %s\n", e.IP, e.LatencyMS, e.Strategy, e.HTTPStatus)
			}
			fmt.Println("}")
		}
		if len(v6s) > 0 {
			fmt.Println("\n// Verified Facebook IPv6 edge seeds:")
			fmt.Println("var facebookEdgeSeedsV6 = []string{")
			for _, e := range v6s {
				fmt.Printf("\t%q, // %.0fms %s %s\n", e.IP, e.LatencyMS, e.Strategy, e.HTTPStatus)
			}
			fmt.Println("}")
		}
	}

	if *outJSON != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal json: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outJSON, append(b, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", *outJSON, err)
			os.Exit(1)
		}
		fmt.Printf("\nSaved JSON results to %s\n", *outJSON)
	}
}
