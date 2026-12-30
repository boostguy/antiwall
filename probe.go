package edgeway

import (
	"sync"
	"time"
)

// ProbeResult is the outcome of a single IP reachability check.
type ProbeResult struct {
	IP        string
	Reachable bool
	Latency   time.Duration
	Err       error
}

// ProbeIPs checks TCP connectivity to port on every IP concurrently. It is a
// direct-socket probe: no proxy, no DNS, no application protocol.
func ProbeIPs(ips []string, port int, timeout time.Duration, concurrency int) []ProbeResult {
	if concurrency < 1 {
		concurrency = 1
	}
	results := make([]ProbeResult, len(ips))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			start := time.Now()
			c, err := netDial(ip, port, timeout)
			if err != nil {
				results[i] = ProbeResult{IP: ip, Err: err}
				return
			}
			_ = c.Close()
			results[i] = ProbeResult{IP: ip, Reachable: true, Latency: time.Since(start)}
		}(i, ip)
	}
	wg.Wait()
	return results
}
