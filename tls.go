package edgeway

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TLSStrategy names a transparent CircumVolve TLS record-framing evasion
// strategy (CCS'26). Only record framing/outer version changes, never the
// ClientHello handshake bytes, so client TLS transcript hashes stay intact.
type TLSStrategy string

const (
	TLSVer0304        TLSStrategy = "tls-ver-0304"        // TLS 1.3 (0x0304) outer record version
	TLSVer0304SNI     TLSStrategy = "tls-ver0304-sni"     // 0x0304 outer version + split inside SNI
	TLSVer0304Sub     TLSStrategy = "tls-ver0304-sub"     // 0x0304 outer version + 2-byte handshake header split
	TLSVer0304Scatter TLSStrategy = "tls-ver0304-scatter" // 0x0304 outer version + bounded header & SNI scatter
	TLSSNIFrag        TLSStrategy = "tls-frag-sni"        // record boundary lands inside SNI
	TLSSNIPreExt      TLSStrategy = "tls-frag-preext"     // record boundary right before extensions_length
	TLSSNIFrag3       TLSStrategy = "tls-frag-3way"       // 3-record heterogeneous-version split: 0x0301 pre-ext + 0x0304 mid-SNI + 0x0303 tail
	TLSSNIMicro       TLSStrategy = "tls-frag-sni-micro"  // 2-byte handshake-header split + bounded 3-chunk SNI fragmentation
)

// clientHelloExtensionsOffset returns the byte offset inside a ClientHello
// handshake message right before extensions_length (after compression_methods),
// or -1 if hs is malformed or has no extensions.
func clientHelloExtensionsOffset(hs []byte) int {
	if len(hs) < 4 || hs[0] != 0x01 {
		return -1
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	end := 4 + msgLen
	if end > len(hs) {
		return -1
	}
	p := 4
	need := func(n int) bool { return p+n <= end }
	if !need(2 + 32 + 1) {
		return -1
	}
	p += 2 + 32
	sidLen := int(hs[p])
	p++
	if !need(sidLen + 2) {
		return -1
	}
	p += sidLen
	csLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2
	if !need(csLen + 1) {
		return -1
	}
	p += csLen
	compLen := int(hs[p])
	p++
	if !need(compLen + 2) {
		return -1
	}
	p += compLen
	return p
}

// clientHelloSNI extracts the server_name from a ClientHello handshake message.
func clientHelloSNI(hs []byte) string {
	if len(hs) < 4 || hs[0] != 0x01 {
		return ""
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	end := 4 + msgLen
	if end > len(hs) {
		return ""
	}
	b := hs[4:end]
	p := 0
	need := func(n int) bool { return p+n <= len(b) }

	if !need(2 + 32 + 1) {
		return ""
	}
	p += 2 + 32
	sidLen := int(b[p])
	p++
	if !need(sidLen) {
		return ""
	}
	p += sidLen
	if !need(2) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	if !need(csLen) {
		return ""
	}
	p += csLen
	if !need(1) {
		return ""
	}
	compLen := int(b[p])
	p++
	if !need(compLen + 2) {
		return ""
	}
	p += compLen
	extLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	extEnd := p + extLen
	if extEnd > len(b) {
		extEnd = len(b)
	}
	for p+4 <= extEnd {
		typ := binary.BigEndian.Uint16(b[p : p+2])
		l := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
		p += 4
		if p+l > extEnd {
			return ""
		}
		if typ == 0x0000 && l >= 5 {
			d := b[p : p+l]
			nameLen := int(binary.BigEndian.Uint16(d[3:5]))
			if 5+nameLen <= len(d) {
				return string(d[5 : 5+nameLen])
			}
		}
		p += l
	}
	return ""
}

// recordSplitConn rewrites the first TLS record (the ClientHello) on the wire.
type recordSplitConn struct {
	net.Conn
	host  string
	strat TLSStrategy
	done  bool
	buf   []byte
}

func (c *recordSplitConn) Write(p []byte) (int, error) {
	if c.done {
		return c.Conn.Write(p)
	}
	n := len(p)
	c.buf = append(c.buf, p...)
	if len(c.buf) < 5 {
		return n, nil
	}
	if c.buf[0] != 0x16 {
		c.done = true
		data := c.buf
		c.buf = nil
		_, err := c.Conn.Write(data)
		return n, err
	}
	recLen := int(binary.BigEndian.Uint16(c.buf[3:5]))
	if len(c.buf) < 5+recLen {
		return n, nil
	}
	data := c.buf
	c.buf = nil
	c.done = true
	if err := c.emit(data); err != nil {
		return n, err
	}
	return n, nil
}

func (c *recordSplitConn) emit(b []byte) error {
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	payload := b[5 : 5+recLen]
	rest := b[5+recLen:]

	host := c.host
	if sni := clientHelloSNI(payload); sni != "" {
		host = sni
	}

	cut := len(payload) / 2
	sniIdx := -1
	if host != "" {
		sniIdx = bytes.Index(payload, []byte(host))
	}
	if sniIdx >= 0 {
		cut = sniIdx + len(host)/2
		if cut <= sniIdx {
			cut = sniIdx + 1
		}
	}
	switch c.strat {
	case TLSVer0304Sub:
		cut = 2
	case TLSSNIPreExt:
		if extOff := clientHelloExtensionsOffset(payload); extOff > 0 && extOff < len(payload) {
			cut = extOff
		}
	}
	if cut < 1 || cut >= len(payload) {
		cut = len(payload) / 2
	}

	ver := binary.BigEndian.Uint16(b[1:3])
	switch c.strat {
	case TLSVer0304, TLSVer0304SNI, TLSVer0304Sub, TLSVer0304Scatter:
		ver = 0x0304
	}

	if c.strat == TLSVer0304 {
		if err := writeTLSRecord(c.Conn, ver, payload); err != nil {
			return err
		}
		if len(rest) > 0 {
			return writeAll(c.Conn, rest)
		}
		return nil
	}

	if c.strat == TLSSNIFrag3 {
		// CircumVolve heterogeneous-version 3-way split:
		//   1. 0x0301 up to extensions_length (or byte 2) -> accepted by strict servers
		//   2. 0x0304 across first half of SNI -> desyncs stateful DPI TLS reassembly
		//   3. 0x0303 across second half of SNI + tail -> RFC 8446 §5.1 compliant
		firstCut := clientHelloExtensionsOffset(payload)
		if firstCut <= 0 || firstCut >= cut {
			firstCut = 2
			if firstCut >= cut {
				firstCut = 1
			}
		}
		if firstCut > 0 && firstCut < cut && cut < len(payload) {
			if err := writeTLSRecord(c.Conn, 0x0301, payload[:firstCut]); err != nil {
				return err
			}
			time.Sleep(3 * time.Millisecond)
			if err := writeTLSRecord(c.Conn, 0x0304, payload[firstCut:cut]); err != nil {
				return err
			}
			time.Sleep(3 * time.Millisecond)
			if err := writeTLSRecord(c.Conn, 0x0303, payload[cut:]); err != nil {
				return err
			}
			if len(rest) > 0 {
				return writeAll(c.Conn, rest)
			}
			return nil
		}
	}

	if c.strat == TLSSNIMicro && sniIdx > 2 && sniIdx+len(host) <= len(payload) {
		// Bounded multi-point fragmentation (always 5-6 total records, avoiding
		// BoringSSL/OpenSSL tiny-record flood limits on long hostnames and PQ
		// ClientHellos):
		//   1. 2-byte handshake-header split (hides 24-bit ClientHello length)
		//   2. prefix through 1st byte of SNI
		//   3. up to 3 small chunks across remaining SNI bytes (with TCP pacing)
		//   4. tail extensions
		if err := writeTLSRecord(c.Conn, 0x0301, payload[:2]); err != nil {
			return err
		}
		if err := writeTLSRecord(c.Conn, 0x0303, payload[2:sniIdx+1]); err != nil {
			return err
		}
		sniEnd := sniIdx + len(host)
		remStart := sniIdx + 1
		remLen := sniEnd - remStart
		if remLen > 0 {
			const maxSNIChunks = 3
			step := (remLen + maxSNIChunks - 1) / maxSNIChunks
			if step < 1 {
				step = 1
			}
			for off := remStart; off < sniEnd; off += step {
				time.Sleep(2 * time.Millisecond)
				end := off + step
				if end > sniEnd {
					end = sniEnd
				}
				if err := writeTLSRecord(c.Conn, 0x0303, payload[off:end]); err != nil {
					return err
				}
			}
		}
		if sniEnd < len(payload) {
			if err := writeTLSRecord(c.Conn, 0x0303, payload[sniEnd:]); err != nil {
				return err
			}
		}
		if len(rest) > 0 {
			return writeAll(c.Conn, rest)
		}
		return nil
	}

	if c.strat == TLSVer0304Scatter {
		// Bounded 0x0304 scatter (<= 8 records even on 1.7KB PQ ClientHellos):
		// split the 4-byte handshake header (2+2) and scatter the SNI region
		// across up to 4 small 0x0304 records without triggering fragment-flood limits.
		if len(payload) >= 4 {
			if err := writeTLSRecord(c.Conn, ver, payload[:2]); err != nil {
				return err
			}
			if err := writeTLSRecord(c.Conn, ver, payload[2:4]); err != nil {
				return err
			}
			if sniIdx > 4 && sniIdx+len(host) <= len(payload) {
				if err := writeTLSRecord(c.Conn, ver, payload[4:sniIdx]); err != nil {
					return err
				}
				sniEnd := sniIdx + len(host)
				const maxChunks = 4
				step := (len(host) + maxChunks - 1) / maxChunks
				if step < 2 {
					step = 2
				}
				for off := sniIdx; off < sniEnd; off += step {
					end := off + step
					if end > sniEnd {
						end = sniEnd
					}
					if err := writeTLSRecord(c.Conn, ver, payload[off:end]); err != nil {
						return err
					}
				}
				if sniEnd < len(payload) {
					if err := writeTLSRecord(c.Conn, ver, payload[sniEnd:]); err != nil {
						return err
					}
				}
			} else {
				const maxChunks = 4
				rem := payload[4:]
				step := (len(rem) + maxChunks - 1) / maxChunks
				if step < 1 {
					step = 1
				}
				for off := 0; off < len(rem); off += step {
					end := off + step
					if end > len(rem) {
						end = len(rem)
					}
					if err := writeTLSRecord(c.Conn, ver, rem[off:end]); err != nil {
						return err
					}
				}
			}
			if len(rest) > 0 {
				return writeAll(c.Conn, rest)
			}
			return nil
		}
	}

	if err := writeTLSRecord(c.Conn, ver, payload[:cut]); err != nil {
		return err
	}
	time.Sleep(10 * time.Millisecond)
	if err := writeTLSRecord(c.Conn, ver, payload[cut:]); err != nil {
		return err
	}
	if len(rest) > 0 {
		return writeAll(c.Conn, rest)
	}
	return nil
}

func netDial(ip string, port int, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func writeTLSRecord(w io.Writer, ver uint16, payload []byte) error {
	buf := make([]byte, 5+len(payload))
	buf[0] = 0x16
	binary.BigEndian.PutUint16(buf[1:3], ver)
	binary.BigEndian.PutUint16(buf[3:5], uint16(len(payload)))
	copy(buf[5:], payload)
	return writeAll(w, buf)
}

// FilterReachablePort keeps candidates whose TCP port is open, preserving order.
func FilterReachablePort(ips []string, port int, timeout time.Duration) []string {
	var wg sync.WaitGroup
	okCh := make(chan string, len(ips))
	for _, ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			c, err := netDial(ip, port, timeout)
			if err != nil {
				return
			}
			c.Close()
			okCh <- ip
		}(ip)
	}
	wg.Wait()
	close(okCh)
	ok := make(map[string]bool, len(ips))
	for ip := range okCh {
		ok[ip] = true
	}
	out := make([]string, 0, len(ok))
	for _, ip := range ips {
		if ok[ip] {
			out = append(out, ip)
		}
	}
	return out
}

// ResolveCandidates collects IPv4 A records for domain using encrypted DNS
// (DoH/DoQ when reachable via edge IPs) raced with CircumVolve UDP DNS evasion.
// The OS system resolver is never used.
func ResolveCandidates(domain string, servers []string, timeout time.Duration) []string {
	var dohCh chan []string
	if hasPublicDNSServer(servers) {
		dohCh = make(chan []string, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			dohCh <- defaultEncryptedDNS.ResolveIPs(ctx, domain, 1, timeout)
		}()
	}

	runWave := func(strats []DNSStrategy) []string {
		var valid []string
		for _, srv := range servers {
			if s := strings.TrimSpace(srv); net.ParseIP(s) != nil {
				valid = append(valid, s)
			}
		}
		if len(valid) == 0 {
			return nil
		}
		var (
			mu   sync.Mutex
			out  []string
			seen = make(map[string]bool)
		)
		gotIP := make(chan struct{}, 1)
		allDone := make(chan struct{})
		var wg sync.WaitGroup
		for _, srv := range valid {
			wg.Add(1)
			go func(srv string) {
				defer wg.Done()
				for _, strat := range strats {
					results, err := QueryDNSCollect(srv, domain, strat, timeout)
					if err != nil {
						continue
					}
					added := false
					mu.Lock()
					for _, r := range results {
						for _, ip := range r.IPs {
							v4 := ip.To4()
							if v4 == nil || seen[v4.String()] {
								continue
							}
							seen[v4.String()] = true
							out = append(out, v4.String())
							added = true
						}
					}
					mu.Unlock()
					if added {
						select {
						case gotIP <- struct{}{}:
						default:
						}
						return
					}
				}
			}(srv)
		}
		go func() {
			wg.Wait()
			close(allDone)
		}()
		select {
		case <-allDone:
		case <-gotIP:
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-allDone:
				timer.Stop()
			case <-timer.C:
			}
		}
		mu.Lock()
		res := append([]string(nil), out...)
		mu.Unlock()
		return res
	}

	mergeDoH := func(udpIPs []string, waitDoH bool) []string {
		if dohCh == nil {
			return udpIPs
		}
		var dohIPs []string
		if waitDoH {
			dohIPs = <-dohCh
		} else {
			select {
			case dohIPs = <-dohCh:
			default:
			}
		}
		if len(dohIPs) == 0 {
			return udpIPs
		}
		// Prefer encrypted DoH/DoQ answers first, then deduplicated UDP evasion answers.
		return appendUnique(dohIPs, udpIPs...)
	}

	if out := runWave([]DNSStrategy{DNSSingleFwdPtr}); len(out) > 0 {
		return mergeDoH(out, false)
	}
	if out := runWave([]DNSStrategy{DNSPointerChain}); len(out) > 0 {
		return mergeDoH(out, false)
	}
	out := runWave([]DNSStrategy{DNSMultiQPtrAAAA, DNSMultiQPtrA, DNSMultiQQClass})
	return mergeDoH(out, len(out) == 0)
}

// ResolveCandidatesAAAA collects IPv6 AAAA records for domain using encrypted
// DNS (DoH/DoQ when reachable via edge IPs) raced with CircumVolve UDP DNS
// evasion. The OS system resolver is never used.
func ResolveCandidatesAAAA(domain string, servers []string, timeout time.Duration) []string {
	var dohCh chan []string
	if hasPublicDNSServer(servers) {
		dohCh = make(chan []string, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			dohCh <- defaultEncryptedDNS.ResolveIPs(ctx, domain, 28, timeout)
		}()
	}

	runWave := func(strats []DNSStrategy) []string {
		var valid []string
		for _, srv := range servers {
			if s := strings.TrimSpace(srv); net.ParseIP(s) != nil {
				valid = append(valid, s)
			}
		}
		if len(valid) == 0 {
			return nil
		}
		var (
			mu   sync.Mutex
			out  []string
			seen = make(map[string]bool)
		)
		gotIP := make(chan struct{}, 1)
		allDone := make(chan struct{})
		var wg sync.WaitGroup
		for _, srv := range valid {
			wg.Add(1)
			go func(srv string) {
				defer wg.Done()
				for _, strat := range strats {
					results, err := QueryDNSCollectType(srv, domain, 28, strat, timeout)
					if err != nil {
						continue
					}
					added := false
					mu.Lock()
					for _, r := range results {
						for _, ip := range r.IPs {
							if ip == nil || ip.To4() != nil || len(ip) != net.IPv6len {
								continue
							}
							s := ip.String()
							if seen[s] {
								continue
							}
							seen[s] = true
							out = append(out, s)
							added = true
						}
					}
					mu.Unlock()
					if added {
						select {
						case gotIP <- struct{}{}:
						default:
						}
						return
					}
				}
			}(srv)
		}
		go func() {
			wg.Wait()
			close(allDone)
		}()
		select {
		case <-allDone:
		case <-gotIP:
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-allDone:
				timer.Stop()
			case <-timer.C:
			}
		}
		mu.Lock()
		res := append([]string(nil), out...)
		mu.Unlock()
		return res
	}

	mergeDoH := func(udpIPs []string, waitDoH bool) []string {
		if dohCh == nil {
			return udpIPs
		}
		var dohIPs []string
		if waitDoH {
			dohIPs = <-dohCh
		} else {
			select {
			case dohIPs = <-dohCh:
			default:
			}
		}
		if len(dohIPs) == 0 {
			return udpIPs
		}
		return appendUnique(dohIPs, udpIPs...)
	}

	if out := runWave([]DNSStrategy{DNSSingleFwdPtr}); len(out) > 0 {
		return mergeDoH(out, false)
	}
	out := runWave([]DNSStrategy{DNSPointerChain})
	return mergeDoH(out, len(out) == 0)
}

// hasGlobalIPv6 reports whether any active non-loopback local network interface
// holds a global unicast IPv6 address (2000::/3). Falls back to a local kernel
// UDPv6 route lookup for Android 11+ where SELinux blocks net.Interfaces().
func hasGlobalIPv6() bool {
	isGlobalV6 := func(ip net.IP) bool {
		return ip != nil && ip.To4() == nil && len(ip) == net.IPv6len && ip[0]&0xe0 == 0x20
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if isGlobalV6(ip) {
					return true
				}
			}
		}
	}
	// Fallback for Android 11+ SELinux: UDPv6 connect queries the kernel
	// routing table locally without sending packets or performing DNS.
	for _, dst := range []string{"2404:6800:4005:a::a", "2001:4860:4860::8888"} {
		ip := net.ParseIP(dst)
		if ip == nil {
			continue
		}
		c, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: ip, Port: 53})
		if err != nil {
			continue
		}
		ua, ok := c.LocalAddr().(*net.UDPAddr)
		_ = c.Close()
		if ok && isGlobalV6(ua.IP) {
			return true
		}
	}
	return false
}

func isIPv6String(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() == nil
}

func orderIPsByFamily(ips []string, preferV6 bool) []string {
	var v6, v4 []string
	for _, ip := range ips {
		if isIPv6String(ip) {
			v6 = append(v6, ip)
		} else {
			v4 = append(v4, ip)
		}
	}
	if preferV6 {
		return append(v6, v4...)
	}
	return append(v4, v6...)
}

var cloudflareEdgePrefixes = parseIPPrefixes(
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"108.162.192.0/18",
	"131.0.72.0/22",
	"141.101.64.0/18",
	"162.158.0.0/15",
	"172.64.0.0/13",
	"173.245.48.0/20",
	"188.114.96.0/20",
	"190.93.240.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
)

var googleEdgePrefixes = parseIPPrefixes(
	"64.233.160.0/19",
	"66.102.0.0/20",
	"66.249.64.0/19",
	"72.14.192.0/18",
	"74.125.0.0/16",
	"108.177.0.0/17",
	"120.232.232.0/22",
	"142.250.0.0/15",
	"172.217.0.0/16",
	"172.253.0.0/16",
	"173.194.0.0/16",
	"192.178.0.0/15",
	"209.85.128.0/17",
	"216.58.192.0/19",
	"216.239.32.0/19",
	"2001:4860::/32",
	"2404:6800::/32",
	"2607:f8b0::/32",
	"2800:3f0::/32",
	"2a00:1450::/32",
	"2c0f:fb50::/32",
)

func parseIPPrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func isCloudflareEdgeIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range cloudflareEdgePrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func filterCloudflareEdges(ips []string) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if isCloudflareEdgeIP(ip) {
			out = append(out, ip)
		}
	}
	if len(out) == 0 {
		return ips
	}
	return out
}

func isGoogleEdgeIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range googleEdgePrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func filterGoogleEdges(ips []string) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if isGoogleEdgeIP(ip) {
			out = append(out, ip)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ResolveFocusCandidates resolves a focus domain with step-1 DNS evasion.
func ResolveFocusCandidates(domain string, servers []string, timeout time.Duration) []string {
	if IsGoogleGGCDomain(domain) {
		var v6, v4 []string
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			v4 = ResolveCandidates(domain, servers, timeout)
		}()
		if hasGlobalIPv6() {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v6 = ResolveCandidatesAAAA(domain, servers, timeout)
			}()
		}
		wg.Wait()
		combined := filterGoogleEdges(appendUnique(v6, v4...))
		if normalizeDomain(domain) == "redirector.googlevideo.com" {
			return appendUnique(combined, googleVideoRedirectorSeeds...)
		}
		return combined
	}
	ips := ResolveCandidates(domain, servers, timeout)
	if IsGoogleEdgeDomain(domain) {
		return filterGoogleEdges(ips)
	}
	if seeds := githubSeedsFor(domain); len(seeds) > 0 {
		return appendUnique(ips, seeds...)
	}
	if !IsXDomain(domain) {
		return ips
	}
	ips = filterCloudflareEdges(ips)
	ips = appendUnique(ips, xEdgeSeeds...)
	seen := make(map[string]bool, len(ips))
	for _, ip := range ips {
		seen[ip] = true
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, sibling := range xSiblingDomains {
		if normalizeDomain(sibling) == normalizeDomain(domain) {
			continue
		}
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			for _, ip := range ResolveCandidates(host, servers, timeout) {
				if !isCloudflareEdgeIP(ip) {
					continue
				}
				mu.Lock()
				if !seen[ip] {
					seen[ip] = true
					ips = append(ips, ip)
				}
				mu.Unlock()
			}
		}(sibling)
	}
	wg.Wait()
	return ips
}
