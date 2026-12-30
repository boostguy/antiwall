package edgeway

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type dnsRespCacheEntry struct {
	ips []net.IP
	exp time.Time
}

var (
	dnsRespCacheMu sync.Mutex
	dnsRespCache   = make(map[string]dnsRespCacheEntry)
)

// SummarizeDNSExchange parses a raw DNS query/response pair for logging.
func SummarizeDNSExchange(query, resp []byte) (name string, qtype uint16, answers int, ok bool) {
	q, err := parseDNSQuestion(query)
	if err != nil {
		return "", 0, 0, false
	}
	if len(resp) >= 12 {
		answers = int(binary.BigEndian.Uint16(resp[6:8]))
	}
	return q.Name, q.QType, answers, true
}

// HandleDNSQuery answers a raw DNS wire query (as captured from Android's VPN
// TUN on UDP/53) without GFW DNS poisoning:
//   - China/LAN bypass domains are forwarded to direct mainland DNS (223.5.5.5).
//   - Foreign/blocked domains are resolved via CircumVolve DNS evasion queries
//     (and verified edge seeds on timeout), with poisoned IPs filtered out.
//   - HTTPS/SVCB (QTYPE 65) on foreign domains returns empty NOERROR so mobile
//     browsers stay on TCP/TLS rather than switching to blocked QUIC/HTTP3.
func HandleDNSQuery(query []byte, dnsServers []string, timeout time.Duration) ([]byte, error) {
	q, err := parseDNSQuestion(query)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}
	if len(dnsServers) == 0 {
		dnsServers = DefaultDNSServers
	}

	host := normalizeDomain(q.Name)

	// Tier 1: China / local bypass domains -> direct mainland DNS for fast CDN IPs.
	if isDirectBypassTarget(host, defaultBlockedDomains) {
		for _, srv := range []string{"223.5.5.5:53", "114.114.114.114:53"} {
			if resp, err := exchangeRawUDP(srv, query, timeout); err == nil && len(resp) >= 12 {
				return resp, nil
			}
		}
		return buildDNSResponse(query, q, nil), nil
	}

	// Handle HTTPS/SVCB (65) on foreign domains: fetch via DoH/DoQ and return
	// ONLY ECH-carrying records with HTTP/3 (h3) ALPN stripped so browsers enable
	// Encrypted ClientHello natively over TCP/TLS without stalling on blocked QUIC.
	// Non-ECH domains (e.g. YouTube) return empty NOERROR.
	if q.QType == dnsTypeHTTPS {
		if hasPublicDNSServer(dnsServers) {
			echTimeout := timeout
			if echTimeout > 900*time.Millisecond {
				echTimeout = 900 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), echTimeout)
			recs, _ := defaultEncryptedDNS.LookupHTTPS(ctx, host, echTimeout)
			cancel()
			if len(recs) > 0 {
				return BuildSanitizedHTTPSResponse(query, q, recs), nil
			}
		}
		return buildDNSResponse(query, q, nil), nil
	}

	// Only synthesize A (1) and AAAA (28) records; return empty NOERROR for others.
	if q.QType != 1 && q.QType != 28 {
		return buildDNSResponse(query, q, nil), nil
	}

	// On IPv4-only networks, return empty NOERROR for AAAA so apps connect over IPv4 immediately.
	if q.QType == 28 && !hasGlobalIPv6() {
		return buildDNSResponse(query, q, nil), nil
	}

	ips := resolveEvasionForDNS(host, q.QType, dnsServers, timeout)
	return buildDNSResponse(query, q, ips), nil
}

type dnsQuestion struct {
	TxID    uint16
	Name    string
	QType   uint16
	QClass  uint16
	EndOff  int // byte offset immediately after the Question section
	RDFlag  bool
}

func parseDNSQuestion(pkt []byte) (dnsQuestion, error) {
	if len(pkt) < 12 {
		return dnsQuestion{}, errors.New("dns query shorter than 12-byte header")
	}
	qd := binary.BigEndian.Uint16(pkt[4:6])
	if qd == 0 {
		return dnsQuestion{}, errors.New("dns query has 0 questions")
	}
	name, off, err := readDNSName(pkt, 12)
	if err != nil {
		return dnsQuestion{}, err
	}
	if off+4 > len(pkt) {
		return dnsQuestion{}, errors.New("dns query truncated in question")
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	return dnsQuestion{
		TxID:   binary.BigEndian.Uint16(pkt[0:2]),
		Name:   name,
		QType:  binary.BigEndian.Uint16(pkt[off : off+2]),
		QClass: binary.BigEndian.Uint16(pkt[off+2 : off+4]),
		EndOff: off + 4,
		RDFlag: flags&0x0100 != 0,
	}, nil
}

func readDNSName(pkt []byte, off int) (string, int, error) {
	var labels []string
	for {
		if off >= len(pkt) {
			return "", 0, errors.New("dns name truncated")
		}
		n := int(pkt[off])
		if n == 0 {
			off++
			break
		}
		if n&0xC0 != 0 {
			return "", 0, errors.New("unexpected compression pointer in query")
		}
		off++
		if off+n > len(pkt) {
			return "", 0, errors.New("dns label exceeds packet")
		}
		labels = append(labels, string(pkt[off:off+n]))
		off += n
	}
	return strings.Join(labels, "."), off, nil
}

func resolveEvasionForDNS(host string, qtype uint16, dnsServers []string, timeout time.Duration) []net.IP {
	norm := normalizeDomain(host)
	// Fast path for redirector.googlevideo.com IPv4.
	if qtype == 1 && norm == "redirector.googlevideo.com" {
		return parseIPList(googleVideoRedirectorSeeds, 1)
	}

	cacheKey := norm + "|" + strconv.Itoa(int(qtype))
	now := time.Now()
	dnsRespCacheMu.Lock()
	if e, ok := dnsRespCache[cacheKey]; ok && now.Before(e.exp) && len(e.ips) > 0 {
		out := append([]net.IP(nil), e.ips...)
		dnsRespCacheMu.Unlock()
		return out
	}
	dnsRespCacheMu.Unlock()

	var strIPs []string
	if qtype == 28 {
		strIPs = ResolveCandidatesAAAA(norm, dnsServers, timeout)
	} else {
		strIPs = ResolveCandidates(norm, dnsServers, timeout)
	}

	// Filter out GFW-poisoned answers for Google/YouTube/GGC and X/Twitter.
	if IsGoogleVideoDomain(norm) || IsGoogleEdgeDomain(norm) {
		strIPs = filterGoogleEdges(strIPs)
	} else if IsXDomain(norm) {
		strIPs = filterCloudflareEdges(strIPs)
	}

	// Fall back to verified bootstrap seeds when DNS evasion yields nothing.
	if len(strIPs) == 0 {
		switch {
		case IsXDomain(norm) && qtype == 1:
			strIPs = append([]string(nil), xEdgeSeeds[:4]...)
		case IsGoogleEdgeDomain(norm) && qtype == 28 && hasGlobalIPv6():
			strIPs = append([]string(nil), googleEdgeSeedsV6[:4]...)
		case IsGoogleEdgeDomain(norm) && qtype == 1:
			strIPs = append([]string(nil), DefaultGoogleSeeds[:4]...)
		}
	}

	out := parseIPList(strIPs, qtype)
	if len(out) > 0 {
		dnsRespCacheMu.Lock()
		if len(dnsRespCache) > 2048 {
			dnsRespCache = make(map[string]dnsRespCacheEntry)
		}
		dnsRespCache[cacheKey] = dnsRespCacheEntry{
			ips: append([]net.IP(nil), out...),
			exp: time.Now().Add(60 * time.Second),
		}
		dnsRespCacheMu.Unlock()
	}
	return out
}

func parseIPList(raw []string, qtype uint16) []net.IP {
	var out []net.IP
	for _, s := range raw {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		if qtype == 1 {
			if v4 := ip.To4(); v4 != nil {
				out = append(out, v4)
			}
		} else if qtype == 28 {
			if ip.To4() == nil {
				if v6 := ip.To16(); v6 != nil && !isBogusIPv6(v6) {
					out = append(out, v6)
				}
			}
		}
		if len(out) >= 4 {
			break
		}
	}
	return out
}

// isBogusIPv6 reports whether v6 is a GFW-forged Teredo (2001:0000::/32)
// address or non-global-unicast IPv6 address (loopback, unspecified, ULA,
// link-local, multicast).
func isBogusIPv6(v6 net.IP) bool {
	if len(v6) != net.IPv6len {
		return true
	}
	if !v6.IsGlobalUnicast() || v6.IsPrivate() {
		return true
	}
	// GFW frequently injects forged Teredo 2001:0000::/32 AAAA records.
	if v6[0] == 0x20 && v6[1] == 0x01 && v6[2] == 0x00 && v6[3] == 0x00 {
		return true
	}
	return false
}

func buildDNSResponse(query []byte, q dnsQuestion, ips []net.IP) []byte {
	flags := uint16(0x8080) // QR=1, RA=1, NOERROR
	if q.RDFlag {
		flags |= 0x0100 // mirror RD
	}
	resp := make([]byte, 0, q.EndOff+len(ips)*28)
	resp = append(resp, dnsHeader(q.TxID, flags, 1, uint16(len(ips)), 0, 0)...)
	resp = append(resp, query[12:q.EndOff]...)
	for _, ip := range ips {
		resp = append(resp, 0xC0, 0x0C) // pointer to QNAME at offset 12
		resp = appendU16(resp, q.QType)
		resp = appendU16(resp, q.QClass)
		resp = append(resp, 0, 0, 0, 60) // TTL = 60s
		if q.QType == 1 {
			v4 := ip.To4()
			resp = appendU16(resp, 4)
			resp = append(resp, v4...)
		} else {
			v6 := ip.To16()
			resp = appendU16(resp, 16)
			resp = append(resp, v6...)
		}
	}
	return resp
}

func exchangeRawUDP(serverAddr string, query []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("udp", serverAddr, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial udp %s: %w", serverAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}
