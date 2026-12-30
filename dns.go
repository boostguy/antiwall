package edgeway

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// DNSStrategy names a CircumVolve DNS censorship evasion strategy.
type DNSStrategy string

const (
	DNSSingleFwdPtr  DNSStrategy = "single-fwd-ptr"   // QD=1: QNAME is deep forward pointer chain after question
	DNSPointerChain  DNSStrategy = "pointer-chain"    // QD=2: A + deep >20 pointer chain
	DNSMultiQPtrAAAA DNSStrategy = "multi-q-ptr-aaaa" // QD=2: A(randcase) + ptr(AAAA)
	DNSMultiQPtrA    DNSStrategy = "multi-q-ptr-a"    // QD=2: A + ptr(A)
	DNSMultiQQClass  DNSStrategy = "multi-q-qclass"   // QD=3: A/IN + AAAA/CH + ANY/HS
)

func randomTXID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0x4242
	}
	v := binary.BigEndian.Uint16(b[:])
	if v == 0 || v == 0xFFFF {
		v = 0x1337
	}
	return v
}

func encodeQName(domain string, randomizeCase bool) []byte {
	domain = strings.Trim(domain, ".")
	if domain == "" {
		return []byte{0}
	}
	var out []byte
	var rb [1]byte
	for _, label := range strings.Split(domain, ".") {
		if label == "" {
			continue
		}
		if len(label) > 63 {
			label = label[:63]
		}
		out = append(out, byte(len(label)))
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if randomizeCase && ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
				_, _ = rand.Read(rb[:])
				if rb[0]&1 == 1 {
					if ch >= 'a' && ch <= 'z' {
						ch -= 'a' - 'A'
					}
				} else if ch >= 'A' && ch <= 'Z' {
					ch += 'a' - 'A'
				}
			}
			out = append(out, ch)
		}
	}
	out = append(out, 0)
	return out
}

func dnsHeader(txid, flags, qd, an, ns, ar uint16) []byte {
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[0:2], txid)
	binary.BigEndian.PutUint16(h[2:4], flags)
	binary.BigEndian.PutUint16(h[4:6], qd)
	binary.BigEndian.PutUint16(h[6:8], an)
	binary.BigEndian.PutUint16(h[8:10], ns)
	binary.BigEndian.PutUint16(h[10:12], ar)
	return h
}

func appendU16(b []byte, v uint16) []byte {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	return append(b, buf[:]...)
}

// BuildDNSQuery constructs an IPv4 (A) DNS wire query using strat.
func BuildDNSQuery(domain string, strat DNSStrategy) (uint16, []byte, error) {
	return BuildDNSQueryType(domain, 1, strat)
}

// BuildDNSQueryType constructs a DNS wire query for qtype (1=A, 28=AAAA) using strat.
func BuildDNSQueryType(domain string, qtype uint16, strat DNSStrategy) (uint16, []byte, error) {
	txid := randomTXID()
	const flagsStd = 0x0100 // RD=1

	switch strat {
	case DNSSingleFwdPtr:
		p := dnsHeader(txid, flagsStd, 1, 0, 0, 0)
		// QNAME is a forward pointer chain placed after QTYPE/QCLASS (offset 12+2+4=18).
		p = appendU16(p, 0xC000|18)
		p = appendU16(p, qtype)
		p = appendU16(p, 1) // IN
		const chainDepth = 20
		for i := 0; i < chainDepth; i++ {
			nextOff := len(p) + 2
			p = appendU16(p, uint16(0xC000|nextOff))
		}
		p = append(p, encodeQName(domain, false)...)
		return txid, p, nil

	case DNSPointerChain:
		p := dnsHeader(txid, flagsStd, 2, 0, 0, 0)
		p = append(p, encodeQName(domain, false)...)
		p = appendU16(p, qtype)
		p = appendU16(p, 1) // IN
		q1PtrOffset := len(p) + 6
		p = appendU16(p, uint16(0xC000|q1PtrOffset))
		p = appendU16(p, qtype)
		p = appendU16(p, 1) // IN
		const chainDepth = 20
		for i := 0; i < chainDepth; i++ {
			nextOff := len(p) + 2
			p = appendU16(p, uint16(0xC000|nextOff))
		}
		p = append(p, encodeQName(domain, false)...)
		return txid, p, nil

	case DNSMultiQPtrAAAA:
		p := dnsHeader(txid, flagsStd, 2, 0, 0, 0)
		p = append(p, encodeQName(domain, true)...)
		p = appendU16(p, 1) // A
		p = appendU16(p, 1) // IN
		p = append(p, 0xC0, 0x0C)
		p = appendU16(p, 28) // AAAA
		p = appendU16(p, 1)  // IN
		return txid, p, nil

	case DNSMultiQPtrA:
		p := dnsHeader(txid, flagsStd, 2, 0, 0, 0)
		p = append(p, encodeQName(domain, false)...)
		p = appendU16(p, qtype)
		p = appendU16(p, 1) // IN
		p = append(p, 0xC0, 0x0C)
		p = appendU16(p, qtype)
		p = appendU16(p, 1) // IN
		return txid, p, nil

	case DNSMultiQQClass:
		qname := encodeQName(domain, false)
		p := dnsHeader(txid, flagsStd, 3, 0, 0, 0)
		p = append(p, qname...)
		p = appendU16(p, qtype)
		p = appendU16(p, 1) // IN
		p = append(p, qname...)
		p = appendU16(p, 28) // AAAA
		p = appendU16(p, 3)  // CH
		p = append(p, qname...)
		p = appendU16(p, 255) // ANY
		p = appendU16(p, 4)   // HS
		return txid, p, nil

	default:
		return 0, nil, fmt.Errorf("unknown DNS strategy: %s", strat)
	}
}

// DNSResult holds parsed records and metadata from a single received DNS UDP packet.
type DNSResult struct {
	PacketLen int
	TXID      uint16
	Flags     uint16
	RCode     uint8
	QDCount   uint16
	ANCount   uint16
	NSCount   uint16
	ARCount   uint16
	IPs       []net.IP
	TTLs      []uint32
	Elapsed   time.Duration
}

func skipDNSName(pkt []byte, off int) (int, error) {
	seen := 0
	for {
		if off >= len(pkt) {
			return 0, errors.New("truncated DNS name")
		}
		l := int(pkt[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(pkt) {
				return 0, errors.New("truncated DNS pointer")
			}
			return off + 2, nil
		}
		if l > 63 {
			return 0, errors.New("invalid DNS label length")
		}
		off += 1 + l
		seen++
		if seen > 128 {
			return 0, errors.New("too many labels")
		}
	}
}

// ParseDNSResponse parses A and AAAA records and header metadata from a DNS response packet.
func ParseDNSResponse(pkt []byte) (*DNSResult, error) {
	if len(pkt) < 12 {
		return nil, errors.New("DNS response shorter than 12 bytes")
	}
	res := &DNSResult{
		PacketLen: len(pkt),
		TXID:      binary.BigEndian.Uint16(pkt[0:2]),
		Flags:     binary.BigEndian.Uint16(pkt[2:4]),
		RCode:     pkt[3] & 0x0F,
		QDCount:   binary.BigEndian.Uint16(pkt[4:6]),
		ANCount:   binary.BigEndian.Uint16(pkt[6:8]),
		NSCount:   binary.BigEndian.Uint16(pkt[8:10]),
		ARCount:   binary.BigEndian.Uint16(pkt[10:12]),
	}
	off := 12
	for i := uint16(0); i < res.QDCount; i++ {
		var err error
		off, err = skipDNSName(pkt, off)
		if err != nil {
			return res, err
		}
		if off+4 > len(pkt) {
			return res, errors.New("truncated question")
		}
		off += 4
	}
	for i := uint16(0); i < res.ANCount; i++ {
		var err error
		off, err = skipDNSName(pkt, off)
		if err != nil {
			return res, err
		}
		if off+10 > len(pkt) {
			return res, errors.New("truncated answer RR")
		}
		rtype := binary.BigEndian.Uint16(pkt[off : off+2])
		rclass := binary.BigEndian.Uint16(pkt[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(pkt[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pkt) {
			return res, errors.New("truncated rdata")
		}
		if rtype == 1 && rclass == 1 && rdlen == 4 {
			ip := make(net.IP, 4)
			copy(ip, pkt[off:off+4])
			res.IPs = append(res.IPs, ip)
			res.TTLs = append(res.TTLs, ttl)
		} else if rtype == 28 && rclass == 1 && rdlen == 16 {
			ip := make(net.IP, 16)
			copy(ip, pkt[off:off+16])
			res.IPs = append(res.IPs, ip)
			res.TTLs = append(res.TTLs, ttl)
		}
		off += rdlen
	}
	return res, nil
}

// QueryDNSCollect sends an IPv4 (A) UDP DNS query via direct socket.
func QueryDNSCollect(server, domain string, strat DNSStrategy, timeout time.Duration) ([]*DNSResult, error) {
	return QueryDNSCollectType(server, domain, 1, strat, timeout)
}

// QueryDNSCollectType sends a UDP DNS query for qtype (1=A, 28=AAAA) via direct socket.
func QueryDNSCollectType(server, domain string, qtype uint16, strat DNSStrategy, timeout time.Duration) ([]*DNSResult, error) {
	if net.ParseIP(strings.TrimSpace(server)) == nil {
		return nil, fmt.Errorf("refusing non-IP DNS server %q (prevents system DNS leak)", server)
	}
	txid, query, err := BuildDNSQueryType(domain, qtype, strat)
	if err != nil {
		return nil, err
	}
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(server, "53"))
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	start := time.Now()
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}

	var results []*DNSResult
	deadline := start.Add(timeout)
	buf := make([]byte, 4096)
	for {
		if err := conn.SetReadDeadline(deadline); err != nil {
			break
		}
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		elapsed := time.Since(start)
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		res, parseErr := ParseDNSResponse(pkt)
		if parseErr != nil || res.TXID != txid {
			continue
		}
		res.Elapsed = elapsed
		results = append(results, res)
		grace := 150 * time.Millisecond
		if len(res.IPs) > 0 {
			grace = 60 * time.Millisecond
		}
		shortDeadline := time.Now().Add(grace)
		if shortDeadline.Before(deadline) {
			deadline = shortDeadline
		}
	}
	return results, nil
}
