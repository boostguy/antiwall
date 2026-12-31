package edgeway

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func buildPlainDNSQuery(txid uint16, name string, qtype uint16) []byte {
	pkt := dnsHeader(txid, 0x0100, 1, 0, 0, 0)
	pkt = append(pkt, encodeQName(name, false)...)
	pkt = appendU16(pkt, qtype)
	pkt = appendU16(pkt, 1) // IN
	return pkt
}

func TestHandleDNSQuerySuppressesForeignHTTPSRecord(t *testing.T) {
	q := buildPlainDNSQuery(0x1234, "www.youtube.com", 65) // HTTPS/SVCB
	resp, err := HandleDNSQuery(q, nil, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("HandleDNSQuery(HTTPS): %v", err)
	}
	if len(resp) < 12 {
		t.Fatalf("short response: %d", len(resp))
	}
	if gotID := binary.BigEndian.Uint16(resp[0:2]); gotID != 0x1234 {
		t.Fatalf("TxID = 0x%04x, want 0x1234", gotID)
	}
	if anCount := binary.BigEndian.Uint16(resp[6:8]); anCount != 0 {
		t.Fatalf("ANCOUNT for foreign HTTPS/SVCB = %d, want 0", anCount)
	}
}

func TestHandleDNSQueryFallsBackToVerifiedEdgeSeeds(t *testing.T) {
	// Point DNS server at an unreachable loopback port so evasion queries fail
	// quickly and HandleDNSQuery synthesizes verified Cloudflare/Google edge seeds.
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadIP := "127.0.0.1"
	_ = ln.Close()

	// x.com A -> verified Cloudflare edge seed
	qX := buildPlainDNSQuery(0xBEEF, "x.com", 1)
	respX, err := HandleDNSQuery(qX, []string{deadIP}, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("HandleDNSQuery(x.com): %v", err)
	}
	parsedX, err := ParseDNSResponse(respX)
	if err != nil {
		t.Fatalf("ParseDNSResponse(x.com): %v", err)
	}
	if len(parsedX.IPs) == 0 || !isCloudflareEdgeIP(parsedX.IPs[0].String()) {
		t.Fatalf("x.com synthesized IPs = %v, want Cloudflare edge IP", parsedX.IPs)
	}

	// www.youtube.com A -> verified Google edge seed
	qYT := buildPlainDNSQuery(0xCAFE, "www.youtube.com", 1)
	respYT, err := HandleDNSQuery(qYT, []string{deadIP}, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("HandleDNSQuery(www.youtube.com): %v", err)
	}
	parsedYT, err := ParseDNSResponse(respYT)
	if err != nil {
		t.Fatalf("ParseDNSResponse(www.youtube.com): %v", err)
	}
	if len(parsedYT.IPs) == 0 || !isGoogleEdgeIP(parsedYT.IPs[0].String()) {
		t.Fatalf("www.youtube.com synthesized IPs = %v, want Google edge IP", parsedYT.IPs)
	}
}

func TestParseIPListFiltersPoisonedIPv6(t *testing.T) {
	raw := []string{
		"2001::9df0:924",          // GFW-forged Teredo 2001::/32
		"2001:0:6ca0:a268::1",     // Teredo 2001:0000::/32
		"::1",                     // loopback
		"fe80::1",                 // link-local
		"fd00:233::2",             // ULA
		"2001:4860:482d:d00::",    // valid Google IPv6
		"2404:6800:4005:14::1",    // valid GGC IPv6
		"142.251.150.2",           // IPv4 ignored for qtype=28
	}
	got := parseIPList(raw, 28)
	if len(got) != 2 {
		t.Fatalf("parseIPList(AAAA) = %v, want 2 global IPv6 addresses", got)
	}
	if got[0].String() != "2001:4860:482d:d00::" || got[1].String() != "2404:6800:4005:14::1" {
		t.Fatalf("parseIPList(AAAA) = %v, unexpected order/values", got)
	}
}

func TestHandleDNSQueryForRegionOverseasForwardsCleanly(t *testing.T) {
	// Mock UDP DNS server that echoes a valid 1-answer response (including for HTTPS/SVCB
	// qtype 65, proving RegionOverseas does NOT strip HTTPS records or run GFW evasion).
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			q, perr := parseDNSQuestion(buf[:n])
			if perr != nil {
				continue
			}
			if q.QType == 1 {
				resp := buildDNSResponse(buf[:n], q, []net.IP{net.IPv4(203, 0, 113, 10)})
				_, _ = pc.WriteTo(resp, addr)
			} else if q.QType == dnsTypeHTTPS {
				// Return NOERROR with ANCOUNT=1 dummy SvcParam payload.
				resp := make([]byte, 0, q.EndOff+16)
				resp = append(resp, dnsHeader(q.TxID, 0x8180, 1, 1, 0, 0)...)
				resp = append(resp, buf[12:q.EndOff]...)
				resp = append(resp, 0xC0, 0x0C)
				resp = appendU16(resp, dnsTypeHTTPS)
				resp = appendU16(resp, 1)
				resp = append(resp, 0, 0, 0, 60)
				resp = appendU16(resp, 3)       // RDLENGTH=3
				resp = append(resp, 0, 1, 0x00) // priority=1, target="."
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()

	srvAddr := pc.LocalAddr().String()

	// 1. Overseas HTTPS/SVCB (qtype 65) query returns the resolver's answer intact (ANCOUNT=1).
	qHTTPS := buildPlainDNSQuery(0x2222, "www.google.com", dnsTypeHTTPS)
	respHTTPS, err := HandleDNSQueryForRegion(qHTTPS, []string{srvAddr}, 300*time.Millisecond, RegionOverseas)
	if err != nil {
		t.Fatalf("HandleDNSQueryForRegion(overseas HTTPS): %v", err)
	}
	if an := binary.BigEndian.Uint16(respHTTPS[6:8]); an != 1 {
		t.Fatalf("overseas HTTPS ANCOUNT = %d, want 1 (must not be stripped)", an)
	}

	// 2. Overseas A query forwards cleanly and returns resolver answer.
	qA := buildPlainDNSQuery(0x3333, "www.example.com", 1)
	respA, err := HandleDNSQueryForRegion(qA, []string{srvAddr}, 300*time.Millisecond, RegionOverseas)
	if err != nil {
		t.Fatalf("HandleDNSQueryForRegion(overseas A): %v", err)
	}
	parsedA, err := ParseDNSResponse(respA)
	if err != nil {
		t.Fatalf("ParseDNSResponse(overseas A): %v", err)
	}
	if len(parsedA.IPs) != 1 || parsedA.IPs[0].String() != "203.0.113.10" {
		t.Fatalf("overseas A IPs = %v, want [203.0.113.10]", parsedA.IPs)
	}
}
