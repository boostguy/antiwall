package edgeway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func buildTestHTTPSDNSResponse(txid uint16, name string, alpn []string, v4 net.IP, echPayload []byte) []byte {
	q := buildPlainDNSQuery(txid, name, dnsTypeHTTPS)

	var rdata bytes.Buffer
	rdata.Write([]byte{0x00, 0x01}) // SvcPriority = 1
	rdata.WriteByte(0x00)           // TargetName = "." (owner name)

	if len(alpn) > 0 {
		var alpnVal bytes.Buffer
		for _, p := range alpn {
			alpnVal.WriteByte(byte(len(p)))
			alpnVal.WriteString(p)
		}
		writeSvcParam(&rdata, svcParamKeyALPN, alpnVal.Bytes())
	}
	if v4 != nil {
		writeSvcParam(&rdata, svcParamKeyIPv4, v4.To4())
	}
	if len(echPayload) > 0 {
		writeSvcParam(&rdata, svcParamKeyECH, echPayload)
	}

	resp := make([]byte, 0, len(q)+64+rdata.Len())
	resp = append(resp, dnsHeader(txid, 0x8180, 1, 1, 0, 0)...)
	resp = append(resp, q[12:]...)
	resp = append(resp, 0xC0, 0x0C) // pointer to QNAME
	resp = appendU16(resp, dnsTypeHTTPS)
	resp = appendU16(resp, 1) // IN
	resp = append(resp, 0, 0, 0, 120)
	resp = appendU16(resp, uint16(rdata.Len()))
	resp = append(resp, rdata.Bytes()...)
	return resp
}

func makeFakeECHConfigList() []byte {
	// 2-byte length prefix + dummy ECHConfig body (version 0xfe0d + length + payload).
	body := []byte{0xfe, 0x0d, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	out := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(body)))
	copy(out[2:], body)
	return out
}

func generateSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestParseAndSanitizeHTTPSRecordWithECH(t *testing.T) {
	ech := makeFakeECHConfigList()
	raw := buildTestHTTPSDNSResponse(0x1122, "x.com", []string{"h3", "h3-29", "h2", "http/1.1"}, net.IPv4(104, 16, 132, 229), ech)

	recs, err := ParseHTTPSRecords(raw)
	if err != nil {
		t.Fatalf("ParseHTTPSRecords: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d HTTPS records, want 1", len(recs))
	}
	if !bytes.Equal(recs[0].ECH, ech) {
		t.Fatalf("ECH mismatch: got %x, want %x", recs[0].ECH, ech)
	}
	if len(recs[0].IPv4Hint) != 1 || recs[0].IPv4Hint[0].String() != "104.16.132.229" {
		t.Fatalf("IPv4Hint = %v, want [104.16.132.229]", recs[0].IPv4Hint)
	}

	// Sanitize: must strip h3/h3-29 while preserving h2, http/1.1, ipv4hint, and ech.
	query := buildPlainDNSQuery(0x5566, "x.com", dnsTypeHTTPS)
	q, err := parseDNSQuestion(query)
	if err != nil {
		t.Fatal(err)
	}
	sanitized := BuildSanitizedHTTPSResponse(query, q, recs)
	if gotID := binary.BigEndian.Uint16(sanitized[0:2]); gotID != 0x5566 {
		t.Fatalf("sanitized TxID = 0x%04x, want 0x5566", gotID)
	}
	parsed, err := ParseHTTPSRecords(sanitized)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("re-parse sanitized HTTPS response: len=%d err=%v", len(parsed), err)
	}
	for _, p := range parsed[0].ALPN {
		if strings.HasPrefix(p, "h3") {
			t.Fatalf("sanitized ALPN still contains HTTP/3 token %q: %v", p, parsed[0].ALPN)
		}
	}
	if !bytes.Equal(parsed[0].ECH, ech) {
		t.Fatalf("sanitized ECH lost: got %x, want %x", parsed[0].ECH, ech)
	}

	// Non-ECH HTTPS records (e.g. YouTube advertising h3 only) must return ANCOUNT=0.
	noECHRaw := buildTestHTTPSDNSResponse(0x7788, "www.youtube.com", []string{"h3", "h2"}, net.IPv4(142, 250, 1, 1), nil)
	noECHRecs, err := ParseHTTPSRecords(noECHRaw)
	if err != nil {
		t.Fatal(err)
	}
	noECHResp := BuildSanitizedHTTPSResponse(query, q, noECHRecs)
	if an := binary.BigEndian.Uint16(noECHResp[6:8]); an != 0 {
		t.Fatalf("non-ECH HTTPS record produced ANCOUNT=%d, want 0", an)
	}
}

func TestClientHelloHasECH(t *testing.T) {
	// Standard ClientHello without ECH -> false.
	plainRec := buildTestClientHelloRecord("example.com")
	if tlsFlightHasECH([][]byte{plainRec}) {
		t.Fatalf("plain ClientHello falsely reported hasECH=true")
	}

	// Build a ClientHello carrying SNI "cloudflare-ech.com" + extension 0xfe0d.
	sniHost := "cloudflare-ech.com"
	sniEntry := append([]byte{0x00, 0x00, byte(len(sniHost))}, []byte(sniHost)...)
	sniList := append([]byte{0x00, byte(len(sniEntry))}, sniEntry...)
	sniExt := append([]byte{0x00, 0x00, 0x00, byte(len(sniList))}, sniList...)
	echExt := []byte{0xfe, 0x0d, 0x00, 0x04, 0x00, 0x01, 0x02, 0x03}
	exts := append(sniExt, echExt...)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(make([]byte, 32))
	body.WriteByte(0x00)
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00})
	body.Write([]byte{byte(len(exts) >> 8), byte(len(exts))})
	body.Write(exts)

	hs := make([]byte, 4+body.Len())
	hs[0] = 0x01
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	copy(hs[4:], body.Bytes())

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	binary.BigEndian.PutUint16(rec[1:3], 0x0301)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)

	if !tlsFlightHasECH([][]byte{rec}) {
		t.Fatalf("ECH ClientHello reported hasECH=false, want true")
	}
	if got := tlsFlightSNI([][]byte{rec}); got != sniHost {
		t.Fatalf("ECH outer SNI = %q, want %q", got, sniHost)
	}
}

func TestQueryDoHAndEncryptedResolver(t *testing.T) {
	ech := makeFakeECHConfigList()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(rw, "bad doh request", http.StatusBadRequest)
			return
		}
		qBytes, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}
		q, err := parseDNSQuestion(qBytes)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}
		rw.Header().Set("Content-Type", "application/dns-message")
		if q.QType == dnsTypeHTTPS {
			_, _ = rw.Write(buildTestHTTPSDNSResponse(q.TxID, q.Name, []string{"h3", "h2"}, net.IPv4(104, 16, 132, 229), ech))
			return
		}
		_, _ = rw.Write(buildDNSResponse(qBytes, q, []net.IP{net.IPv4(104, 16, 132, 229)}))
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	// Non-IP endpoint must be refused (prevents system DNS leak).
	if _, err := QueryDoH(context.Background(), EncryptedDNSEndpoint{IP: "cloudflare-dns.com", Port: 443}, buildStandardDNSQuery("x.com", 1), time.Second, true); err == nil {
		t.Fatalf("QueryDoH accepted hostname instead of numeric IP")
	}

	r := newEncryptedDNSResolver([]EncryptedDNSEndpoint{{
		Name:  "test-doh",
		Proto: ProtoDoH,
		IP:    host,
		Port:  port,
		SNI:   "cloudflare-dns.com",
		Path:  "/dns-query",
	}})
	r.insecureSkipVerify = true

	ips := r.ResolveIPs(context.Background(), "x.com", 1, 2*time.Second)
	if len(ips) != 1 || ips[0] != "104.16.132.229" {
		t.Fatalf("DoH ResolveIPs = %v, want [104.16.132.229]", ips)
	}

	recs, gotECH := r.LookupHTTPS(context.Background(), "x.com", 2*time.Second)
	if len(recs) != 1 || !bytes.Equal(gotECH, ech) {
		t.Fatalf("DoH LookupHTTPS recs=%d ech=%x, want 1 / %x", len(recs), gotECH, ech)
	}
	st := r.Stats()
	if st.HealthyDoH != 1 || st.CachedECH != 1 {
		t.Fatalf("EncryptedDNSStats = %+v, want HealthyDoH=1 CachedECH=1", st)
	}
}

func TestQueryDoQEndToEnd(t *testing.T) {
	// Non-IP endpoint must be refused.
	if _, err := QueryDoQ(context.Background(), EncryptedDNSEndpoint{IP: "dns.adguard-dns.com", Port: 853}, buildStandardDNSQuery("x.com", 1), time.Second, true); err == nil {
		t.Fatalf("QueryDoQ accepted hostname instead of numeric IP")
	}

	cert := generateSelfSignedCert(t, "dns.test")
	udpLn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpLn.Close()

	tr := &quic.Transport{Conn: udpLn}
	defer tr.Close()

	ql, err := tr.Listen(&tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ql.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		conn, err := ql.Accept(ctx)
		if err != nil {
			return
		}
		defer conn.CloseWithError(0, "")
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		defer stream.Close()
		var lb [2]byte
		if _, err := io.ReadFull(stream, lb[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		qBytes := make([]byte, n)
		if _, err := io.ReadFull(stream, qBytes); err != nil {
			return
		}
		q, err := parseDNSQuestion(qBytes)
		if err != nil {
			return
		}
		resp := buildDNSResponse(qBytes, q, []net.IP{net.IPv4(1, 2, 3, 4)})
		frame := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
		copy(frame[2:], resp)
		_, _ = stream.Write(frame)
		_ = stream.Close()
		// Keep the QUIC connection alive until the client finishes reading and closes.
		<-conn.Context().Done()
	}()

	port := udpLn.LocalAddr().(*net.UDPAddr).Port
	r := newEncryptedDNSResolver([]EncryptedDNSEndpoint{{
		Name:  "test-doq",
		Proto: ProtoDoQ,
		IP:    "127.0.0.1",
		Port:  port,
		SNI:   "dns.test",
	}})
	r.insecureSkipVerify = true

	ips := r.ResolveIPs(context.Background(), "example.org", 1, 3*time.Second)
	if len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Fatalf("DoQ ResolveIPs = %v, want [1.2.3.4]", ips)
	}
	if st := r.Stats(); st.HealthyDoQ != 1 {
		t.Fatalf("EncryptedDNSStats = %+v, want HealthyDoQ=1", st)
	}
}
