package edgeway

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestIsCloudflareEdgeIP(t *testing.T) {
	for _, ip := range []string{
		"162.159.140.229", // x.com
		"172.66.0.227",    // x.com
		"104.18.37.127",   // pbs.twimg.com
		"172.64.150.129",  // pbs.twimg.com
	} {
		if !isCloudflareEdgeIP(ip) {
			t.Errorf("isCloudflareEdgeIP(%q) = false, want true", ip)
		}
	}
	for _, ip := range []string{
		"142.250.72.14",  // Google edge
		"151.101.40.159", // retired Fastly Twitter edge
		"31.13.95.33",    // poisoned DNS answer
		"",
		"not-an-ip",
	} {
		if isCloudflareEdgeIP(ip) {
			t.Errorf("isCloudflareEdgeIP(%q) = true, want false", ip)
		}
	}
}

func TestIsGoogleEdgeIP(t *testing.T) {
	for _, ip := range []string{"142.251.153.2", "142.250.72.14", "172.217.160.100"} {
		if !isGoogleEdgeIP(ip) {
			t.Errorf("isGoogleEdgeIP(%q) = false, want true", ip)
		}
	}
	for _, ip := range []string{"31.13.92.37", "185.45.5.35", "104.244.42.197", "162.159.140.229"} {
		if isGoogleEdgeIP(ip) {
			t.Errorf("isGoogleEdgeIP(%q) = true, want false", ip)
		}
	}
	filtered := filterGoogleEdges([]string{"31.13.92.37", "142.251.153.2", "185.45.5.35"})
	if len(filtered) != 1 || filtered[0] != "142.251.153.2" {
		t.Fatalf("filterGoogleEdges = %v, want [142.251.153.2]", filtered)
	}
}

func TestRecordSplitConnStrategies(t *testing.T) {
	// Build a minimal valid TLS ClientHello handshake payload containing SNI.
	sniHost := "www.google.com"
	sniEntry := append([]byte{0x00, 0x00, byte(len(sniHost))}, []byte(sniHost)...)
	sniList := append([]byte{0x00, byte(len(sniEntry))}, sniEntry...)
	sniExt := append([]byte{0x00, 0x00, 0x00, byte(len(sniList))}, sniList...)
	extLen := []byte{0x00, byte(len(sniExt))}

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})       // legacy_version
	body.Write(make([]byte, 32))         // random
	body.WriteByte(0x00)                 // session_id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher_suites
	body.Write([]byte{0x01, 0x00})       // compression_methods
	body.Write(extLen)
	body.Write(sniExt)

	hs := make([]byte, 4+body.Len())
	hs[0] = 0x01
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	copy(hs[4:], body.Bytes())

	if got := clientHelloSNI(hs); got != sniHost {
		t.Fatalf("clientHelloSNI = %q, want %q", got, sniHost)
	}
	extOff := clientHelloExtensionsOffset(hs)
	if extOff <= 0 || !bytes.Equal(hs[extOff:extOff+2], extLen) {
		t.Fatalf("clientHelloExtensionsOffset = %d, want offset pointing to %x", extOff, extLen)
	}

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	binary.BigEndian.PutUint16(rec[1:3], 0x0301)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)

	for _, strat := range []TLSStrategy{TLSVer0304, TLSVer0304SNI, TLSVer0304Sub, TLSVer0304Scatter, TLSSNIFrag, TLSSNIPreExt, TLSSNIFrag3, TLSSNIMicro} {
		var wire bytes.Buffer
		sc := &recordSplitConn{Conn: nopConn{Writer: &wire}, host: sniHost, strat: strat}
		if _, err := sc.Write(rec); err != nil {
			t.Fatalf("%s write: %v", strat, err)
		}
		reassembled, recCount := reassembleTLSRecords(t, wire.Bytes())
		if !bytes.Equal(reassembled, hs) {
			t.Fatalf("%s reassembled mismatch: got %d bytes, want %d", strat, len(reassembled), len(hs))
		}
		if strat == TLSVer0304 {
			if recCount != 1 || wire.Bytes()[1] != 0x03 || wire.Bytes()[2] != 0x04 {
				t.Fatalf("TLSVer0304 header = %x, count = %d", wire.Bytes()[:3], recCount)
			}
			continue
		}
		if recCount < 2 {
			t.Fatalf("%s recCount = %d, want >= 2", strat, recCount)
		}
		if recCount > 10 {
			t.Fatalf("%s emitted %d records (too many; risks server fragment-flood rejection)", strat, recCount)
		}
	}
}

func TestRecordSplitConnAllStrategiesHandshakeRealTLS13(t *testing.T) {
	const sniHost = "rr5---sn-oji3bc-5j.googlevideo.com"
	cert := generateSelfSignedCert(t, sniHost)

	allStrats := []TLSStrategy{
		TLSVer0304,
		TLSVer0304SNI,
		TLSVer0304Sub,
		TLSVer0304Scatter,
		TLSSNIFrag,
		TLSSNIPreExt,
		TLSSNIFrag3,
		TLSSNIMicro,
	}
	for _, strat := range allStrats {
		t.Run(string(strat), func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			srvErrCh := make(chan error, 1)
			go func() {
				srv := tls.Server(c2, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS13,
				})
				_ = srv.SetDeadline(time.Now().Add(3 * time.Second))
				err := srv.Handshake()
				if err == nil && srv.ConnectionState().ServerName != sniHost {
					err = io.ErrUnexpectedEOF
				}
				srvErrCh <- err
			}()

			wire := &recordSplitConn{Conn: c1, host: sniHost, strat: strat}
			cli := tls.Client(wire, &tls.Config{
				ServerName:         sniHost,
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
			})
			_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
			if err := cli.Handshake(); err != nil {
				t.Fatalf("%s client TLS 1.3 handshake failed: %v", strat, err)
			}
			if err := <-srvErrCh; err != nil {
				t.Fatalf("%s server TLS 1.3 handshake failed: %v", strat, err)
			}
		})
	}
}

type nopConn struct {
	net.Conn
	io.Writer
}

func (n nopConn) Write(p []byte) (int, error) { return n.Writer.Write(p) }

func reassembleTLSRecords(t *testing.T, wire []byte) ([]byte, int) {
	t.Helper()
	var out []byte
	count := 0
	for len(wire) > 0 {
		if len(wire) < 5 {
			t.Fatalf("truncated record header: %d bytes left", len(wire))
		}
		n := int(binary.BigEndian.Uint16(wire[3:5]))
		if len(wire) < 5+n {
			t.Fatalf("truncated record body: need %d, have %d", n, len(wire)-5)
		}
		out = append(out, wire[5:5+n]...)
		wire = wire[5+n:]
		count++
	}
	return out, count
}
