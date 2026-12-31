package edgeway

import "testing"

// Native Go fuzz targets for untrusted network packet and URI parsers.
// Run locally with: go test -fuzz=FuzzParseDNSResponse -fuzztime=10s

func FuzzParseDNSResponse(f *testing.F) {
	// Seed with valid minimal A/AAAA DNS responses and truncated/malformed inputs.
	_, q, err := BuildDNSQuery("example.com", DNSSingleFwdPtr)
	if err == nil {
		f.Add(q)
	}
	f.Add([]byte{})
	f.Add([]byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	// Compression pointer loop attempt (0xC0 0x0C pointing to itself).
	f.Add([]byte{0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseDNSResponse(data)
	})
}

func FuzzClientHelloSNI(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00})
	f.Add([]byte{0x01, 0x00, 0x00, 0x26, 0x03, 0x03,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00})

	f.Fuzz(func(t *testing.T, hs []byte) {
		_ = clientHelloSNI(hs)
		_ = clientHelloExtensionsOffset(hs)
	})
}

func FuzzParseShadowsocksURI(f *testing.F) {
	f.Add("ss://YWVzLTI1Ni1nY206c2VjcmV0@127.0.0.1:8388#test")
	f.Add("ss://aes-256-gcm:secret@example.com:8388")
	f.Add("ss://dummy:pass@127.0.0.1:8388")
	f.Add("socks5h://127.0.0.1:1080")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = parseShadowsocksURI(raw)
		_, _ = ParseUpstreamProxy(raw)
	})
}
