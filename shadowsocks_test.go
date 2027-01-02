package edgeway

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/core"
	sssocks "github.com/shadowsocks/go-shadowsocks2/socks"
)

func TestParseShadowsocksURI(t *testing.T) {
	sip002User := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:s3cr3t:pass"))
	// Standard Shadowsocks app export shape: SIP002 StdEncoding base64(chacha20-ietf-poly1305:hex)@ip:443#tag
	dummyHexPass := "0123456789abcdef0123456789abcdef01234567"
	sip002AppExport := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:" + dummyHexPass))
	// Padded base64 containing '=' and URL-escaped '%3D'
	sip002Padded := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:dummy-pad-1"))
	sip002Escaped := strings.ReplaceAll(sip002Padded, "=", "%3D")
	// Partial/broken '=' padding (1 '=' instead of 2) and line-wrapped base64
	sip002BrokenPad := strings.TrimRight(base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:z9q2")), "=") + "="
	legacyFull := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:my-pass@198.51.100.7:8388"))
	legacyEscaped := strings.ReplaceAll(base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:p1@198.51.100.8:8388")), "=", "%3D")
	// Unpadded StdEncoding payload whose last base64 character is legitimately '/'.
	legacyEndsSlash := base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:p1@198.51.100.9:443/?"))
	if !strings.HasSuffix(legacyEndsSlash, "/") {
		t.Fatalf("expected legacyEndsSlash to end with '/': %q", legacyEndsSlash)
	}

	cases := []struct {
		raw      string
		wantAddr string
		wantPass string
		wantStr  string
		secret   string // optional raw token that must never appear in String()
	}{
		{
			raw:      "ss://" + sip002User + "@ss.example.com:8388#hk-node",
			wantAddr: "ss.example.com:8388",
			wantPass: "s3cr3t:pass",
			wantStr:  "ss://aes-128-gcm@***.com:8388",
			secret:   sip002User,
		},
		{
			raw:      "ss://" + sip002AppExport + "@203.0.113.42:443#ss.example",
			wantAddr: "203.0.113.42:443",
			wantPass: dummyHexPass,
			wantStr:  "ss://chacha20-ietf-poly1305@***.42:443",
			secret:   sip002AppExport,
		},
		{
			raw:      "ss://" + sip002Escaped + "@203.0.113.43:443/#node%20one",
			wantAddr: "203.0.113.43:443",
			wantPass: "dummy-pad-1",
			wantStr:  "ss://aes-256-gcm@***.43:443",
			secret:   sip002Padded,
		},
		{
			raw:      "  SS://" + sip002BrokenPad[:8] + "\n" + sip002BrokenPad[8:] + "@203.0.113.44:8388/?plugin=none#wrapped  ",
			wantAddr: "203.0.113.44:8388",
			wantPass: "z9q2",
			wantStr:  "ss://aes-128-gcm@***.44:8388",
		},
		{
			raw:      "ss://chacha20-ietf-poly1305:plainpass@[2001:db8::1]:443?plugin=none#v6",
			wantAddr: "[2001:db8::1]:443",
			wantPass: "plainpass",
			wantStr:  "ss://chacha20-ietf-poly1305@[***:1]:443",
		},
		{
			raw:      "ss://" + legacyFull + "#legacy",
			wantAddr: "198.51.100.7:8388",
			wantPass: "my-pass",
			wantStr:  "ss://aes-256-gcm@***.7:8388",
			secret:   legacyFull,
		},
		{
			raw:      "ss://" + legacyEscaped + "/?plugin=none#legacy-escaped",
			wantAddr: "198.51.100.8:8388",
			wantPass: "p1",
			wantStr:  "ss://aes-128-gcm@***.8:8388",
		},
		{
			raw:      "ss://" + legacyEndsSlash + "#legacy-slash",
			wantAddr: "198.51.100.9:443",
			wantPass: "p1",
			wantStr:  "ss://aes-128-gcm@***.9:443",
		},
	}

	for _, tc := range cases {
		p, err := ParseUpstreamProxy(tc.raw)
		if err != nil {
			t.Fatalf("ParseUpstreamProxy(%q): %v", tc.raw, err)
		}
		if p.kind != proxyShadowsocks || p.ss == nil || p.ss.Cipher == nil {
			t.Fatalf("%q: kind=%v ss=%v", tc.raw, p.kind, p.ss)
		}
		if p.ss.Addr != tc.wantAddr || p.ss.Password != tc.wantPass {
			t.Fatalf("%q: got addr=%q pass=%q", tc.raw, p.ss.Addr, p.ss.Password)
		}
		if got := p.String(); got != tc.wantStr {
			t.Fatalf("%q: String() = %q, want %q", tc.raw, got, tc.wantStr)
		}
		if host, _, _ := net.SplitHostPort(tc.wantAddr); host != "" && strings.Contains(p.String(), host) {
			t.Fatalf("%q: String() leaked server host/IP %q: %q", tc.raw, host, p.String())
		}
		if strings.Contains(p.String(), tc.wantPass) {
			t.Fatalf("%q: String() leaked password: %q", tc.raw, p.String())
		}
		if tc.secret != "" && strings.Contains(p.String(), tc.secret) {
			t.Fatalf("%q: String() leaked base64 secret: %q", tc.raw, p.String())
		}
	}

	for _, bad := range []string{
		"ss://",
		"ss://   @127.0.0.1:8388",
		"ss://DUMMY:pass@127.0.0.1:8388",
		"ss://rc4-md5:pass@127.0.0.1:8388",
		"ss://chacha20-ietf-poly1305:@127.0.0.1:8388",
		"ss://chacha20-ietf-poly1305:pass@127.0.0.1",
		"ss://not-valid-base64!!!",
	} {
		if _, err := ParseUpstreamProxy(bad); err == nil {
			t.Errorf("ParseUpstreamProxy(%q) succeeded, want error", bad)
		}
	}
}

// TestHelperOfficialSSServer runs an official go-shadowsocks2 AEAD server in a
// separate OS process (go-shadowsocks2 uses a process-global salt replay filter,
// so client and server must run in separate processes just like in production).
func TestHelperOfficialSSServer(t *testing.T) {
	pass := os.Getenv("SS_HELPER_PASS")
	if pass == "" {
		return
	}
	method := os.Getenv("SS_HELPER_METHOD")
	if method == "" {
		method = "aes-128-gcm"
	}
	dialOverride := os.Getenv("SS_HELPER_DIAL")
	ciph, err := core.PickCipher(method, nil, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pick cipher: %v\n", err)
		os.Exit(2)
	}
	ln, err := core.Listen("tcp", "127.0.0.1:0", ciph)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(2)
	}
	defer ln.Close()

	var outMu sync.Mutex
	emit := func(line string) {
		outMu.Lock()
		fmt.Println(line)
		outMu.Unlock()
	}
	emit("ADDR " + ln.Addr().String())

	for {
		c, err := ln.Accept()
		if err != nil {
			os.Exit(0)
		}
		go func(sc net.Conn) {
			defer sc.Close()
			tgt, err := sssocks.ReadAddr(sc)
			if err != nil {
				return
			}
			dst := tgt.String()
			emit("TARGET " + dst)

			dialDst := dst
			if dialOverride != "" {
				dialDst = dialOverride
			}
			up, err := net.DialTimeout("tcp", dialDst, 3*time.Second)
			if err != nil {
				return
			}
			defer up.Close()

			done := make(chan struct{})
			go func() {
				_, _ = io.Copy(up, sc)
				if cw, ok := up.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				close(done)
			}()
			_, _ = io.Copy(sc, up)
			if cw, ok := sc.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			<-done
		}(c)
	}
}

// startOfficialShadowsocksServer spawns a separate-process official
// go-shadowsocks2 AEAD server on loopback using aes-128-gcm.
func startOfficialShadowsocksServer(t *testing.T, password, dialOverride string) (addr string, lastTarget func() string) {
	t.Helper()
	return startOfficialShadowsocksServerWithMethod(t, "aes-128-gcm", password, dialOverride)
}

// startOfficialShadowsocksServerWithMethod spawns a separate-process official
// go-shadowsocks2 AEAD server on loopback using the given cipher method.
func startOfficialShadowsocksServerWithMethod(t *testing.T, method, password, dialOverride string) (addr string, lastTarget func() string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperOfficialSSServer$")
	cmd.Env = append(os.Environ(),
		"SS_HELPER_METHOD="+method,
		"SS_HELPER_PASS="+password,
		"SS_HELPER_DIAL="+dialOverride,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	br := bufio.NewReader(stdout)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read helper ADDR: %v", err)
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "ADDR ") {
		t.Fatalf("unexpected helper line: %q", line)
	}
	addr = strings.TrimPrefix(line, "ADDR ")

	var mu sync.Mutex
	var target string
	targetCh := make(chan string, 16)
	go func() {
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "TARGET ") {
				dst := strings.TrimPrefix(l, "TARGET ")
				mu.Lock()
				target = dst
				mu.Unlock()
				select {
				case targetCh <- dst:
				default:
				}
			}
		}
	}()

	return addr, func() string {
		// Give the stdout reader goroutine a moment if a target just arrived.
		select {
		case <-targetCh:
		case <-time.After(10 * time.Millisecond):
		}
		mu.Lock()
		defer mu.Unlock()
		return target
	}
}

func TestShadowsocksAEADRoundTripAndLargeStream(t *testing.T) {
	for _, method := range []string{"chacha20-ietf-poly1305", "aes-128-gcm", "aes-256-gcm"} {
		t.Run(method, func(t *testing.T) {
			backend := startEchoServer(t)
			ssAddr, lastTarget := startOfficialShadowsocksServerWithMethod(t, method, "hunter2-secret", backend)

			userInfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":hunter2-secret"))
			p, err := ParseUpstreamProxy("ss://" + userInfo + "@" + ssAddr + "#test")
			if err != nil {
				t.Fatal(err)
			}

			// Verify domain, IPv4, and IPv6 target encodings + multi-chunk (>64KB) streaming.
			for _, target := range []string{"api.openai.com:443", "127.0.0.1:8080", "[2001:db8::42]:443"} {
				c, err := p.Dial("tcp", target, 3*time.Second)
				if err != nil {
					t.Fatalf("Dial(%s): %v", target, err)
				}
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))

				payload := make([]byte, 70*1024)
				if _, err := io.ReadFull(rand.Reader, payload); err != nil {
					t.Fatal(err)
				}
				errCh := make(chan error, 1)
				go func() {
					_, err := c.Write(payload)
					errCh <- err
				}()
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(c, got); err != nil {
					t.Fatalf("ReadFull(%s): %v", target, err)
				}
				if err := <-errCh; err != nil {
					t.Fatalf("Write(%s): %v", target, err)
				}
				if !bytes.Equal(got, payload) {
					t.Fatalf("echo mismatch for %s", target)
				}
				_ = c.Close()
				if gotTarget := lastTarget(); gotTarget != target {
					t.Fatalf("server decoded target = %q, want %q", gotTarget, target)
				}
			}

			// Wrong password must fail to receive any valid response.
			badProxy, err := ParseUpstreamProxy("ss://" + method + ":wrong-password@" + ssAddr)
			if err != nil {
				t.Fatal(err)
			}
			badConn, err := badProxy.Dial("tcp", "example.com:443", 2*time.Second)
			if err == nil {
				defer badConn.Close()
				_ = badConn.SetDeadline(time.Now().Add(500 * time.Millisecond))
				_, _ = badConn.Write([]byte("hello"))
				buf := make([]byte, 16)
				if n, rerr := badConn.Read(buf); rerr == nil && n > 0 {
					t.Fatalf("wrong password unexpectedly received %d bytes", n)
				}
			}
		})
	}
}

func TestPolicyWorkForcedFallbackViaShadowsocksVsPolicyNone(t *testing.T) {
	directBackend := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "via-direct-break")
	}))
	defer directBackend.Close()
	directHost, directPort, err := net.SplitHostPort(strings.TrimPrefix(directBackend.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}

	ssBackend := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "via-shadowsocks")
	}))
	defer ssBackend.Close()
	ssBackendAddr := strings.TrimPrefix(ssBackend.URL, "https://")
	ssAddr, lastTarget := startOfficialShadowsocksServer(t, "ss-work-pass", ssBackendAddr)
	ssURI := "ss://aes-128-gcm:ss-work-pass@" + ssAddr

	const workHost = "api.openai.com"
	rc, err := OpenResolverCache(CacheConfig{
		CacheFile: filepath.Join(t.TempDir(), "ipcache.json"),
		TTL:       10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rc.Cache().SetResolved(workHost, []string{directHost}, now)
	rc.Cache().Mark(workHost, directHost, IPReachable, 5*time.Millisecond, "", now)

	doTLSRequest := func(t *testing.T, proxyAddr string) string {
		t.Helper()
		c := dialProxy(t, proxyAddr)
		defer c.Close()
		fmt.Fprintf(c, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\n\r\n", workHost, directPort, workHost, directPort)
		br := bufio.NewReader(c)
		if st := readConnectReply(t, br); !strings.Contains(st, "200") {
			t.Fatalf("CONNECT status = %q", st)
		}
		tc := tls.Client(c, &tls.Config{ServerName: workHost, InsecureSkipVerify: true})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("TLS handshake: %v", err)
		}
		fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", workHost)
		resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}

	// PolicyWork: api.openai.com is a forced-fallback domain -> must go straight
	// to Shadowsocks even though a reachable direct IP is cached!
	workProxy := startRelayServer(t, SOCKSConfig{
		PolicyMode:    PolicyWork,
		UpstreamProxy: ssURI,
		Resolver:      rc,
		CacheTTL:      10 * time.Minute,
		DialTimeout:   2 * time.Second,
		HelloTimeout:  2 * time.Second,
	})
	if got := doTLSRequest(t, workProxy); got != "via-shadowsocks" {
		t.Fatalf("PolicyWork body = %q, want via-shadowsocks", got)
	}
	if got := lastTarget(); got != net.JoinHostPort(workHost, directPort) {
		t.Fatalf("PolicyWork shadowsocks target = %q, want %s", got, net.JoinHostPort(workHost, directPort))
	}

	// PolicyNone: no forced-fallback domains -> uses cached direct IP via Tier 2
	// break (never hits Shadowsocks when direct break succeeds).
	ssAddr2, lastTarget2 := startOfficialShadowsocksServer(t, "ss-work-pass", ssBackendAddr)
	noneProxy := startRelayServer(t, SOCKSConfig{
		PolicyMode:    PolicyNone,
		UpstreamProxy: "ss://aes-128-gcm:ss-work-pass@" + ssAddr2,
		Resolver:      rc,
		CacheTTL:      10 * time.Minute,
		DialTimeout:   2 * time.Second,
		HelloTimeout:  2 * time.Second,
	})
	if got := doTLSRequest(t, noneProxy); got != "via-direct-break" {
		t.Fatalf("PolicyNone body = %q, want via-direct-break", got)
	}
	if got := lastTarget2(); got != "" {
		t.Fatalf("PolicyNone unexpectedly used Shadowsocks for %q", got)
	}
}
