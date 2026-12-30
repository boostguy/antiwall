package edgeway

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseUpstreamProxy(t *testing.T) {
	p, err := ParseUpstreamProxy("")
	if err != nil || p != nil {
		t.Fatalf("empty: p=%v err=%v", p, err)
	}

	cases := []struct {
		raw    string
		want   string
		secure bool
		user   string
		pass   string
		socks  bool
	}{
		{"127.0.0.1:3128", "http://127.0.0.1:3128", false, "", "", false},
		{"http://u:p@proxy.test:8080", "http://proxy.test:8080", false, "u", "p", false},
		{"https://proxy.test", "https://proxy.test:8080", true, "", "", false},
		{"socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080", false, "", "", true},
		{"socks5h://user:secret@proxy.test", "socks5://proxy.test:1080", false, "user", "secret", true},
	}
	for _, tc := range cases {
		p, err := ParseUpstreamProxy(tc.raw)
		if err != nil {
			t.Fatalf("%q: %v", tc.raw, err)
		}
		if got := p.String(); got != tc.want {
			t.Errorf("%q: String() = %q, want %q", tc.raw, got, tc.want)
		}
		if p.secure != tc.secure || p.user != tc.user || p.pass != tc.pass {
			t.Errorf("%q: parsed %+v", tc.raw, p)
		}
		if (p.kind == proxySOCKS5) != tc.socks {
			t.Errorf("%q: kind = %v", tc.raw, p.kind)
		}
	}

	for _, raw := range []string{"ftp://proxy:21", "http://", "socks5://"} {
		if _, err := ParseUpstreamProxy(raw); err == nil {
			t.Errorf("%q: expected error", raw)
		}
	}
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startHTTPProxy(t *testing.T, wantAuth, dialTarget string) (string, func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	lastTarget := ""
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				tr := textproto.NewReader(br)
				line, err := tr.ReadLine()
				if err != nil {
					return
				}
				fields := strings.Fields(line)
				if len(fields) < 2 || fields[0] != "CONNECT" {
					fmt.Fprint(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
					return
				}
				mu.Lock()
				lastTarget = fields[1]
				mu.Unlock()
				auth := ""
				for {
					h, err := tr.ReadLine()
					if err != nil {
						return
					}
					if h == "" {
						break
					}
					if strings.HasPrefix(strings.ToLower(h), "proxy-authorization:") {
						auth = strings.TrimSpace(h[len("proxy-authorization:"):])
					}
				}
				if wantAuth != "" && auth != "Basic "+wantAuth {
					fmt.Fprint(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				up, err := net.DialTimeout("tcp", dialTarget, 3*time.Second)
				if err != nil {
					fmt.Fprint(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				if _, err := fmt.Fprint(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String(), func() string {
		mu.Lock()
		defer mu.Unlock()
		return lastTarget
	}
}

func echoThrough(t *testing.T, p *UpstreamProxy, backend string) {
	t.Helper()
	c, err := p.Dial("tcp", backend, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	msg := []byte("ping-through-proxy")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

func TestUpstreamProxyHTTPConnect(t *testing.T) {
	backend := startEchoServer(t)
	proxyAddr, lastTarget := startHTTPProxy(t, "", backend)

	p, err := ParseUpstreamProxy("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoThrough(t, p, backend)
	if got := lastTarget(); got != backend {
		t.Fatalf("proxy CONNECT target = %q, want %q", got, backend)
	}
}

func TestUpstreamProxyHTTPConnectAuth(t *testing.T) {
	backend := startEchoServer(t)
	want := base64.StdEncoding.EncodeToString([]byte("user:pass"))
	proxyAddr, _ := startHTTPProxy(t, want, backend)

	p, err := ParseUpstreamProxy("http://user:pass@" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoThrough(t, p, backend)

	bad, err := ParseUpstreamProxy("http://user:wrong@" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Dial("tcp", backend, 3*time.Second); err == nil {
		t.Fatal("expected auth failure")
	}
}

func startSOCKS5Proxy(t *testing.T, user, pass, dialOverride string) (string, func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	lastTarget := ""
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))

				// Greeting.
				head := make([]byte, 2)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				methods := make([]byte, int(head[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if user != "" || pass != "" {
					if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
						return
					}
					// RFC 1929.
					ah := make([]byte, 2)
					if _, err := io.ReadFull(c, ah); err != nil {
						return
					}
					u := make([]byte, int(ah[1]))
					if _, err := io.ReadFull(c, u); err != nil {
						return
					}
					var pl [1]byte
					if _, err := io.ReadFull(c, pl[:]); err != nil {
						return
					}
					pw := make([]byte, int(pl[0]))
					if _, err := io.ReadFull(c, pw); err != nil {
						return
					}
					if string(u) != user || string(pw) != pass {
						_, _ = c.Write([]byte{0x01, 0x01})
						return
					}
					if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
						return
					}
				} else {
					if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
						return
					}
				}

				// CONNECT request.
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					b := make([]byte, 4)
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					host = net.IP(b).String()
				case 0x04:
					b := make([]byte, 16)
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					host = net.IP(b).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					b := make([]byte, int(l[0]))
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					host = string(b)
				default:
					return
				}
				var pbuf [2]byte
				if _, err := io.ReadFull(c, pbuf[:]); err != nil {
					return
				}
				target := net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(pbuf[:])))
				mu.Lock()
				lastTarget = target
				mu.Unlock()

				dst := dialOverride
				if dst == "" {
					dst = target
				}
				up, err := net.DialTimeout("tcp", dst, 3*time.Second)
				if err != nil {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				_ = c.SetDeadline(time.Time{})
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String(), func() string {
		mu.Lock()
		defer mu.Unlock()
		return lastTarget
	}
}

func TestUpstreamProxySOCKS5(t *testing.T) {
	backend := startEchoServer(t)
	proxyAddr, lastTarget := startSOCKS5Proxy(t, "", "", backend)

	p, err := ParseUpstreamProxy("socks5://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoThrough(t, p, backend)
	if got := lastTarget(); got != backend {
		t.Fatalf("SOCKS5 target = %q, want %q", got, backend)
	}
}

func TestUpstreamProxySOCKS5Auth(t *testing.T) {
	backend := startEchoServer(t)
	proxyAddr, _ := startSOCKS5Proxy(t, "user", "pass", backend)

	p, err := ParseUpstreamProxy("socks5://user:pass@" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoThrough(t, p, backend)

	bad, err := ParseUpstreamProxy("socks5://user:wrong@" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Dial("tcp", backend, 3*time.Second); err == nil {
		t.Fatal("expected auth failure")
	}
}

func TestDialTargetUsesUpstream(t *testing.T) {
	backend := startEchoServer(t)
	proxyAddr, lastTarget := startHTTPProxy(t, "", backend)

	s := NewSOCKSServer(SOCKSConfig{UpstreamProxy: "http://" + proxyAddr, Quiet: true})
	c, mode, _, _, _, err := s.dialThreeTier("blocked.example", 443, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if mode != ModeFallback {
		t.Fatalf("mode = %q, want %q", mode, ModeFallback)
	}
	if got := lastTarget(); got != "blocked.example:443" {
		t.Fatalf("CONNECT target = %q, want blocked.example:443", got)
	}
}

func TestSOCKSServerRejectsBadUpstream(t *testing.T) {
	s := NewSOCKSServer(SOCKSConfig{UpstreamProxy: "ftp://nope"})
	if err := s.ListenAndServe(); err == nil {
		t.Fatal("expected parse error from ListenAndServe")
	}
}
