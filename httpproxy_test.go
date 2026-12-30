package edgeway

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startRelayServer(t *testing.T, cfg SOCKSConfig) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Quiet = true
	s := NewSOCKSServer(cfg)
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Close() })
	return ln.Addr().String()
}

func dialProxy(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

func readConnectReply(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if _, err := br.ReadString('\n'); err != nil { // blank line ending headers
		t.Fatal(err)
	}
	return status
}

func TestHTTPProxyForwardsPlainHTTP(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/hello" {
			t.Errorf("backend path = %q, want /hello", r.URL.Path)
		}
		if got := r.Header.Get("Proxy-Authorization"); got != "" {
			t.Errorf("proxy header leaked to origin: %q", got)
		}
		_, _ = io.WriteString(rw, "hello via http proxy")
	}))
	defer backend.Close()

	proxyAddr := startRelayServer(t, SOCKSConfig{})
	c := dialProxy(t, proxyAddr)
	defer c.Close()

	host := strings.TrimPrefix(backend.URL, "http://")
	fmt.Fprintf(c, "GET %s/hello HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nConnection: close\r\n\r\n", backend.URL, host)

	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := string(body); got != "hello via http proxy" {
		t.Fatalf("body = %q", got)
	}
	if !resp.Close {
		t.Error("response should close the proxy connection")
	}
}

func TestHTTPProxyConnectTunnel(t *testing.T) {
	echoAddr := startEchoServer(t)
	proxyAddr := startRelayServer(t, SOCKSConfig{})
	c := dialProxy(t, proxyAddr)
	defer c.Close()

	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)
	br := bufio.NewReader(c)
	status := readConnectReply(t, br)
	if !strings.Contains(status, "200") {
		t.Fatalf("status line = %q", status)
	}

	msg := []byte("ping-through-http-connect")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

func TestHTTPProxyConnectTLS(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "tls ok")
	}))
	defer backend.Close()

	proxyAddr := startRelayServer(t, SOCKSConfig{})
	c := dialProxy(t, proxyAddr)
	defer c.Close()

	target := strings.TrimPrefix(backend.URL, "https://")
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	status := readConnectReply(t, br)
	if !strings.Contains(status, "200") {
		t.Fatalf("status line = %q", status)
	}

	tc := tls.Client(c, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("tunneled TLS handshake: %v", err)
	}
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "tls ok" {
		t.Fatalf("body = %q", body)
	}
}

func TestHTTPProxyRejectsHTTPSAbsoluteForm(t *testing.T) {
	proxyAddr := startRelayServer(t, SOCKSConfig{})
	c := dialProxy(t, proxyAddr)
	defer c.Close()

	fmt.Fprintf(c, "GET https://x.com/ HTTP/1.1\r\nHost: x.com\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestHTTPProxyConnectBadGateway(t *testing.T) {
	// Grab a port that is closed again, so CONNECT has nowhere to go.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	proxyAddr := startRelayServer(t, SOCKSConfig{})
	c := dialProxy(t, proxyAddr)
	defer c.Close()

	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", deadAddr, deadAddr)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
}

func TestRelayPortSpeaksSOCKS5Too(t *testing.T) {
	echoAddr := startEchoServer(t)
	proxyAddr := startRelayServer(t, SOCKSConfig{})

	p, err := ParseUpstreamProxy("socks5://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoThrough(t, p, echoAddr)
}

func TestThreeTierBypassFallbackAndStats(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "ok-from-backend")
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "https://")
	upstreamAddr, lastTarget := startSOCKS5Proxy(t, "", "", backendAddr)

	st, err := OpenStats(filepath.Join(t.TempDir(), "stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	prev := CurrentStats()
	SetStats(st)
	t.Cleanup(func() { SetStats(prev) })

	proxyAddr := startRelayServer(t, SOCKSConfig{
		UpstreamProxy: "socks5://" + upstreamAddr,
		FocusDomains:  []string{"blocked.example"},
		DialTimeout:   500 * time.Millisecond,
		HelloTimeout:  time.Second,
	})

	// 1. Localhost HTTP CONNECT -> Tier 1 (bypass), must NOT touch upstream.
	c1 := dialProxy(t, proxyAddr)
	defer c1.Close()
	fmt.Fprintf(c1, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", backendAddr, backendAddr)
	br1 := bufio.NewReader(c1)
	if stLine := readConnectReply(t, br1); !strings.Contains(stLine, "200") {
		t.Fatalf("bypass CONNECT = %q", stLine)
	}
	tc1 := tls.Client(c1, &tls.Config{ServerName: "127.0.0.1", InsecureSkipVerify: true})
	if err := tc1.Handshake(); err != nil {
		t.Fatalf("bypass TLS handshake: %v", err)
	}
	fmt.Fprintf(tc1, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", backendAddr)
	resp1, err := http.ReadResponse(bufio.NewReader(tc1), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	_ = tc1.Close()
	_ = c1.Close()
	if got := lastTarget(); got != "" {
		t.Fatalf("bypass used upstream for %q", got)
	}

	// 2. Focus domain on port 443 with no reachable direct IPs -> Tier 2 fails -> Tier 3 (fallback).
	c2 := dialProxy(t, proxyAddr)
	defer c2.Close()
	fmt.Fprintf(c2, "CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n")
	br2 := bufio.NewReader(c2)
	if stLine := readConnectReply(t, br2); !strings.Contains(stLine, "200") {
		t.Fatalf("fallback CONNECT = %q", stLine)
	}
	tc2 := tls.Client(c2, &tls.Config{ServerName: "blocked.example", InsecureSkipVerify: true})
	if err := tc2.Handshake(); err != nil {
		t.Fatalf("fallback TLS handshake: %v", err)
	}
	fmt.Fprintf(tc2, "GET / HTTP/1.1\r\nHost: blocked.example\r\nConnection: close\r\n\r\n")
	resp2, err := http.ReadResponse(bufio.NewReader(tc2), nil)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	_ = tc2.Close()
	_ = c2.Close()
	if string(body2) != "ok-from-backend" {
		t.Fatalf("fallback body = %q, want ok-from-backend", body2)
	}
	if got := lastTarget(); got != "blocked.example:443" {
		t.Fatalf("fallback upstream target = %q, want blocked.example:443", got)
	}

	// Give relay goroutines a moment to flush RecordTraffic.
	time.Sleep(30 * time.Millisecond)
	snap := st.Snapshot()
	byMode := map[ConnectMode]ModeGroupSnapshot{}
	for _, g := range snap.Groups {
		byMode[g.Mode] = g
	}
	if byMode[ModeBypass].Summary.VisitOK != 1 {
		t.Fatalf("bypass VisitOK = %d, want 1", byMode[ModeBypass].Summary.VisitOK)
	}
	if byMode[ModeFallback].Summary.VisitOK != 1 || byMode[ModeFallback].Summary.ReqBytes == 0 || byMode[ModeFallback].Summary.RespBytes == 0 {
		t.Fatalf("fallback summary = %+v", byMode[ModeFallback].Summary)
	}
}
