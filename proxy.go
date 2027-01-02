package edgeway

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// UpstreamProxy is an external egress proxy (Shadowsocks, SOCKS5, or HTTP/HTTPS
// CONNECT) used by Tier-3 fallback (ModeFallback) — either for domains in the
// "forced-fallback" group or when direct Tier-2 evasion (ModeBreak) fails.
// Through an upstream proxy, the censored link only carries the proxy protocol
// while the target SNI is emitted from the upstream's uncensored egress.
type UpstreamProxy struct {
	// Raw is the value the user supplied (without credentials in String).
	Raw string

	kind proxyKind
	addr string
	user string
	pass string

	secure bool // HTTP CONNECT inside TLS (https:// proxy)
	ss     *shadowsocksConfig
}

type proxyKind int

const (
	proxyHTTPConnect proxyKind = iota
	proxySOCKS5
	proxyShadowsocks
)

// ParseUpstreamProxy parses an upstream proxy specification. Accepted forms:
//
//	ss://...                          Shadowsocks AEAD (e.g. aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305)
//	http://[user:pass@]host[:port]    HTTP CONNECT (default port 8080)
//	https://[user:pass@]host[:port]   HTTP CONNECT over TLS
//	socks5://[user:pass@]host[:port]  SOCKS5 (default port 1080)
//	socks5h://[user:pass@]host[:port] alias for socks5
//	host:port                         HTTP CONNECT
//
// An empty string means "no proxy" and returns (nil, nil).
func ParseUpstreamProxy(raw string) (*UpstreamProxy, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.HasPrefix(strings.ToLower(raw), "ss://") {
		cfg, err := parseShadowsocksURI(raw)
		if err != nil {
			return nil, err
		}
		return &UpstreamProxy{
			Raw:  raw,
			kind: proxyShadowsocks,
			addr: cfg.Addr,
			ss:   cfg,
		}, nil
	}
	spec := raw
	if !strings.Contains(spec, "://") {
		spec = "http://" + spec
	}
	u, err := url.Parse(spec)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy %q: %w", raw, err)
	}

	p := &UpstreamProxy{Raw: raw}
	switch strings.ToLower(u.Scheme) {
	case "http":
		p.kind = proxyHTTPConnect
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), "8080")
		}
	case "https":
		p.kind = proxyHTTPConnect
		p.secure = true
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), "8080")
		}
	case "socks5", "socks5h":
		p.kind = proxySOCKS5
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), "1080")
		}
	default:
		return nil, fmt.Errorf("upstream proxy %q: unsupported scheme %q (use ss, http, https, socks5 or socks5h)", raw, u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("upstream proxy %q: missing host", raw)
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("upstream proxy %q: unexpected path %q", raw, u.Path)
	}
	p.addr = u.Host
	if u.User != nil {
		p.user = u.User.Username()
		p.pass, _ = u.User.Password()
	}
	return p, nil
}

func redactProxyAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = strings.Trim(addr, "[]")
		port = ""
	}
	masked := "***"
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		if i := strings.LastIndex(host, ":"); i >= 0 && i+1 < len(host) {
			masked = "[***:" + host[i+1:] + "]"
		} else {
			masked = "[***]"
		}
	} else if i := strings.LastIndex(host, "."); i >= 0 && i+1 < len(host) {
		masked = "***." + host[i+1:]
	}
	if port == "" {
		return masked
	}
	return masked + ":" + port
}

// String returns a credential- and host-redacted description for Shadowsocks
// (e.g. ss://aes-256-gcm@***.42:443) suitable for the web UI and logs.
func (p *UpstreamProxy) String() string {
	if p == nil {
		return "direct"
	}
	if p.kind == proxyShadowsocks && p.ss != nil {
		return "ss://" + p.ss.Method + "@" + redactProxyAddr(p.addr)
	}
	kind := "http"
	if p.kind == proxySOCKS5 {
		kind = "socks5"
	}
	if p.secure {
		kind = "https"
	}
	return kind + "://" + p.addr
}

// Dial connects to addr through the proxy. addr must be a "host:port" pair.
func (p *UpstreamProxy) Dial(network, addr string, timeout time.Duration) (net.Conn, error) {
	if p == nil {
		d := net.Dialer{Timeout: timeout}
		return d.Dial(network, addr)
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("upstream proxy: unsupported network %q", network)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if p.secure {
		return p.dialHTTPSTunnel(addr, timeout)
	}
	switch p.kind {
	case proxyShadowsocks:
		return p.ss.dial(addr, timeout)
	case proxySOCKS5:
		return p.dialSOCKS5(addr, timeout)
	default:
		return p.dialHTTPConnect(addr, timeout)
	}
}

func (p *UpstreamProxy) dialProxy(timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	c, err := d.Dial("tcp", p.addr)
	if err == nil {
		setTCPNoDelay(c)
	}
	return c, err
}

// dialHTTPSTunnel establishes the proxy connection over TLS and then performs
// an HTTP CONNECT inside it.
func (p *UpstreamProxy) dialHTTPSTunnel(addr string, timeout time.Duration) (net.Conn, error) {
	raw, err := p.dialProxy(timeout)
	if err != nil {
		return nil, err
	}
	host, _, _ := net.SplitHostPort(p.addr)
	tc := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := tc.SetDeadline(time.Now().Add(timeout)); err != nil {
		raw.Close()
		return nil, err
	}
	if err := tc.Handshake(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("upstream proxy tls: %w", err)
	}
	conn, err := p.httpConnect(tc, addr, timeout)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

func (p *UpstreamProxy) dialHTTPConnect(addr string, timeout time.Duration) (net.Conn, error) {
	c, err := p.dialProxy(timeout)
	if err != nil {
		return nil, err
	}
	conn, err := p.httpConnect(c, addr, timeout)
	if err != nil {
		c.Close()
		return nil, err
	}
	return conn, nil
}

// httpConnect sends a CONNECT request on c and returns a connection that also
// serves bytes the proxy may have buffered after its response headers.
func (p *UpstreamProxy) httpConnect(c net.Conn, addr string, timeout time.Duration) (net.Conn, error) {
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer c.SetDeadline(time.Time{})

	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
	if p.user != "" || p.pass != "" {
		auth := base64.StdEncoding.EncodeToString([]byte(p.user + ":" + p.pass))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", auth)
	}
	req.WriteString("Proxy-Connection: keep-alive\r\n\r\n")
	if _, err := io.WriteString(c, req.String()); err != nil {
		return nil, fmt.Errorf("upstream proxy CONNECT: %w", err)
	}

	br := bufio.NewReader(c)
	tr := textproto.NewReader(br)
	status, err := tr.ReadLine()
	if err != nil {
		return nil, fmt.Errorf("upstream proxy CONNECT: %w", err)
	}
	code, err := parseHTTPStatus(status)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy CONNECT: %w", err)
	}
	for {
		line, err := tr.ReadLine()
		if err != nil {
			return nil, fmt.Errorf("upstream proxy CONNECT: %w", err)
		}
		if line == "" {
			break
		}
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("upstream proxy CONNECT %s: %s", addr, strings.TrimSpace(status))
	}
	if br.Buffered() == 0 {
		return c, nil
	}
	return &bufferedConn{Conn: c, r: br}, nil
}

func parseHTTPStatus(line string) (int, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return 0, fmt.Errorf("malformed status line %q", line)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, fmt.Errorf("malformed status line %q", line)
	}
	return code, nil
}

func (p *UpstreamProxy) dialSOCKS5(addr string, timeout time.Duration) (net.Conn, error) {
	c, err := p.dialProxy(timeout)
	if err != nil {
		return nil, err
	}
	conn, err := p.socks5Connect(c, addr, timeout)
	if err != nil {
		c.Close()
		return nil, err
	}
	return conn, nil
}

func (p *UpstreamProxy) socks5Connect(c net.Conn, addr string, timeout time.Duration) (net.Conn, error) {
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer c.SetDeadline(time.Time{})

	// Greeting: no-auth, plus username/password when credentials are set.
	methods := []byte{0x00}
	if p.user != "" || p.pass != "" {
		methods = append(methods, 0x02)
	}
	if _, err := c.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return nil, fmt.Errorf("upstream proxy SOCKS5 greeting: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return nil, fmt.Errorf("upstream proxy SOCKS5 greeting: %w", err)
	}
	if resp[0] != 0x05 {
		return nil, fmt.Errorf("upstream proxy SOCKS5: unexpected version %d", resp[0])
	}
	switch resp[1] {
	case 0x00:
		// no auth
	case 0x02:
		if err := p.socks5Auth(c); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("upstream proxy SOCKS5: no acceptable auth method")
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy SOCKS5: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("upstream proxy SOCKS5: bad port %q", portStr)
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("upstream proxy SOCKS5: hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], uint16(port))
	req = append(req, pbuf[:]...)
	if _, err := c.Write(req); err != nil {
		return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT: %w", err)
	}

	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT: %w", err)
	}
	if resp[0] != 0x05 {
		return nil, fmt.Errorf("upstream proxy SOCKS5: unexpected version %d", resp[0])
	}
	if resp[1] != 0x00 {
		return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT %s: %s", addr, socks5ReplyText(resp[1]))
	}
	// Reply: VER REP RSV ATYP BND.ADDR BND.PORT.
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT: %w", err)
	}
	if head[0] != 0x00 {
		return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT: bad reserved byte %d", head[0])
	}
	switch head[1] {
	case 0x01:
		if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
			return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT: %w", err)
		}
	case 0x04:
		if _, err := io.ReadFull(c, make([]byte, 16)); err != nil {
			return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT: %w", err)
		}
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT: %w", err)
		}
		if _, err := io.ReadFull(c, make([]byte, int(l[0]))); err != nil {
			return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT: %w", err)
		}
	default:
		return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT: unsupported address type %d", head[1])
	}
	if _, err := io.ReadFull(c, pbuf[:]); err != nil {
		return nil, fmt.Errorf("upstream proxy SOCKS5 CONNECT: %w", err)
	}
	return c, nil
}

func (p *UpstreamProxy) socks5Auth(c net.Conn) error {
	if len(p.user) > 255 || len(p.pass) > 255 {
		return fmt.Errorf("upstream proxy SOCKS5: username/password too long")
	}
	buf := []byte{0x01, byte(len(p.user))}
	buf = append(buf, p.user...)
	buf = append(buf, byte(len(p.pass)))
	buf = append(buf, p.pass...)
	if _, err := c.Write(buf); err != nil {
		return fmt.Errorf("upstream proxy SOCKS5 auth: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return fmt.Errorf("upstream proxy SOCKS5 auth: %w", err)
	}
	if resp[0] != 0x01 || resp[1] != 0x00 {
		return fmt.Errorf("upstream proxy SOCKS5 auth: rejected")
	}
	return nil
}

func socks5ReplyText(code byte) string {
	switch code {
	case 0x01:
		return "general failure"
	case 0x02:
		return "connection not allowed"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return fmt.Sprintf("reply %d", code)
	}
}

// bufferedConn serves reads from a bufio.Reader first, so bytes the proxy sent
// after its CONNECT response are not lost. Writes and deadlines pass through.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.r != nil {
		if c.r.Buffered() > 0 {
			return c.r.Read(p)
		}
		c.r = nil
	}
	return c.Conn.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
