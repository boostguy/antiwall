package edgeway

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/core"
	sssocks "github.com/shadowsocks/go-shadowsocks2/socks"
)

// shadowsocksConfig holds a parsed Shadowsocks AEAD client configuration backed
// by the official github.com/shadowsocks/go-shadowsocks2/core implementation.
type shadowsocksConfig struct {
	Addr     string
	Method   string
	Password string
	Cipher   core.Cipher
}

// parseShadowsocksURI parses a Shadowsocks URI (SIP002 or legacy base64):
//
//	ss://BASE64(method:password)@host:port[?plugin=...][#tag]
//	ss://method:password@host:port[#tag]
//	ss://BASE64(method:password@host:port)[#tag]
//
// Supports official Shadowsocks AEAD ciphers (aes-128-gcm, aes-256-gcm,
// chacha20-ietf-poly1305) and rejects unencrypted DUMMY.
func parseShadowsocksURI(raw string) (*shadowsocksConfig, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), "ss://") {
		return nil, fmt.Errorf("shadowsocks URI must start with ss://")
	}
	body := raw[5:]
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	if i := strings.IndexByte(body, '?'); i >= 0 {
		body = body[:i]
	}
	if body == "" {
		return nil, fmt.Errorf("shadowsocks URI: empty body")
	}

	var userInfo, hostPort string
	if at := strings.LastIndexByte(body, '@'); at >= 0 {
		// SIP002: userinfo@host:port (userinfo may be base64 or plain method:password).
		rawUser := body[:at]
		hostPort = strings.TrimSuffix(body[at+1:], "/")
		if unesc, err := url.PathUnescape(rawUser); err == nil {
			rawUser = unesc
		}
		if strings.Contains(rawUser, ":") {
			userInfo = rawUser
		} else {
			dec, err := decodeBase64Flexible(rawUser)
			if err != nil {
				return nil, fmt.Errorf("shadowsocks URI: invalid base64 userinfo: %w", err)
			}
			userInfo = string(dec)
		}
	} else {
		// Legacy: ss://BASE64(method:password@host:port)
		rawPayload := body
		if unesc, err := url.PathUnescape(rawPayload); err == nil {
			rawPayload = unesc
		}
		// Decode before trimming any trailing '/' because unpadded standard base64
		// can legitimately end with '/'; only strip a trailing path slash on retry.
		dec, err := decodeBase64Flexible(rawPayload)
		if err != nil && strings.HasSuffix(rawPayload, "/") {
			dec, err = decodeBase64Flexible(strings.TrimSuffix(rawPayload, "/"))
		}
		if err != nil {
			return nil, fmt.Errorf("shadowsocks URI: invalid base64 payload: %w", err)
		}
		full := string(dec)
		at := strings.LastIndexByte(full, '@')
		if at < 0 {
			return nil, fmt.Errorf("shadowsocks URI: decoded payload missing '@'")
		}
		userInfo = full[:at]
		hostPort = full[at+1:]
		if i := strings.IndexByte(hostPort, '#'); i >= 0 {
			hostPort = hostPort[:i]
		}
		if i := strings.IndexByte(hostPort, '?'); i >= 0 {
			hostPort = hostPort[:i]
		}
		hostPort = strings.TrimSuffix(hostPort, "/")
	}

	method, password, ok := strings.Cut(userInfo, ":")
	method = strings.TrimSpace(method)
	if !ok || method == "" || password == "" {
		return nil, fmt.Errorf("shadowsocks URI: missing method or password")
	}
	if strings.EqualFold(method, "dummy") {
		return nil, fmt.Errorf("shadowsocks URI: unencrypted cipher %q is not allowed", method)
	}

	ciph, err := core.PickCipher(method, nil, password)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks URI: cipher %q: %w", method, err)
	}

	host, portStr, err := net.SplitHostPort(strings.TrimSpace(hostPort))
	if err != nil || host == "" {
		return nil, fmt.Errorf("shadowsocks URI: invalid server address %q", hostPort)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("shadowsocks URI: invalid server port %q", portStr)
	}

	return &shadowsocksConfig{
		Addr:     net.JoinHostPort(host, strconv.Itoa(port)),
		Method:   strings.ToLower(method),
		Password: password,
		Cipher:   ciph,
	}, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	// Strip ASCII whitespace/line wraps that clipboard or QR exports may insert.
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, s)
	if compact == "" {
		return nil, errors.New("empty base64")
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(compact); err == nil {
			return b, nil
		}
	}
	// Tolerate truncated/extra trailing '=' padding from non-strict exporters.
	if unpadded := strings.TrimRight(compact, "="); unpadded != compact && unpadded != "" {
		for _, enc := range []*base64.Encoding{
			base64.RawStdEncoding,
			base64.RawURLEncoding,
		} {
			if b, err := enc.DecodeString(unpadded); err == nil {
				return b, nil
			}
		}
	}
	return nil, errors.New("malformed base64")
}

const ssReadBufSize = 128 * 1024

// ssReadBufferedConn wraps a raw TCP connection with a large read buffer so
// go-shadowsocks2's two small io.ReadFull calls per 16KB AEAD chunk (length +
// payload) coalesce into large kernel reads instead of 128 syscalls per MB.
// Writes bypass the buffer and flush immediately to the socket.
type ssReadBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *ssReadBufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *ssReadBufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func redactDialError(err error, cfgAddr string) error {
	if err == nil {
		return nil
	}
	masked := redactProxyAddr(cfgAddr)
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Err != nil {
		return &net.OpError{
			Op:   opErr.Op,
			Net:  opErr.Net,
			Addr: maskedAddr(masked),
			Err:  errors.New(strings.ReplaceAll(opErr.Err.Error(), cfgAddr, masked)),
		}
	}
	return errors.New(strings.ReplaceAll(err.Error(), cfgAddr, masked))
}

type maskedAddr string

func (m maskedAddr) Network() string { return "tcp" }
func (m maskedAddr) String() string  { return string(m) }

// dial establishes a Shadowsocks AEAD tunnel to targetAddr via go-shadowsocks2.
func (cfg *shadowsocksConfig) dial(targetAddr string, timeout time.Duration) (net.Conn, error) {
	tgt := sssocks.ParseAddr(targetAddr)
	if tgt == nil {
		return nil, fmt.Errorf("shadowsocks: invalid target address %q", targetAddr)
	}
	d := net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	raw, err := d.Dial("tcp", cfg.Addr)
	if err != nil {
		return nil, redactDialError(err, cfg.Addr)
	}
	setTCPNoDelay(raw)
	buffered := &ssReadBufferedConn{
		Conn: raw,
		r:    bufio.NewReaderSize(raw, ssReadBufSize),
	}
	sc := cfg.Cipher.StreamConn(buffered)
	_ = sc.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := sc.Write(tgt); err != nil {
		_ = sc.Close()
		return nil, fmt.Errorf("shadowsocks handshake: %w", err)
	}
	_ = sc.SetWriteDeadline(time.Time{})
	return sc, nil
}
