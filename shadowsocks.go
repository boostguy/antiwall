package aaw

import (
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
	body = strings.TrimSuffix(body, "/")
	if body == "" {
		return nil, fmt.Errorf("shadowsocks URI: empty body")
	}

	var userInfo, hostPort string
	if at := strings.LastIndexByte(body, '@'); at >= 0 {
		// SIP002: userinfo@host:port (userinfo may be base64 or plain method:password).
		rawUser := body[:at]
		hostPort = body[at+1:]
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
		dec, err := decodeBase64Flexible(body)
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
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("malformed base64")
}

// dial establishes a Shadowsocks AEAD tunnel to targetAddr via go-shadowsocks2.
func (cfg *shadowsocksConfig) dial(targetAddr string, timeout time.Duration) (net.Conn, error) {
	tgt := sssocks.ParseAddr(targetAddr)
	if tgt == nil {
		return nil, fmt.Errorf("shadowsocks: invalid target address %q", targetAddr)
	}
	raw, err := net.DialTimeout("tcp", cfg.Addr, timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	sc := cfg.Cipher.StreamConn(raw)
	_ = sc.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := sc.Write(tgt); err != nil {
		_ = sc.Close()
		return nil, fmt.Errorf("shadowsocks handshake: %w", err)
	}
	_ = sc.SetWriteDeadline(time.Time{})
	return sc, nil
}
