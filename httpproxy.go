package edgeway

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The SOCKS relay speaks SOCKS5, HTTP proxy, and (for local origin-form or
// self-targeted HTTP requests) the built-in stats/logs web UI on the same port.

func (s *SOCKSServer) handleHTTP(c net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		if err != io.EOF {
			s.log.Printf("http proxy %s: %v", c.RemoteAddr(), err)
		}
		return
	}
	if req.Method == http.MethodConnect {
		s.httpConnect(c, br, req)
		return
	}
	if s.cfg.WebHandler != nil && isSelfWebRequest(req, c.LocalAddr()) {
		req.RemoteAddr = c.RemoteAddr().String()
		rw := newConnResponseWriter(c)
		s.cfg.WebHandler.ServeHTTP(rw, req)
		rw.finish()
		return
	}
	s.httpForward(c, req)
}

// isSelfWebRequest reports whether req is an HTTP request meant for the
// built-in web UI reusing the proxy port (either origin-form GET /stats or an
// absolute-form GET http://<self>:<proxyPort>/stats sent via the proxy).
func isSelfWebRequest(req *http.Request, localAddr net.Addr) bool {
	if req.URL == nil {
		return false
	}
	var localHost, localPort string
	if localAddr != nil {
		localHost, localPort, _ = net.SplitHostPort(localAddr.String())
	}
	if req.URL.Scheme == "" && req.URL.Host == "" {
		if req.Host == "" {
			return true
		}
		h, _, err := net.SplitHostPort(req.Host)
		if err != nil {
			h = req.Host
		}
		return isSelfHost(h, localHost)
	}
	if strings.EqualFold(req.URL.Scheme, "http") && localPort != "" {
		h := req.URL.Hostname()
		p := req.URL.Port()
		if p == "" {
			p = "80"
		}
		return isSelfHost(h, localHost) && p == localPort
	}
	return false
}

func isSelfHost(h, localHost string) bool {
	if isLoopbackHost(h) {
		return true
	}
	h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
	localHost = strings.Trim(strings.ToLower(strings.TrimSpace(localHost)), "[]")
	if h != "" && localHost != "" && h == localHost {
		return true
	}
	if ip1, ip2 := net.ParseIP(h), net.ParseIP(localHost); ip1 != nil && ip2 != nil && ip1.Equal(ip2) {
		return true
	}
	return false
}

func isLoopbackHost(h string) bool {
	h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// connResponseWriter adapts a single accepted net.Conn to http.ResponseWriter
// for serving local web UI requests directly on the proxy port.
type connResponseWriter struct {
	c           net.Conn
	hdr         http.Header
	status      int
	wroteHeader bool
	buf         bytes.Buffer
}

func newConnResponseWriter(c net.Conn) *connResponseWriter {
	return &connResponseWriter{
		c:   c,
		hdr: make(http.Header),
	}
}

func (w *connResponseWriter) Header() http.Header { return w.hdr }

func (w *connResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
}

func (w *connResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.buf.Write(p)
}

func (w *connResponseWriter) finish() {
	if !w.wroteHeader {
		w.status = http.StatusOK
	}
	body := w.buf.Bytes()
	if w.hdr.Get("Content-Type") == "" && len(body) > 0 {
		w.hdr.Set("Content-Type", http.DetectContentType(body))
	}
	w.hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.hdr.Set("Connection", "close")

	var out bytes.Buffer
	fmt.Fprintf(&out, "HTTP/1.1 %d %s\r\n", w.status, http.StatusText(w.status))
	_ = w.hdr.Write(&out)
	out.WriteString("\r\n")
	out.Write(body)
	_ = writeAll(w.c, out.Bytes())
}

func (s *SOCKSServer) httpConnect(c net.Conn, br *bufio.Reader, req *http.Request) {
	host, port, err := splitConnectTarget(req.Host)
	if err != nil {
		writeHTTPProxyError(c, http.StatusBadRequest, err.Error())
		return
	}
	focus := isFocusDomain(host, s.focus)
	bypass := s.isBypassTarget(host)

	if s.shouldSniffTLS(host, port, bypass) {
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		s.relayTLS(c, br, host, port, focus)
		return
	}

	up, mode, groupName, ip, lat, err := s.dialThreeTier(host, port, focus, bypass)
	if err != nil {
		s.recordVisitMode(mode, host, groupName, s.upstreamForMode(mode), "", false, 0, err.Error())
		writeHTTPProxyError(c, http.StatusBadGateway, err.Error())
		return
	}
	defer up.Close()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	upName := s.upstreamForMode(mode)
	s.recordVisitMode(mode, host, groupName, upName, ip, true, lat, "")
	if !s.cfg.Quiet {
		s.log.Printf("http CONNECT %s:%d (%s/%s via %s)", host, port, mode, upName, formatViaCost(ip, lat))
	}
	if port == 80 && mode == ModeBreak && !s.isOverseas() {
		upBytes, downBytes := s.relayHTTPConnectPort80(c, br, up, host)
		RecordTraffic(mode, host, groupName, upName, ip, upBytes, downBytes)
		return
	}
	upBytes, downBytes := relayBidirectional(c, br, up)
	RecordTraffic(mode, host, groupName, upName, ip, upBytes, downBytes)
}

// relayHTTPConnectPort80 splits the first plain-HTTP request's Host header
// when a client tunnels HTTP/1.x through CONNECT host:80, leaving non-HTTP
// protocols untouched.
func (s *SOCKSServer) relayHTTPConnectPort80(client net.Conn, br *bufio.Reader, up net.Conn, host string) (upBytes, downBytes int64) {
	_ = client.SetReadDeadline(time.Now().Add(s.cfg.HelloTimeout))
	hdr, err := br.Peek(4)
	_ = client.SetReadDeadline(time.Time{})
	if err == nil && isHTTPMethodPrefix(hdr) {
		var reqBuf bytes.Buffer
		_ = client.SetReadDeadline(time.Now().Add(s.cfg.HelloTimeout))
		for reqBuf.Len() < 64*1024 {
			line, rerr := br.ReadBytes('\n')
			if len(line) > 0 {
				reqBuf.Write(line)
			}
			if rerr != nil {
				break
			}
			if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
				break
			}
		}
		_ = client.SetReadDeadline(time.Time{})
		if reqBuf.Len() > 0 {
			if werr := writeSplitHostHTTP(up, reqBuf.Bytes(), host); werr != nil {
				return int64(reqBuf.Len()), 0
			}
			u, d := relayBidirectional(client, br, up)
			return int64(reqBuf.Len()) + u, d
		}
	}
	return relayBidirectional(client, br, up)
}

func isHTTPMethodPrefix(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch string(b[:4]) {
	case "GET ", "HEAD", "POST", "PUT ", "DELE", "OPTI", "PATC":
		return true
	default:
		return false
	}
}

func (s *SOCKSServer) httpForward(c net.Conn, req *http.Request) {
	host, port, err := httpProxyTarget(req)
	if err != nil {
		writeHTTPProxyError(c, http.StatusBadRequest, err.Error())
		return
	}
	if strings.EqualFold(req.URL.Scheme, "https") {
		writeHTTPProxyError(c, http.StatusBadRequest, "https targets must use CONNECT")
		return
	}

	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Close = true
	if req.Host == "" {
		req.Host = host
	}
	var reqBuf bytes.Buffer
	if err := req.Write(&reqBuf); err != nil {
		writeHTTPProxyError(c, http.StatusBadRequest, err.Error())
		return
	}
	rawReq := reqBuf.Bytes()
	reqBytes := int64(len(rawReq))

	focus := isFocusDomain(host, s.focus)
	bypass := s.isBypassTarget(host)

	tryRoundTrip := func(up net.Conn, splitHost bool) (*http.Response, error) {
		if splitHost {
			if err := writeSplitHostHTTP(up, rawReq, host); err != nil {
				return nil, err
			}
		} else {
			if err := writeAll(up, rawReq); err != nil {
				return nil, err
			}
		}
		return http.ReadResponse(bufio.NewReaderSize(up, 128*1024), req)
	}

	var (
		mode      ConnectMode
		groupName string
		ip        string
		lat       time.Duration
		resp      *http.Response
		up        net.Conn
	)

	if bypass {
		mode = ModeBypass
		groupName = "bypass-direct"
		start := time.Now()
		up, err = s.dialBypassDirect(host, port)
		if err == nil {
			ip = remoteIP(up)
			resp, err = tryRoundTrip(up, false)
			lat = time.Since(start)
			if err != nil {
				_ = up.Close()
				up = nil
			}
		}
	} else if curUp := s.currentUpstream(); curUp != nil && s.isForcedFallback(host) {
		mode = ModeFallback
		groupName = groupForcedFallback.Name
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		ip = addr
		start := time.Now()
		up, err = s.dialUpstream(curUp, addr)
		if err == nil {
			resp, err = tryRoundTrip(up, false)
			lat = time.Since(start)
			if err != nil {
				_ = up.Close()
				up = nil
			}
		}
		// If forced-fallback upstream is unreachable, retry direct break.
		if err != nil || resp == nil {
			fbErrMsg := "empty response"
			if err != nil {
				fbErrMsg = err.Error()
			}
			s.recordVisitMode(ModeFallback, host, groupName, s.upstreamForMode(ModeFallback), ip, false, 0, fbErrMsg)
			mode = ModeBreak
			if s.isOverseas() {
				groupName = groupChinaEdge.Name
				bStart := time.Now()
				up, _, err = s.dialOverseasChinaEdge(host, port)
				if err == nil {
					ip = remoteIP(up)
					resp, err = tryRoundTrip(up, false)
					lat = time.Since(bStart)
					if err != nil {
						_ = up.Close()
						up = nil
					}
				}
			} else {
				groupName = "http-host-split"
				bStart := time.Now()
				up, err = s.dialBreakDirect(host, port, focus)
				if err == nil {
					ip = remoteIP(up)
					resp, err = tryRoundTrip(up, true)
					lat = time.Since(bStart)
					if err != nil {
						_ = up.Close()
						up = nil
					}
				}
			}
		}
	} else {
		mode = ModeBreak
		if s.isOverseas() {
			// Overseas Mode: race China CDN edges directly with unmodified HTTP.
			groupName = groupChinaEdge.Name
			start := time.Now()
			up, _, err = s.dialOverseasChinaEdge(host, port)
			if err == nil {
				ip = remoteIP(up)
				resp, err = tryRoundTrip(up, false)
				lat = time.Since(start)
				if err != nil {
					_ = up.Close()
					up = nil
				}
			}
		} else {
			groupName = "http-host-split"
			start := time.Now()
			up, err = s.dialBreakDirect(host, port, focus)
			if err == nil {
				ip = remoteIP(up)
				resp, err = tryRoundTrip(up, true)
				lat = time.Since(start)
				if err != nil {
					_ = up.Close()
					up = nil
				}
			}
		}
		if err != nil {
			if curUp := s.currentUpstream(); curUp != nil {
				mode = ModeFallback
				groupName = "upstream-fallback"
				addr := net.JoinHostPort(host, strconv.Itoa(port))
				ip = addr
				fbStart := time.Now()
				up, err = s.dialUpstream(curUp, addr)
				if err == nil {
					resp, err = tryRoundTrip(up, false)
					lat = time.Since(fbStart)
					if err != nil {
						_ = up.Close()
						up = nil
					}
				}
			}
		}
	}

	upName := s.upstreamForMode(mode)
	if err != nil || resp == nil {
		errStr := "empty response"
		if err != nil {
			errStr = err.Error()
		}
		s.recordVisitMode(mode, host, groupName, upName, ip, false, 0, errStr)
		writeHTTPProxyError(c, http.StatusBadGateway, errStr)
		return
	}
	defer up.Close()
	defer resp.Body.Close()

	resp.Close = true
	resp.Header.Set("Connection", "close")
	resp.Header.Del("Keep-Alive")

	cw := &countingWriter{w: c}
	werr := resp.Write(cw)
	s.recordVisitMode(mode, host, groupName, upName, ip, werr == nil, lat, "")
	RecordTraffic(mode, host, groupName, upName, ip, reqBytes, cw.n)
	if werr != nil {
		return
	}
	if !s.cfg.Quiet {
		s.log.Printf("http relay %s:%d (%s/%s via %s)", host, port, mode, upName, formatViaCost(ip, lat))
	}
}

// writeSplitHostHTTP writes rawReq split across two TCP segments inside the
// Host header value so plain-HTTP Host headers are never transmitted intact in
// one segment (even when the hostname also appears earlier in the URL/query).
func writeSplitHostHTTP(conn net.Conn, rawReq []byte, host string) error {
	if host == "" {
		return writeAll(conn, rawReq)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	idx := findHTTPHostHeaderOffset(rawReq, host)
	if idx < 0 || len(host) < 2 {
		return writeAll(conn, rawReq)
	}
	cut := idx + len(host)/2
	if err := writeAll(conn, rawReq[:cut]); err != nil {
		return err
	}
	time.Sleep(10 * time.Millisecond)
	return writeAll(conn, rawReq[cut:])
}

// findHTTPHostHeaderOffset returns the byte offset of host inside the HTTP
// Host: header line (before the blank header terminator), falling back to the
// first occurrence of host in rawReq if no Host header line is present.
func findHTTPHostHeaderOffset(rawReq []byte, host string) int {
	hdrEnd := bytes.Index(rawReq, []byte("\r\n\r\n"))
	if hdrEnd < 0 {
		hdrEnd = len(rawReq)
	}
	lowerHost := strings.ToLower(host)
	lineStart := 0
	for lineStart < hdrEnd {
		relEnd := bytes.IndexByte(rawReq[lineStart:hdrEnd], '\n')
		var lineEnd int
		if relEnd < 0 {
			lineEnd = hdrEnd
		} else {
			lineEnd = lineStart + relEnd
		}
		line := rawReq[lineStart:lineEnd]
		if len(line) > 5 && strings.EqualFold(string(line[:5]), "host:") {
			val := string(line[5:])
			lowerVal := strings.ToLower(val)
			if pos := strings.Index(lowerVal, lowerHost); pos >= 0 {
				return lineStart + 5 + pos
			}
		}
		if relEnd < 0 {
			break
		}
		lineStart = lineEnd + 1
	}
	return bytes.Index(rawReq, []byte(host))
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n += int64(n)
	return n, err
}

func httpProxyTarget(req *http.Request) (string, int, error) {
	if req.URL != nil && req.URL.Host != "" {
		host := req.URL.Hostname()
		if host == "" {
			return "", 0, fmt.Errorf("missing host in %q", req.URL.String())
		}
		port := 0
		if p := req.URL.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n <= 0 || n > 65535 {
				return "", 0, fmt.Errorf("bad port %q", p)
			}
			port = n
		}
		if port == 0 {
			switch strings.ToLower(req.URL.Scheme) {
			case "https":
				port = 443
			case "http", "":
				port = 80
			default:
				return "", 0, fmt.Errorf("unsupported scheme %q", req.URL.Scheme)
			}
		}
		return host, port, nil
	}

	host, portStr, err := net.SplitHostPort(req.Host)
	if err != nil {
		host, portStr = req.Host, "80"
	}
	if host == "" {
		return "", 0, fmt.Errorf("missing Host header")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("bad port %q", portStr)
	}
	return host, port, nil
}

func splitConnectTarget(authority string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		host, portStr = authority, "443"
	}
	if host == "" {
		return "", 0, fmt.Errorf("missing CONNECT host")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("bad CONNECT port %q", portStr)
	}
	return host, port, nil
}

func writeHTTPProxyError(w io.Writer, code int, msg string) {
	body := strings.TrimSpace(msg)
	if body == "" {
		body = http.StatusText(code)
	}
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s\n",
		code, http.StatusText(code), len(body)+1, body)
}
