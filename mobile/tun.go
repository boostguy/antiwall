package mobile

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"github.com/xjasonlyu/tun2socks/v2/core/option"
	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/proxy/socks5"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/boostguy/edgeway"
)

type tunBridge struct {
	dev   device.Device
	flow  *packetFlowDevice
	tun   *tunnel.Tunnel
	stack *stack.Stack
}

func startTunBridge(tunFd int, mtu int, socksAddr string) (*tunBridge, error) {
	s5, err := socks5.New(socksAddr, "", "")
	if err != nil {
		closeFD(tunFd)
		return nil, fmt.Errorf("init socks5 upstream %s: %w", socksAddr, err)
	}

	dev, err := fdbased.Open(strconv.Itoa(tunFd), uint32(mtu), 0)
	if err != nil {
		closeFD(tunFd)
		return nil, fmt.Errorf("open tun fd %d: %w", tunFd, err)
	}

	tun := tunnel.New(&edgewayTunProxy{tcp: s5}, statistic.DefaultManager)
	tun.SetUDPTimeout(10 * time.Second)
	tun.ProcessAsync()

	stk, err := core.CreateStack(&core.Config{
		LinkEndpoint:     dev,
		TransportHandler: tun,
		Options: []option.Option{
			option.WithTCPCongestionControl("cubic"),
			option.WithTCPSendBufferSize(1 << 20),
			option.WithTCPReceiveBufferSize(1 << 20),
		},
	})
	if err != nil {
		tun.Close()
		dev.Close()
		return nil, fmt.Errorf("create netstack: %w", err)
	}

	return &tunBridge{dev: dev, tun: tun, stack: stk}, nil
}

func (b *tunBridge) Close() {
	if b == nil {
		return
	}
	if b.dev != nil {
		b.dev.Close()
	}
	if b.tun != nil {
		b.tun.Close()
	}
	if b.stack != nil {
		b.stack.Close()
		b.stack.Wait()
	}
}

func closeFD(fd int) {
	if fd >= 0 {
		_ = os.NewFile(uintptr(fd), "tun").Close()
	}
}

// edgewayTunProxy bridges tun2socks netstack to edgeway:
//   - All TCP connections are tunneled to edgeway's local SOCKS5 relay.
//   - UDP/53 DNS queries are answered cleanly via edgeway's DoH/DoQ + GFW DNS evasion.
//   - UDP/443 (QUIC) and other non-DNS UDP are rejected so apps fall back to TCP/TLS.
type edgewayTunProxy struct {
	tcp proxy.Proxy
}

func (p *edgewayTunProxy) DialContext(ctx context.Context, md *M.Metadata) (net.Conn, error) {
	// Reject opportunistic DoT probes to our synthetic VPN DNS IP (10.233.233.2:853)
	// so Android immediately uses our UDP/53 evasion DNS resolver.
	if md.DstPort == 853 && md.DstIP.IsValid() && md.DstIP.String() == "10.233.233.2" {
		return nil, errors.New("dot disabled on local vpn dns")
	}
	return p.tcp.DialContext(ctx, md)
}

func (p *edgewayTunProxy) DialUDP(md *M.Metadata) (net.PacketConn, error) {
	if md.DstPort == 53 {
		remote := md.UDPAddr()
		if remote == nil {
			remote = &net.UDPAddr{IP: net.IPv4(10, 233, 233, 2), Port: 53}
		}
		return newDNSEvasionPacketConn(remote), nil
	}
	return nil, errors.New("udp disabled (use tcp)")
}

// dnsEvasionPacketConn implements net.PacketConn for tun2socks UDP/53 flows,
// answering DNS queries via edgeway.HandleDNSQuery so Android apps receive
// unpoisoned IPs without leaking plaintext foreign queries to the GFW.
type dnsEvasionPacketConn struct {
	remote net.Addr
	respCh chan []byte
	done   chan struct{}
	once   sync.Once

	mu           sync.Mutex
	readDeadline time.Time
}

func newDNSEvasionPacketConn(remote net.Addr) *dnsEvasionPacketConn {
	return &dnsEvasionPacketConn{
		remote: remote,
		respCh: make(chan []byte, 16),
		done:   make(chan struct{}),
	}
}

func (c *dnsEvasionPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	query := append([]byte(nil), p...)
	go func() {
		resp, err := edgeway.HandleDNSQueryForRegion(query, edgeway.DefaultDNSServers, 1500*time.Millisecond, activeRegion())
		if err != nil || len(resp) == 0 {
			return
		}
		select {
		case c.respCh <- resp:
		case <-c.done:
		}
	}()
	return len(p), nil
}

func (c *dnsEvasionPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	dl := c.readDeadline
	c.mu.Unlock()

	var timerCh <-chan time.Time
	if !dl.IsZero() {
		wait := time.Until(dl)
		if wait <= 0 {
			return 0, nil, errDNSTimeout{}
		}
		t := time.NewTimer(wait)
		defer t.Stop()
		timerCh = t.C
	}

	select {
	case resp := <-c.respCh:
		n := copy(p, resp)
		return n, c.remote, nil
	case <-timerCh:
		return 0, nil, errDNSTimeout{}
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *dnsEvasionPacketConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

func (c *dnsEvasionPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (c *dnsEvasionPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *dnsEvasionPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *dnsEvasionPacketConn) SetWriteDeadline(time.Time) error { return nil }

type errDNSTimeout struct{}

func (errDNSTimeout) Error() string   { return "dns i/o timeout" }
func (errDNSTimeout) Timeout() bool   { return true }
func (errDNSTimeout) Temporary() bool { return true }
