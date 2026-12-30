package mobile

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/option"
	"github.com/xjasonlyu/tun2socks/v2/proxy/socks5"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const packetFlowQueueLen = 512

// PacketWriter receives outbound raw IPv4/IPv6 packets produced by tun2socks so
// an iOS NEPacketTunnelProvider can pass them to packetFlow.writePackets.
// proto is 4 for IPv4 (AF_INET) or 6 for IPv6 (AF_INET6).
type PacketWriter interface {
	WritePacket(pkt []byte, proto int) error
}

// packetFlowDevice bridges callback-based packet I/O (iOS NEPacketTunnelFlow)
// to tun2socks's gVisor netstack without touching private utun file descriptors.
type packetFlowDevice struct {
	*channel.Endpoint

	writer PacketWriter
	mtu    uint32

	attachOnce sync.Once
	closeOnce  sync.Once
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

var _ device.Device = (*packetFlowDevice)(nil)

func newPacketFlowDevice(writer PacketWriter, mtu uint32) (*packetFlowDevice, error) {
	if writer == nil {
		return nil, errors.New("packet writer is nil")
	}
	if mtu == 0 {
		mtu = 1500
	}
	return &packetFlowDevice{
		Endpoint: channel.New(packetFlowQueueLen, mtu, ""),
		writer:   writer,
		mtu:      mtu,
	}, nil
}

func (d *packetFlowDevice) Name() string { return "packetflow" }
func (d *packetFlowDevice) Type() string { return "packetflow" }

func (d *packetFlowDevice) Attach(dispatcher stack.NetworkDispatcher) {
	d.Endpoint.Attach(dispatcher)
	if dispatcher == nil {
		return
	}
	d.attachOnce.Do(func() {
		ctx, cancel := context.WithCancel(context.Background())
		d.cancel = cancel
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.outboundLoop(ctx)
		}()
	})
}

func (d *packetFlowDevice) outboundLoop(ctx context.Context) {
	for {
		pkt := d.Endpoint.ReadContext(ctx)
		if pkt == nil {
			return
		}
		buf := pkt.ToBuffer()
		raw := buf.Flatten()
		buf.Release()
		pkt.DecRef()

		if len(raw) == 0 {
			continue
		}
		proto := header.IPVersion(raw)
		if proto != header.IPv4Version && proto != header.IPv6Version {
			continue
		}
		_ = d.writer.WritePacket(raw, proto)
	}
}

// PushPacket injects a single raw IPv4 or IPv6 packet from iOS NEPacketTunnelFlow
// into the gVisor netstack. Safe to call concurrently from the readPackets callback.
func (d *packetFlowDevice) PushPacket(raw []byte) bool {
	if d == nil || len(raw) == 0 || uint32(len(raw)) > d.mtu || !d.IsAttached() {
		return false
	}
	var protoNum = header.IPv4ProtocolNumber
	switch header.IPVersion(raw) {
	case header.IPv4Version:
		protoNum = header.IPv4ProtocolNumber
	case header.IPv6Version:
		protoNum = header.IPv6ProtocolNumber
	default:
		return false
	}
	// MakeWithData copies raw so callers (like gomobile NSData bridges) may
	// safely reuse or free their buffer as soon as PushPacket returns.
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	d.InjectInbound(protoNum, pkt)
	pkt.DecRef()
	return true
}

func (d *packetFlowDevice) Close() {
	d.closeOnce.Do(func() {
		if d.cancel != nil {
			d.cancel()
		}
		d.Endpoint.Close()
		d.wg.Wait()
	})
}

func startPacketFlowBridge(writer PacketWriter, mtu int, socksAddr string) (*tunBridge, error) {
	s5, err := socks5.New(socksAddr, "", "")
	if err != nil {
		return nil, fmt.Errorf("init socks5 upstream %s: %w", socksAddr, err)
	}
	dev, err := newPacketFlowDevice(writer, uint32(mtu))
	if err != nil {
		return nil, fmt.Errorf("init packet flow: %w", err)
	}

	tun := tunnel.New(&edgewayTunProxy{tcp: s5}, statistic.DefaultManager)
	tun.SetUDPTimeout(10 * time.Second)
	tun.ProcessAsync()

	bufSize := platformTCPBufSize()
	stk, err := core.CreateStack(&core.Config{
		LinkEndpoint:     dev,
		TransportHandler: tun,
		Options: []option.Option{
			option.WithTCPCongestionControl("cubic"),
			option.WithTCPSendBufferSize(bufSize),
			option.WithTCPReceiveBufferSize(bufSize),
		},
	})
	if err != nil {
		tun.Close()
		dev.Close()
		return nil, fmt.Errorf("create netstack: %w", err)
	}

	return &tunBridge{dev: dev, flow: dev, tun: tun, stack: stk}, nil
}
