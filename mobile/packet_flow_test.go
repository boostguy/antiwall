package mobile

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

type capturePacketWriter struct {
	ch chan capturedPkt
}

type capturedPkt struct {
	raw   []byte
	proto int
}

func (w *capturePacketWriter) WritePacket(pkt []byte, proto int) error {
	cp := append([]byte(nil), pkt...)
	select {
	case w.ch <- capturedPkt{raw: cp, proto: proto}:
	default:
	}
	return nil
}

// buildIPv4TCPSYN builds a valid minimal 40-byte IPv4 + TCP SYN packet.
func buildIPv4TCPSYN(srcIP, dstIP net.IP, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pkt)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
	})
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())
	ip.SetChecksum(0)
	ip.SetChecksum(^ip.CalculateChecksum())

	tcp := header.TCP(pkt[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     1000,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(tcp)))
	xsum = checksum.Checksum(tcp, xsum)
	tcp.SetChecksum(^xsum)
	return pkt
}

func TestStartPacketTunnelRoundTripAndStop(t *testing.T) {
	if WritePacket([]byte{0x45, 0x00}) {
		t.Fatalf("WritePacket succeeded before tunnel started")
	}

	writer := &capturePacketWriter{ch: make(chan capturedPkt, 16)}
	stateFile := filepath.Join(t.TempDir(), "state.json")

	if err := StartPacketTunnel(writer, 1500, "127.0.0.1:0", stateFile); err != nil {
		t.Fatalf("StartPacketTunnel: %v", err)
	}
	defer Stop()

	if !Running() || !VPNRunning() {
		t.Fatalf("expected Running()=%v VPNRunning()=%v both true", Running(), VPNRunning())
	}

	// Reject malformed / empty packets gracefully.
	if WritePacket(nil) || WritePacket([]byte{}) || WritePacket([]byte{0x00, 0x01}) {
		t.Fatalf("WritePacket accepted invalid packet")
	}

	// Inject a real IPv4 TCP SYN targeting an RFC 5737 TEST-NET-2 address.
	// gVisor's TCP forwarder responds with SYN-ACK (proto=4) back to PacketWriter.
	const dstPort uint16 = 443
	syn := buildIPv4TCPSYN(net.IPv4(10, 233, 233, 1), net.IPv4(198, 51, 100, 1), 41234, dstPort)
	if !WritePacket(syn) {
		t.Fatalf("WritePacket rejected valid IPv4 TCP SYN")
	}

	select {
	case resp := <-writer.ch:
		if resp.proto != 4 {
			t.Fatalf("outbound proto = %d, want 4", resp.proto)
		}
		if len(resp.raw) < header.IPv4MinimumSize+header.TCPMinimumSize {
			t.Fatalf("outbound packet too short: %d", len(resp.raw))
		}
		if gotPort := binary.BigEndian.Uint16(resp.raw[header.IPv4MinimumSize : header.IPv4MinimumSize+2]); gotPort != dstPort {
			t.Fatalf("outbound TCP srcPort = %d, want %d", gotPort, dstPort)
		}
		if gotDst := binary.BigEndian.Uint16(resp.raw[header.IPv4MinimumSize+2 : header.IPv4MinimumSize+4]); gotDst != 41234 {
			t.Fatalf("outbound TCP dstPort = %d, want 41234", gotDst)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for outbound packet from tun2socks")
	}

	Stop()
	if Running() || VPNRunning() {
		t.Fatalf("expected stopped state after Stop()")
	}
	if WritePacket(syn) {
		t.Fatalf("WritePacket succeeded after Stop()")
	}
}

func TestRegionPersistenceAndLiveSwitch(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.json")
	if got := Region(stateFile); got != "china" {
		t.Fatalf("default Region = %q, want china", got)
	}
	saved, err := SetRegion(stateFile, "overseas")
	if err != nil {
		t.Fatalf("SetRegion(overseas): %v", err)
	}
	if saved != "overseas" || Region(stateFile) != "overseas" {
		t.Fatalf("offline Region = %q (saved=%q), want overseas", Region(stateFile), saved)
	}
	if err := Start("127.0.0.1:0", stateFile); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer Stop()
	if got := string(activeRegion()); got != "overseas" {
		t.Fatalf("activeRegion after Start = %q, want overseas", got)
	}
	if _, err := SetRegion(stateFile, "china"); err != nil {
		t.Fatalf("live SetRegion(china): %v", err)
	}
	if got := string(activeRegion()); got != "china" {
		t.Fatalf("activeRegion after live switch = %q, want china", got)
	}
}
