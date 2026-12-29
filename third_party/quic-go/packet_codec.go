package quic

import (
	"net"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
)

// A PacketCodec converts between the QUIC packets of a [Transport] and the datagrams carrying them.
type PacketCodec interface {
	// Encode writes the datagrams carrying the QUIC packet b through write, without modifying b.
	// It is called concurrently.
	Encode(b []byte, write func(datagram []byte) error) error
	// Decode returns the QUIC packet carried by the datagram b received from addr, or false if
	// there is none. It may decode in place and use the full capacity of b.
	Decode(b []byte, addr net.Addr) ([]byte, bool)
	// Overhead returns the per-datagram byte overhead deducted from the DPLPMTUD ceiling when OneToOne is true.
	Overhead() int
	// MaxDatagramSize returns the maximum wire datagram size a peer may send, or 0 to size receive
	// buffers from the internal maximum QUIC receive packet size plus Overhead.
	MaxDatagramSize() int
	// OneToOne reports whether each QUIC packet maps to a single datagram so DF and ECN remain enabled.
	OneToOne() bool
}

type codecConn struct {
	udp.Conn
	codec       PacketCodec
	interceptor func(b []byte, addr net.Addr, info PacketInfo) bool
}

var _ udp.Conn = &codecConn{}

func (c *codecConn) ReadPacket() (udp.Packet, error) {
	for {
		p, err := c.Conn.ReadPacket()
		if err != nil || len(p.Data) == 0 {
			return p, err
		}
		if c.interceptor != nil && c.interceptor(p.Data, p.RemoteAddr, p.Info) {
			p.Buffer.Release()
			continue
		}
		if c.codec != nil {
			data, ok := c.codec.Decode(p.Data, p.RemoteAddr)
			if !ok {
				p.Buffer.Release()
				continue
			}
			p.Data = data
			if !c.codec.OneToOne() {
				p.ECN = protocol.ECNUnsupported
			}
		}
		return p, nil
	}
}

func (c *codecConn) WritePacket(b []byte, addr net.Addr, packetInfoOOB []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	if c.codec == nil {
		return c.Conn.WritePacket(b, addr, packetInfoOOB, gsoSize, ecn)
	}
	if !c.codec.OneToOne() {
		ecn = protocol.ECNUnsupported
	}
	err := c.codec.Encode(b, func(datagram []byte) error {
		_, err := c.Conn.WritePacket(datagram, addr, packetInfoOOB, 0, ecn)
		return err
	})
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *codecConn) Capabilities() udp.Capabilities {
	capabilities := c.Conn.Capabilities()
	if c.codec != nil {
		capabilities.GSO = false
		if c.codec.OneToOne() {
			capabilities.PacketOverhead = protocol.ByteCount(max(0, c.codec.Overhead()))
		} else {
			capabilities.DF = false
			capabilities.ECN = false
		}
	}
	return capabilities
}
