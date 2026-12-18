package mieru

import (
	"io"
	"net"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mierucommon "github.com/enfein/mieru/v3/apis/common"
)

// socks5UDPHeaderPrefix is RSV (2 bytes) and FRAG (1 byte) of a SOCKS5 UDP
// request header; the address follows in socks address format.
const socks5UDPHeaderPrefix = 3

// packetConn carries UDP associate packets (SOCKS5 UDP header, then payload)
// over a mieru stream, each packet length-prefixed by PacketOverStreamTunnel.
// The header is written in front of the payload in place.
type packetConn struct {
	conn   net.Conn
	tunnel *mierucommon.PacketOverStreamTunnel
}

var (
	_ N.PacketConn       = (*packetConn)(nil)
	_ N.FrontHeadroom    = (*packetConn)(nil)
	_ common.WithUpstream = (*packetConn)(nil)
)

func newPacketConn(conn net.Conn) *packetConn {
	return &packetConn{
		conn:   conn,
		tunnel: mierucommon.NewPacketOverStreamTunnel(conn),
	}
}

func (c *packetConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, _, err := c.tunnel.ReadFrom(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(n)
	if buffer.Len() <= socks5UDPHeaderPrefix {
		return M.Socksaddr{}, io.ErrShortBuffer
	}
	if buffer.Byte(2) != 0 {
		return M.Socksaddr{}, E.New("fragmented SOCKS5 UDP packet is not supported")
	}
	buffer.Advance(socks5UDPHeaderPrefix)
	destination, err := M.SocksaddrSerializer.ReadAddrPort(buffer)
	if err != nil {
		return M.Socksaddr{}, err
	}
	return destination.Unwrap(), nil
}

func (c *packetConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	headerLen := socks5UDPHeaderPrefix + M.SocksaddrSerializer.AddrPortLen(destination)
	if buffer.Start() >= headerLen {
		header := buf.With(buffer.ExtendHeader(headerLen))
		common.Must(header.WriteZeroN(socks5UDPHeaderPrefix))
		err := M.SocksaddrSerializer.WriteAddrPort(header, destination)
		if err != nil {
			return err
		}
		_, err = c.tunnel.Write(buffer.Bytes())
		return err
	}
	packet := buf.NewSize(headerLen + buffer.Len())
	defer packet.Release()
	common.Must(packet.WriteZeroN(socks5UDPHeaderPrefix))
	err := M.SocksaddrSerializer.WriteAddrPort(packet, destination)
	if err != nil {
		return err
	}
	common.Must1(packet.Write(buffer.Bytes()))
	_, err = c.tunnel.Write(packet.Bytes())
	return err
}

func (c *packetConn) FrontHeadroom() int {
	return socks5UDPHeaderPrefix + M.MaxSocksaddrLength
}

func (c *packetConn) Close() error {
	return c.tunnel.Close()
}

func (c *packetConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *packetConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *packetConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *packetConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func (c *packetConn) Upstream() any {
	return c.conn
}
