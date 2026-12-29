//go:build openbsd

package udp

import (
	"net"
	"syscall"
)

func newConn(pc net.PacketConn, _ syscall.RawConn, supportsDF bool, maxReceivePacketSize int) (*basicConn, error) {
	return &basicConn{
		PacketConn:           pc,
		supportsDF:           supportsDF,
		maxReceivePacketSize: maxReceivePacketSize,
		bufferPool:           getPacketBufferPool(maxReceivePacketSize),
	}, nil
}

func newConnectedConn(c net.Conn, _ syscall.RawConn, supportsDF bool, maxReceivePacketSize int) (*basicConnectedConn, error) {
	return &basicConnectedConn{
		Conn:                 c,
		remoteAddr:           c.RemoteAddr(),
		supportsDF:           supportsDF,
		maxReceivePacketSize: maxReceivePacketSize,
		bufferPool:           getPacketBufferPool(maxReceivePacketSize),
	}, nil
}

// The OpenBSD kernel rejects socket buffer sizes larger than SB_MAX (2 MB, see sys/sys/socketvar.h)
// instead of clamping them. This limit is not queryable at runtime; changing it requires a custom
// kernel (sb_max is a patchable kernel variable, not a sysctl).
const desiredBufferSize = 2 << 20 // 2 MiB
