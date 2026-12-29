//go:build windows

package udp

import (
	"errors"
	"net"
	"syscall"

	"github.com/sagernet/quic-go/internal/utils"
	"golang.org/x/sys/windows"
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

// x/sys/windows does not define SO_TYPE (winsock2.h).
const _SO_TYPE = 0x1008

func isDatagramSocket(c syscall.RawConn) bool {
	var socketType int
	var serr error
	err := c.Control(func(fd uintptr) {
		socketType, serr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, _SO_TYPE)
	})
	return err == nil && serr == nil && socketType == windows.SOCK_DGRAM
}

func setReadBufferSize(c syscall.RawConn, bytes int) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF, bytes)
	})
	if err != nil {
		return err
	}
	return serr
}

func setWriteBufferSize(c syscall.RawConn, bytes int) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF, bytes)
	})
	if err != nil {
		return err
	}
	return serr
}

func inspectReadBuffer(c syscall.RawConn) (int, error) {
	var size int
	var serr error
	if err := c.Control(func(fd uintptr) {
		size, serr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF)
	}); err != nil {
		return 0, err
	}
	return size, serr
}

func inspectWriteBuffer(c syscall.RawConn) (int, error) {
	var size int
	var serr error
	if err := c.Control(func(fd uintptr) {
		size, serr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF)
	}); err != nil {
		return 0, err
	}
	return size, serr
}

const (
	// https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/Networking/WinSock/constant.IP_DONTFRAGMENT.html
	//nolint:stylecheck
	IP_DONTFRAGMENT = 14
	// https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/Networking/WinSock/constant.IPV6_DONTFRAG.html
	//nolint:stylecheck
	IPV6_DONTFRAG = 14
)

func setDF(rawConn syscall.RawConn) (bool, error) {
	var errDFIPv4, errDFIPv6 error
	if err := rawConn.Control(func(fd uintptr) {
		errDFIPv4 = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, IP_DONTFRAGMENT, 1)
		errDFIPv6 = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, IPV6_DONTFRAG, 1)
	}); err != nil {
		return false, err
	}
	switch {
	case errDFIPv4 == nil && errDFIPv6 == nil:
		utils.DefaultLogger.Debugf("Setting DF for IPv4 and IPv6.")
	case errDFIPv4 == nil && errDFIPv6 != nil:
		utils.DefaultLogger.Debugf("Setting DF for IPv4.")
	case errDFIPv4 != nil && errDFIPv6 == nil:
		utils.DefaultLogger.Debugf("Setting DF for IPv6.")
	case errDFIPv4 != nil && errDFIPv6 != nil:
		utils.DefaultLogger.Debugf("Setting DF failed for both IPv4 and IPv6.")
	}
	return true, nil
}

func IsSendMsgSizeErr(err error) bool {
	// https://docs.microsoft.com/en-us/windows/win32/winsock/windows-sockets-error-codes-2
	return errors.Is(err, windows.WSAEMSGSIZE)
}

func IsRecvMsgSizeErr(err error) bool {
	// https://docs.microsoft.com/en-us/windows/win32/winsock/windows-sockets-error-codes-2
	return errors.Is(err, windows.WSAEMSGSIZE)
}

const desiredBufferSize = 8 << 20 // 8 MiB
