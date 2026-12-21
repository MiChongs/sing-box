//go:build with_ebpf && (linux || android)

package dialer

import (
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPortPermutationVisitsEveryNumberOnce(t *testing.T) {
	for _, size := range []uint32{1, 2, 3, 5, 100, 14116, 32256} {
		permutation := newPortPermutation(size)
		seen := make([]bool, size)
		inOrder := uint32(0)
		for index := range size {
			value := permutation.at(index)
			if value >= size || seen[value] {
				t.Fatalf("size %d: %d came up twice or is out of range", size, value)
			}
			seen[value] = true
			if value == index {
				inOrder++
			}
		}
		if size > 1000 && inOrder > size/100 {
			t.Fatalf("size %d: %d numbers kept their place", size, inOrder)
		}
	}
}

func TestOutboundPortSequence(t *testing.T) {
	low, high, err := readLocalPortRange()
	if err != nil {
		t.Skip(err)
	}
	var ports outboundPortSequence
	if _, loaded := ports.next(); !loaded {
		t.Skip("no usable port")
	}
	ports.reserved = nil
	ports.position = 0
	seen := map[uint16]bool{}
	for uint32(len(seen)) < ports.order.size {
		port, loaded := ports.next()
		if !loaded || seen[port] || port < low || port > high || port%2 == low%2 {
			t.Fatalf("port %d after %d of %d-%d", port, len(seen), low, high)
		}
		seen[port] = true
	}

	// Everything reserved leaves the choice to the kernel instead of looping.
	ports.reserved = []portRange{{1, 65535}}
	if port, loaded := ports.next(); loaded {
		t.Fatalf("reserved port %d handed out", port)
	}
	var empty outboundPortSequence
	empty.refreshed = ports.refreshed
	if port, loaded := empty.next(); loaded {
		t.Fatalf("port %d out of an unknown range", port)
	}
}

func TestParseReservedPorts(t *testing.T) {
	reserved := parseReservedPorts("8080,9000-9010\n")
	if !slices.Equal(reserved, []portRange{{8080, 8080}, {9000, 9010}}) {
		t.Fatalf("parsed %v", reserved)
	}
	for port, expected := range map[uint16]bool{8079: false, 8080: true, 9000: true, 9010: true, 9011: false} {
		if portReserved(reserved, port) != expected {
			t.Fatalf("port %d reserved=%v", port, !expected)
		}
	}
	if len(parseReservedPorts("\n")) != 0 {
		t.Fatal("an empty list reserves nothing")
	}
}

// With every port taken by an outbound connection, further ones have to share
// them. bind() with port 0 refuses that, which left new connections failing
// once those in TIME_WAIT had used up the range.
func TestOutboundPortsAreSharedOnceNoneIsFree(t *testing.T) {
	const port = 47123
	bind := func(fd int, port uint16) error {
		if port == 0 {
			return unix.EADDRINUSE
		}
		return unix.Bind(fd, &unix.SockaddrInet4{Port: int(port), Addr: [4]byte{127, 0, 0, 1}})
	}
	ports := outboundPortSequence{low: port - 1, order: newPortPermutation(1)}
	connect := func(destination int) error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		ports.access.Lock()
		ports.refreshed = time.Now()
		ports.access.Unlock()
		if err := bindEBPFOutboundPort(fd, &ports, bind); err != nil {
			return err
		}
		return unix.Connect(fd, &unix.SockaddrInet4{Port: destination, Addr: [4]byte{127, 0, 0, 1}})
	}
	var destinations []int
	for range 2 {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		destinations = append(destinations, listener.Addr().(*net.TCPAddr).Port)
	}
	if err := connect(destinations[0]); err != nil {
		t.Skipf("port %d is not free here: %v", port, err)
	}
	if err := connect(destinations[1]); err != nil {
		t.Fatalf("a second destination could not share the port: %v", err)
	}
	if err := connect(destinations[0]); !errors.Is(err, unix.EADDRNOTAVAIL) {
		t.Fatalf("the same tuple twice: %v", err)
	}
	if !ebpfOutboundPortCollided(socketAssignNetworkManager{enabled: true}, "tcp4", unix.EADDRNOTAVAIL) ||
		ebpfOutboundPortCollided(socketAssignNetworkManager{}, "tcp4", unix.EADDRNOTAVAIL) ||
		ebpfOutboundPortCollided(nil, "tcp4", unix.EADDRNOTAVAIL) ||
		ebpfOutboundPortCollided(socketAssignNetworkManager{enabled: true}, "udp4", unix.EADDRNOTAVAIL) {
		t.Fatal("only a reserved TCP port is worth another try")
	}
}

// An application connecting without a port of its own must not get one that an
// outbound connection reserved, whatever its destination.
func TestReservedPortIsSkippedByConnect(t *testing.T) {
	low, high, err := readLocalPortRange()
	if err != nil {
		t.Skip(err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var ports outboundPortSequence
	if err := bindEBPFOutboundPort(fd, &ports, func(fd int, port uint16) error {
		return unix.Bind(fd, &unix.SockaddrInet4{Port: int(port)})
	}); err != nil {
		t.Fatal(err)
	}
	local, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	reserved := local.(*unix.SockaddrInet4).Port
	if reserved < int(low) || reserved > int(high) {
		t.Fatalf("reserved port %d outside of %d-%d", reserved, low, high)
	}
	reuse, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR)
	if reuse != 1 {
		t.Fatal("the port could not be shared later")
	}
	// The same port is refused to a socket that does not share.
	other, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(other)
	if err := unix.Bind(other, &unix.SockaddrInet4{Port: reserved}); !errors.Is(err, unix.EADDRINUSE) {
		t.Fatalf("the reserved port was given away: %v", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Confine connect to that one port.
	application, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(application)
	const ipLocalPortRange = 51 // IP_LOCAL_PORT_RANGE, Linux 6.3
	if err := unix.SetsockoptInt(application, unix.SOL_IP, ipLocalPortRange, reserved<<16|reserved); err != nil {
		t.Skipf("IP_LOCAL_PORT_RANGE: %v", err)
	}
	err = unix.Connect(application, &unix.SockaddrInet4{Port: listener.Addr().(*net.TCPAddr).Port, Addr: [4]byte{127, 0, 0, 1}})
	if !errors.Is(err, unix.EADDRNOTAVAIL) {
		t.Fatalf("connect took the reserved port: %v", err)
	}
}
