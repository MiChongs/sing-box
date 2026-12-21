//go:build with_ebpf && (linux || android)

package dialer

import (
	"bufio"
	"errors"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

const (
	// ebpfOutboundPortAttempts is how many ports are tried for one that no
	// other socket holds. The ports come up in an order that repeats none
	// before all had their turn, so the first is free unless connections open
	// faster than their ports leave TIME_WAIT.
	ebpfOutboundPortAttempts = 8
	// ebpfOutboundPortRetries is how often a dial is repeated when the port it
	// shares with another connection turns out to be in use for the same
	// destination.
	ebpfOutboundPortRetries = 3
	// ebpfOutboundPortRefresh bounds the age of the port range read from the
	// kernel.
	ebpfOutboundPortRefresh = time.Minute
)

func ebpfReservesOutboundPorts(networkManager adapter.NetworkManager) bool {
	provider, loaded := networkManager.(interface{ EBPFLocalSocketAssign() bool })
	return loaded && provider.EBPFLocalSocketAssign()
}

// appendEBPFOutboundPortReservation makes an outbound TCP socket take its
// source port at bind time when local socket assignment is active.
//
// Socket assignment keeps every intercepted local socket's original tuple, and
// a direct outbound for it connects from the same address to the same
// destination. When the outbound is bound to an interface (auto-detected or
// configured), the kernel's connect-time uniqueness check does not treat it
// and an unbound application socket as the same tuple, so an application may
// connect from the port a live outbound uses. Both sockets then share one
// tuple and the host delivers either peer's segments to the wrong one, which
// stalls that connection until a SYN retransmission. A port taken by bind()
// is skipped by every connect-time port selection.
//
// The port is chosen here. Leaving it to bind() has the kernel look for one
// that no socket holds at all, those in TIME_WAIT included: the more of the
// range is in use, the longer it searches, with thousands of connections in
// TIME_WAIT for most of a millisecond each, and once none is left it fails,
// whatever the destinations. See reserveEBPFOutboundPort for what is done
// instead.
//
// The dialer is shared by both families, so reserve4 and reserve6 select the
// families without a configured bind address.
func appendEBPFOutboundPortReservation(networkManager adapter.NetworkManager, controlFunc control.Func, reserve4 bool, reserve6 bool) control.Func {
	if !ebpfReservesOutboundPorts(networkManager) || !reserve4 && !reserve6 {
		return controlFunc
	}
	return control.Append(controlFunc, func(network, address string, conn syscall.RawConn) error {
		return reserveEBPFOutboundPort(network, address, conn, reserve4, reserve6)
	})
}

// ebpfOutboundPortCollided reports a dial that failed because its reserved
// port already has a connection to the same destination.
func ebpfOutboundPortCollided(networkManager adapter.NetworkManager, network string, err error) bool {
	return N.NetworkName(network) == N.NetworkTCP && errors.Is(err, unix.EADDRNOTAVAIL) &&
		networkManager != nil && ebpfReservesOutboundPorts(networkManager)
}

// ebpfOutboundPorts orders the ports of the network namespace sing-box runs in.
var ebpfOutboundPorts outboundPortSequence

// reserveEBPFOutboundPort binds conn to a source port, first to one no other
// socket holds. With ports short of that, SO_REUSEADDR lets it take one that
// other outbound connections use, which works as long as they go elsewhere: the
// kernel checks at connect time, as it does for sockets without a reservation.
func reserveEBPFOutboundPort(network, _ string, conn syscall.RawConn, reserve4 bool, reserve6 bool) error {
	var bind func(fd int, port uint16) error
	switch network {
	case "tcp4":
		if !reserve4 {
			return nil
		}
		bind = func(fd int, port uint16) error { return unix.Bind(fd, &unix.SockaddrInet4{Port: int(port)}) }
	case "tcp6":
		if !reserve6 {
			return nil
		}
		bind = func(fd int, port uint16) error { return unix.Bind(fd, &unix.SockaddrInet6{Port: int(port)}) }
	default:
		return nil
	}
	return control.Raw(conn, func(fd uintptr) error {
		if err := bindEBPFOutboundPort(int(fd), &ebpfOutboundPorts, bind); err != nil {
			return E.Cause(err, "reserve eBPF outbound port")
		}
		return nil
	})
}

func bindEBPFOutboundPort(fd int, ports *outboundPortSequence, bind func(fd int, port uint16) error) error {
	for _, shared := range []bool{false, true} {
		if shared {
			if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
				return err
			}
		}
		for range ebpfOutboundPortAttempts {
			port, loaded := ports.next()
			if !loaded {
				break
			}
			err := bind(fd, port)
			switch {
			case err == nil:
				if !shared {
					// Later connections may only share the port, also while it
					// is in TIME_WAIT, if this socket allows it.
					_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				}
				return nil
			case errors.Is(err, unix.EADDRINUSE), errors.Is(err, unix.EACCES):
			default:
				return err
			}
		}
	}
	return bind(fd, 0)
}

// outboundPortSequence hands out the ports of the range the kernel picks
// ephemeral ports from. Every port comes up once before any does again, in an
// order that cannot be predicted from the ports seen. As the kernel does for
// bind(), it leaves half of the range, those with the parity of its lower end,
// to sockets that get their port from connect().
type outboundPortSequence struct {
	access    sync.Mutex
	order     portPermutation
	position  uint32
	low       uint16
	reserved  []portRange
	refreshed time.Time
}

type portRange struct {
	low, high uint16
}

func (s *outboundPortSequence) next() (uint16, bool) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.refreshed.IsZero() || time.Since(s.refreshed) >= ebpfOutboundPortRefresh {
		s.refreshLocked()
	}
	for range s.order.size {
		if s.position >= s.order.size {
			s.position = 0
			s.order = newPortPermutation(s.order.size)
		}
		port := s.low + uint16(s.order.at(s.position)*2+1)
		s.position++
		if !portReserved(s.reserved, port) {
			return port, true
		}
	}
	return 0, false
}

func (s *outboundPortSequence) refreshLocked() {
	s.refreshed = time.Now()
	low, high, err := readLocalPortRange()
	if err != nil {
		s.order = portPermutation{}
		return
	}
	s.reserved = readReservedPorts()
	size := (uint32(high) - uint32(low) + 1) / 2
	if size == s.order.size && low == s.low {
		return
	}
	s.low = low
	s.position = 0
	s.order = newPortPermutation(size)
}

func readLocalPortRange() (uint16, uint16, error) {
	content, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 0, 0, err
	}
	fields := strings.Fields(string(content))
	if len(fields) != 2 {
		return 0, 0, E.New("unexpected local port range: ", string(content))
	}
	low, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return 0, 0, err
	}
	high, err := strconv.ParseUint(fields[1], 10, 16)
	if err != nil {
		return 0, 0, err
	}
	if low == 0 || low > high {
		return 0, 0, E.New("unexpected local port range: ", string(content))
	}
	return uint16(low), uint16(high), nil
}

// readReservedPorts returns the ports the administrator keeps automatic
// selection away from.
func readReservedPorts() []portRange {
	file, err := os.Open("/proc/sys/net/ipv4/ip_local_reserved_ports")
	if err != nil {
		return nil
	}
	defer file.Close()
	content, _ := bufio.NewReader(file).ReadString('\n')
	return parseReservedPorts(content)
}

func parseReservedPorts(content string) []portRange {
	var reserved []portRange
	for _, field := range strings.Split(strings.TrimSpace(content), ",") {
		lowText, highText, isRange := strings.Cut(field, "-")
		if !isRange {
			highText = lowText
		}
		low, lowErr := strconv.ParseUint(lowText, 10, 16)
		high, highErr := strconv.ParseUint(highText, 10, 16)
		if lowErr == nil && highErr == nil {
			reserved = append(reserved, portRange{uint16(low), uint16(high)})
		}
	}
	return reserved
}

func portReserved(reserved []portRange, port uint16) bool {
	for _, entry := range reserved {
		if port >= entry.low && port <= entry.high {
			return true
		}
	}
	return false
}

// portPermutation is a random permutation of the numbers below size that takes
// no memory: a Feistel network over the next power of four, stepped again
// whenever it lands outside.
type portPermutation struct {
	size     uint32
	halfBits uint32
	keys     [4]uint32
}

func newPortPermutation(size uint32) portPermutation {
	permutation := portPermutation{size: size, halfBits: 1}
	for uint32(1)<<(2*permutation.halfBits) < size {
		permutation.halfBits++
	}
	for index := range permutation.keys {
		permutation.keys[index] = rand.Uint32()
	}
	return permutation
}

func (p *portPermutation) at(index uint32) uint32 {
	mask := uint32(1)<<p.halfBits - 1
	for {
		left, right := index>>p.halfBits, index&mask
		for _, key := range p.keys {
			mixed := (right ^ key) * 0x9e3779b1
			mixed ^= mixed >> 15
			mixed *= 0x85ebca77
			left, right = right, left^(mixed>>16&mask)
		}
		index = left<<p.halfBits | right
		if index < p.size {
			return index
		}
	}
}
