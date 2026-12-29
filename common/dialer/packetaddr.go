package dialer

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

type packetAddrKey struct{}

type packetAddrFallback struct {
	destination      M.Socksaddr
	address          netip.Addr
	disableUnmapping bool
}

// ContextWithPacketAddrFallback carries only the original UDP target through a
// group that picks a member at dial time. It is never a DNS or dialer answer.
func ContextWithPacketAddrFallback(ctx context.Context, destination M.Socksaddr, address netip.Addr, disableUnmapping bool) context.Context {
	return context.WithValue(ctx, packetAddrKey{}, packetAddrFallback{destination, address.Unmap(), disableUnmapping})
}

func PacketAddrDestination(ctx context.Context, destination M.Socksaddr) M.Socksaddr {
	fallback, _ := ctx.Value(packetAddrKey{}).(packetAddrFallback)
	return fallback.mapDestination(destination)
}

func (fallback packetAddrFallback) mapDestination(destination M.Socksaddr) M.Socksaddr {
	if !destination.IsDomain() || fallback.destination != destination || !fallback.address.IsValid() {
		return destination
	}
	return M.SocksaddrFrom(fallback.address, destination.Port)
}

// ListenPacketAddr maps packets only after a non-multiplexed packetaddr
// member has been chosen. Other group members still receive the domain.
func ListenPacketAddr(ctx context.Context, destination M.Socksaddr, listen func(context.Context, M.Socksaddr) (net.PacketConn, error)) (net.PacketConn, error) {
	fallback, _ := ctx.Value(packetAddrKey{}).(packetAddrFallback)
	mapped := fallback.mapDestination(destination)
	conn, err := listen(ctx, mapped)
	if err != nil || mapped == destination {
		return conn, err
	}
	if fallback.disableUnmapping {
		return bufio.NewUnidirectionalNATPacketConn(bufio.NewPacketConn(conn), mapped, destination), nil
	}
	return bufio.NewNATPacketConn(bufio.NewPacketConn(conn), mapped, destination), nil
}
