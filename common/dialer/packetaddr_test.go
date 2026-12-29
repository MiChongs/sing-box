package dialer

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestPacketAddrFallback(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer server.Close()
	require.NoError(t, server.SetDeadline(time.Now().Add(5*time.Second)))
	target := M.SocksaddrFromNet(server.LocalAddr()).Unwrap()
	domain := M.ParseSocksaddrHostPort("packetaddr.test", target.Port)
	require.Equal(t, domain, PacketAddrDestination(context.Background(), domain))
	for _, disableUnmapping := range []bool{false, true} {
		ctx := ContextWithPacketAddrFallback(context.Background(), domain, netip.MustParseAddr("::ffff:127.0.0.1"), disableUnmapping)
		for _, other := range []M.Socksaddr{target, M.ParseSocksaddrHostPort("proxy.test", target.Port), M.ParseSocksaddrHostPort(domain.Fqdn, target.Port+1)} {
			require.Equal(t, other, PacketAddrDestination(ctx, other))
		}
		conn, err := ListenPacketAddr(ctx, domain, func(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
			require.Equal(t, target, destination)
			return net.ListenPacket("udp4", "127.0.0.1:0")
		})
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		_, err = conn.WriteTo([]byte("ping"), domain)
		require.NoError(t, err)
		var buffer [8]byte
		n, source, err := server.ReadFrom(buffer[:])
		require.NoError(t, err)
		require.Equal(t, "ping", string(buffer[:n]))
		_, err = server.WriteTo([]byte("pong"), source)
		require.NoError(t, err)
		n, remote, err := conn.ReadFrom(buffer[:])
		require.NoError(t, err)
		require.Equal(t, "pong", string(buffer[:n]))
		if disableUnmapping {
			require.Equal(t, target, M.SocksaddrFromNet(remote).Unwrap())
		} else {
			require.Equal(t, domain, M.SocksaddrFromNet(remote))
		}
		require.NoError(t, conn.Close())
	}
}
