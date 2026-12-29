package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type testTunnelDNSEndpoint struct {
	adapter.Endpoint
	tag   string
	dials atomic.Int32
}

func (e *testTunnelDNSEndpoint) Tag() string { return e.tag }

func (e *testTunnelDNSEndpoint) DialContext(_ context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network != "udp" || destination.Port != 53 || destination.Addr.String() != "192.0.2.2" {
		return nil, errors.New("unreachable DNS server")
	}
	e.dials.Add(1)
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_ = server.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 2048)
		n, err := server.Read(buf)
		if err != nil {
			return
		}
		req := new(mDNS.Msg)
		if req.Unpack(buf[:n]) != nil {
			return
		}
		resp := new(mDNS.Msg).SetReply(req)
		data, err := resp.Pack()
		if err == nil {
			_, _ = server.Write(data)
		}
	}()
	return client, nil
}

func TestEndpointResolverThroughTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	logger := log.NewNOPFactory().NewLogger("test")
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	ep := &testTunnelDNSEndpoint{tag: "sample"}
	addresses := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	resolver, err := NewEndpointResolver(logger, ep, addresses)
	require.NoError(t, err)
	require.NoError(t, resolver.Start(adapter.StartStateStart, scope))
	req := new(mDNS.Msg).SetQuestion("test.example.", mDNS.TypeA)
	for i := 0; i < 2; i++ {
		resp, err := resolver.Exchange(ctx, req)
		require.NoError(t, err)
		require.True(t, resp.Response)
		require.Equal(t, req.Question, resp.Question)
		resolver.Reset()
	}
	require.EqualValues(t, 2, ep.dials.Load())
	other, err := NewEndpointResolver(logger, &testTunnelDNSEndpoint{tag: "other"}, addresses)
	require.NoError(t, err)
	require.NotEqual(t, resolver.Tag(), other.Tag())
	changed, err := NewEndpointResolver(logger, ep, addresses[:1])
	require.NoError(t, err)
	require.NotEqual(t, resolver.Tag(), changed.Tag())
	_, err = NewEndpointResolver(logger, ep, []netip.Addr{{}})
	require.Error(t, err)
}
