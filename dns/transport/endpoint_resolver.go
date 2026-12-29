package transport

import (
	"context"
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	mDNS "github.com/miekg/dns"
)

// EndpointResolver belongs to one VPN endpoint. Literal server addresses stop
// the endpoint from invoking its own domain resolver recursively.
type EndpointResolver struct {
	dns.TransportAdapter
	servers []*UDPTransport
}

func NewEndpointResolver(log logger.ContextLogger, endpoint adapter.Endpoint, addresses []netip.Addr) (*EndpointResolver, error) {
	if len(addresses) == 0 {
		return nil, E.New("missing inner DNS servers")
	}
	tag := "inner/" + endpoint.Tag() + "/" + strings.Join(common.Map(addresses, netip.Addr.String), ",")
	t := &EndpointResolver{TransportAdapter: dns.NewTransportAdapter(C.DNSTypeUDP, tag, nil)}
	for _, addr := range common.Uniq(addresses) {
		if !addr.IsValid() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
			return nil, E.New("invalid inner DNS server")
		}
		t.servers = append(t.servers, NewUDPRaw(log, t.TransportAdapter, endpoint, M.SocksaddrFrom(addr.Unmap(), 53)))
	}
	return t, nil
}

func (t *EndpointResolver) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	for _, server := range t.servers {
		if err := server.Start(stage, scope); err != nil {
			return err
		}
	}
	return nil
}

func (t *EndpointResolver) Reset() {
	for _, server := range t.servers {
		server.Reset()
	}
}

func (t *EndpointResolver) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	return ExchangeSync(ctx, t, message)
}

func (t *EndpointResolver) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	exchangers := common.Map(t.servers, func(server *UDPTransport) AsyncExchanger {
		return func(ctx context.Context, done func(*mDNS.Msg, error)) {
			server.ExchangeAsync(adapter.OverrideContext(ctx), message.Copy(), done)
		}
	})
	ExchangeParallel(ctx, exchangers, func(response *mDNS.Msg, err error) bool {
		return err == nil && response != nil && response.Rcode == mDNS.RcodeSuccess
	}, callback)
}
