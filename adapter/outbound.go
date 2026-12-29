package adapter

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// Note: for proxy protocols, outbound creates early connections by default.

type Outbound interface {
	Type() string
	Tag() string
	Network() []string
	Dependencies() []string
	N.Dialer
}

// TransportOutbound is implemented by outbounds that carry their protocol over
// a configurable stream transport: a V2Ray transport, or the v2ray-plugin of
// Shadowsocks. Groups use it to filter provider nodes by transport.
type TransportOutbound interface {
	Outbound
	// TransportType is the V2Ray transport type ("ws", "grpc", "http",
	// "httpupgrade", "quic", "xhttp" ...), or "tcp" when none is configured.
	TransportType() string
}

type ParameterizedOutbound interface {
	Outbound
	DeriveOutbound(parameters json.RawMessage) (Outbound, error)
}

type OutboundWithPreferredRoutes interface {
	Outbound
	PreferredDomain(metadata *InboundContext, domain string) bool
	PreferredAddress(metadata *InboundContext, address netip.Addr) bool
}

type OutboundWithMultiplex interface {
	Outbound
	MultiplexEnabled() bool
}

// IPOnlyOutbound requires an IP on the wire and cannot resolve a domain itself.
type IPOnlyOutbound interface {
	Outbound
	IPOnly(metadata *InboundContext) bool
}

type FlowOutbound interface {
	Outbound
	tun.Port
	PreMatchFlow(network string, destination netip.Addr) PreMatchAction
}

type FlowOutboundDomainResolver interface {
	FlowOutbound
	FlowDomainResolveOptions() DNSQueryOptions
}

// FlowDomainLookup lets an endpoint apply its own DNS and route updates to a flow.
type FlowDomainLookup interface {
	FlowOutbound
	LookupFlowDomain(ctx context.Context, domain string) ([]netip.Addr, error)
}

type OutboundRegistry interface {
	option.OutboundOptionsRegistry
	CreateOutbound(ctx context.Context, router Router, logger log.ContextLogger, tag string, outboundType string, options any) (Outbound, error)
}

type OutboundManager interface {
	Lifecycle
	Outbounds() []Outbound
	Outbound(tag string) (Outbound, bool)
	BindReference(reference option.OutboundReference, tag *string) error
	Default() Outbound
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, outboundType string, options any) error
	OutboundOption(tag string) (option.Outbound, bool)
	RegisterOutbound(outbound Outbound) error
	UnregisterOutbound(tag string) error
}

func BindOutboundReference(ctx context.Context, reference option.OutboundReference, tag *string) error {
	if len(reference.Parameters) == 0 {
		if tag != nil {
			*tag = reference.Tag
		}
		return nil
	}
	manager := service.FromContext[OutboundManager](ctx)
	if manager == nil {
		return E.New("missing outbound manager")
	}
	return manager.BindReference(reference, tag)
}

type IdleConnectionKeeper interface {
	SetKeepIdleConnections(keep bool)
	CloseIdleConnections()
}

type Referrer interface {
	References() (outbounds []string, dnsServers []string)
}
