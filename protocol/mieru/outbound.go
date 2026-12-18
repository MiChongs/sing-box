package mieru

import (
	"context"
	"net"
	"os"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.MieruOutboundOptions](registry, C.TypeMieru, NewOutbound)
}

var (
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.Lifecycle               = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger      log.ContextLogger
	config      *mieruclient.ClientConfig
	multiplexed bool

	access sync.RWMutex
	client mieruclient.Client
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MieruOutboundOptions) (adapter.Outbound, error) {
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
	})
	if err != nil {
		return nil, err
	}
	profile, err := buildClientProfile(options)
	if err != nil {
		return nil, err
	}
	redirectLog(logger)
	underlay := &underlayDialer{dialer: outboundDialer}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeMieru, tag, options.Network.Build(), options.DialerOptions),
		logger:  logger,
		config: &mieruclient.ClientConfig{
			Profile:      profile,
			Dialer:       underlay,
			PacketDialer: underlay,
			Resolver: &dnsResolver{
				ctx:            ctx,
				domainResolver: options.DomainResolver,
			},
			// Stream underlays pass the server address to the sing-box
			// dialer as is, which resolves it with the outbound's resolver.
			DNSConfig: &mierucommon.ClientDNSConfig{BypassDialerDNS: true},
		},
		multiplexed: profile.GetMultiplexing().GetLevel() != mierupb.MultiplexingLevel_MULTIPLEXING_OFF,
	}, nil
}

func buildClientProfile(options option.MieruOutboundOptions) (*mierupb.ClientProfile, error) {
	if options.Server == "" {
		return nil, E.New("missing server")
	}
	if options.ServerPort == 0 && len(options.ServerPorts) == 0 {
		return nil, E.New("missing server_port or server_ports")
	}
	if options.UserName == "" {
		return nil, E.New("missing username")
	}
	if options.Password == "" {
		return nil, E.New("missing password")
	}
	transport, err := parseTransport(options.Transport)
	if err != nil {
		return nil, err
	}
	server := &mierupb.ServerEndpoint{}
	if options.ServerIsDomain() {
		server.DomainName = proto.String(options.Server)
	} else {
		server.IpAddress = proto.String(M.ParseAddr(options.Server).Unmap().String())
	}
	if options.ServerPort != 0 {
		server.PortBindings = append(server.PortBindings, &mierupb.PortBinding{
			Port:     proto.Int32(int32(options.ServerPort)),
			Protocol: transport.Enum(),
		})
	}
	for _, portRange := range options.ServerPorts {
		err = validatePortRange(portRange)
		if err != nil {
			return nil, err
		}
		server.PortBindings = append(server.PortBindings, &mierupb.PortBinding{
			PortRange: proto.String(normalizePortRange(portRange)),
			Protocol:  transport.Enum(),
		})
	}
	profile := &mierupb.ClientProfile{
		ProfileName: proto.String("sing-box"),
		User: &mierupb.User{
			Name:     proto.String(options.UserName),
			Password: proto.String(options.Password),
		},
		Servers: []*mierupb.ServerEndpoint{server},
	}
	if options.MTU != 0 {
		if transport != mierupb.TransportProtocol_UDP {
			return nil, E.New("mtu is only used by the UDP transport")
		}
		if options.MTU < 1280 || options.MTU > 1500 {
			return nil, E.New("mtu must be between 1280 and 1500")
		}
		profile.Mtu = proto.Int32(options.MTU)
	}
	profile.Multiplexing, err = parseMultiplexing(options.Multiplexing)
	if err != nil {
		return nil, err
	}
	profile.HandshakeMode, err = parseHandshakeMode(options.HandshakeMode)
	if err != nil {
		return nil, err
	}
	profile.TrafficPattern, err = parseTrafficPattern(options.TrafficPattern)
	if err != nil {
		return nil, err
	}
	return profile, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	client, err := h.newClient()
	if err != nil {
		return err
	}
	h.access.Lock()
	h.client = client
	h.access.Unlock()
	scope.Add(h.close)
	return nil
}

func (h *Outbound) newClient() (mieruclient.Client, error) {
	client := mieruclient.NewClient()
	err := client.Store(h.config)
	if err != nil {
		return nil, E.Cause(err, "store mieru client config")
	}
	err = client.Start()
	if err != nil {
		return nil, E.Cause(err, "start mieru client")
	}
	return client, nil
}

func (h *Outbound) close() error {
	h.access.Lock()
	client := h.client
	h.client = nil
	h.access.Unlock()
	if client == nil {
		return nil
	}
	return client.Stop()
}

// InterfaceUpdated replaces the client: its underlay connections are bound
// to the previous network and would only fail after their idle timeout.
func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.access.Lock()
	defer h.access.Unlock()
	if h.client == nil {
		return
	}
	client, err := h.newClient()
	if err != nil {
		h.logger.ErrorContext(ctx, "restart mieru client: ", err)
		return
	}
	previous := h.client
	h.client = client
	previous.Stop()
}

func (h *Outbound) MultiplexEnabled() bool {
	return h.multiplexed
}

func (h *Outbound) dialStream(ctx context.Context, destination M.Socksaddr, network string) (net.Conn, error) {
	h.access.RLock()
	client := h.client
	h.access.RUnlock()
	if client == nil {
		return nil, E.New("mieru client is not started")
	}
	return client.DialContext(ctx, toNetAddrSpec(destination, network))
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.dialStream(ctx, destination, N.NetworkTCP)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		packetConn, err := h.listenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(packetConn, destination), nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return h.listenPacket(ctx, destination)
}

func (h *Outbound) listenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := h.dialStream(ctx, destination, N.NetworkUDP)
	if err != nil {
		return nil, err
	}
	return bufio.NewNetPacketConn(newPacketConn(conn)), nil
}

// underlayDialer carries the connections mieru opens to its server through
// the outbound's sing-box dialer (detour, bind interface, routing mark...).
type underlayDialer struct {
	dialer N.Dialer
}

var (
	_ mierucommon.Dialer       = (*underlayDialer)(nil)
	_ mierucommon.PacketDialer = (*underlayDialer)(nil)
)

func (d *underlayDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dialer.DialContext(adapter.ContextForMultiplexSession(ctx), network, M.ParseSocksaddr(address))
}

func (d *underlayDialer) ListenPacket(ctx context.Context, network, laddr, raddr string) (net.PacketConn, error) {
	return d.dialer.ListenPacket(adapter.ContextForMultiplexSession(ctx), M.ParseSocksaddr(raddr))
}

// dnsResolver resolves the server for the UDP transport, which mieru does
// before dialing, with the sing-box DNS router and the outbound's
// domain_resolver.
type dnsResolver struct {
	ctx            context.Context
	domainResolver *option.DomainResolveOptions
}

func (r *dnsResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	router := service.FromContext[adapter.DNSRouter](r.ctx)
	if router == nil {
		return nil, os.ErrInvalid
	}
	queryOptions, err := dialer.NewDNSQueryOptions(r.ctx, r.domainResolver, false)
	if err != nil {
		return nil, err
	}
	switch network {
	case "ip4", "udp4", "tcp4":
		queryOptions.Strategy = C.DomainStrategyIPv4Only
	case "ip6", "udp6", "tcp6":
		queryOptions.Strategy = C.DomainStrategyIPv6Only
	}
	addresses, err := router.Lookup(ctx, host, queryOptions)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		ips = append(ips, address.AsSlice())
	}
	return ips, nil
}
