package mieru

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mieruconstant "github.com/enfein/mieru/v3/apis/constant"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mieruserver "github.com/enfein/mieru/v3/apis/server"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.MieruInboundOptions](registry, C.TypeMieru, NewInbound)
}

var _ adapter.Lifecycle = (*Inbound)(nil)

type Inbound struct {
	inbound.Adapter
	ctx           context.Context
	router        adapter.ConnectionRouterEx
	logger        log.ContextLogger
	listenOptions option.ListenOptions
	server        mieruserver.Server

	listenerAccess sync.Mutex
	listeners      []*listener.Listener
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MieruInboundOptions) (adapter.Inbound, error) {
	inbound := &Inbound{
		Adapter:       inbound.NewAdapter(C.TypeMieru, tag),
		ctx:           ctx,
		router:        uot.NewRouter(router, logger),
		logger:        logger,
		listenOptions: options.ListenOptions,
	}
	config, err := buildServerConfig(options)
	if err != nil {
		return nil, err
	}
	redirectLog(logger)
	inbound.server = mieruserver.NewServer()
	err = inbound.server.Store(&mieruserver.ServerConfig{
		Config:                config,
		StreamListenerFactory: (*streamListenerFactory)(inbound),
		PacketListenerFactory: (*packetListenerFactory)(inbound),
	})
	if err != nil {
		return nil, E.Cause(err, "store mieru server config")
	}
	return inbound, nil
}

func buildServerConfig(options option.MieruInboundOptions) (*mierupb.ServerConfig, error) {
	transport, err := parseTransport(options.Transport)
	if err != nil {
		return nil, err
	}
	if options.ListenPort == 0 && len(options.ListenPorts) == 0 {
		return nil, E.New("missing listen_port or listen_ports")
	}
	if len(options.Users) == 0 {
		return nil, E.New("missing users")
	}
	config := &mierupb.ServerConfig{}
	if options.Listen != nil {
		config.ListenIPAddress = proto.String(options.Listen.Build(netip.IPv6Unspecified()).String())
	}
	if options.ListenPort != 0 {
		config.PortBindings = append(config.PortBindings, &mierupb.PortBinding{
			Port:     proto.Int32(int32(options.ListenPort)),
			Protocol: transport.Enum(),
		})
	}
	for _, portRange := range options.ListenPorts {
		err = validatePortRange(portRange)
		if err != nil {
			return nil, err
		}
		config.PortBindings = append(config.PortBindings, &mierupb.PortBinding{
			PortRange: proto.String(normalizePortRange(portRange)),
			Protocol:  transport.Enum(),
		})
	}
	userNames := make(map[string]bool, len(options.Users))
	for index, user := range options.Users {
		if user.Name == "" {
			return nil, E.New("missing name of user ", index)
		}
		if user.Password == "" {
			return nil, E.New("missing password of user ", user.Name)
		}
		if userNames[user.Name] {
			return nil, E.New("duplicate user: ", user.Name)
		}
		userNames[user.Name] = true
		config.Users = append(config.Users, &mierupb.User{
			Name:     proto.String(user.Name),
			Password: proto.String(user.Password),
		})
	}
	if options.MTU != 0 {
		if transport != mierupb.TransportProtocol_UDP {
			return nil, E.New("mtu is only used by the UDP transport")
		}
		if options.MTU < 1280 || options.MTU > 1500 {
			return nil, E.New("mtu must be between 1280 and 1500")
		}
		config.Mtu = proto.Int32(options.MTU)
	}
	config.TrafficPattern, err = parseTrafficPattern(options.TrafficPattern)
	if err != nil {
		return nil, err
	}
	if options.UserHintIsMandatory || options.TCPIdleTimeout != 0 {
		settings := &mierupb.ServerAdvancedSettings{}
		if options.UserHintIsMandatory {
			settings.UserHintIsMandatory = proto.Bool(true)
		}
		if options.TCPIdleTimeout != 0 {
			if options.TCPIdleTimeout < 60 {
				return nil, E.New("tcp_idle_timeout must be at least 60 seconds")
			}
			settings.TcpIdleTimeout = proto.String(strconv.Itoa(options.TCPIdleTimeout) + "s")
		}
		config.AdvancedSettings = settings
	}
	return config, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	err := h.server.Start()
	if err != nil {
		h.closeListeners()
		return E.Cause(err, "start mieru server")
	}
	scope.Add(h.close)
	go h.loopAccept()
	return nil
}

func (h *Inbound) close() error {
	var err error
	if h.server.IsRunning() {
		err = h.server.Stop()
	}
	h.closeListeners()
	return err
}

func (h *Inbound) closeListeners() {
	h.listenerAccess.Lock()
	listeners := h.listeners
	h.listeners = nil
	h.listenerAccess.Unlock()
	for _, it := range listeners {
		common.Close(it)
	}
}

// newListener builds a sing-box listener for one port binding, so listen
// options (netns, bind_interface, routing_mark, reuse_addr, TCP fast open
// and keepalive) apply to the sockets mieru serves on.
func (h *Inbound) newListener(address string) (*listener.Listener, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, E.New("invalid listen port: ", portText)
	}
	listenOptions := h.listenOptions
	listenAddress := M.ParseAddr(host)
	if listenAddress.IsValid() {
		listenOptions.Listen = common.Ptr(badoption.Addr(listenAddress))
	} else {
		listenOptions.Listen = common.Ptr(badoption.Addr(netip.IPv6Unspecified()))
	}
	listenOptions.ListenPort = uint16(port)
	it := listener.New(listener.Options{
		Context: h.ctx,
		Logger:  h.logger,
		Listen:  listenOptions,
	})
	h.listenerAccess.Lock()
	h.listeners = append(h.listeners, it)
	h.listenerAccess.Unlock()
	return it, nil
}

type streamListenerFactory Inbound

func (f *streamListenerFactory) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	it, err := (*Inbound)(f).newListener(address)
	if err != nil {
		return nil, err
	}
	return it.ListenTCP()
}

type packetListenerFactory Inbound

func (f *packetListenerFactory) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	it, err := (*Inbound)(f).newListener(address)
	if err != nil {
		return nil, err
	}
	return it.ListenPacket(net.ListenConfig{}, ctx, network, address)
}

func (h *Inbound) loopAccept() {
	for {
		conn, request, err := h.server.Accept()
		if err != nil {
			if !h.server.IsRunning() || E.IsClosed(err) {
				return
			}
			h.logger.Debug(E.Cause(err, "accept mieru connection"))
			continue
		}
		go h.newConnection(conn, request)
	}
}

func (h *Inbound) newConnection(conn net.Conn, request *mierumodel.Request) {
	ctx := log.ContextWithNewID(h.ctx)
	response := &mierumodel.Response{
		Reply:    mieruconstant.Socks5ReplySuccess,
		BindAddr: mierumodel.AddrSpec{IP: net.IPv4zero},
	}
	err := response.WriteToSocks5(conn)
	if err != nil {
		conn.Close()
		h.logger.DebugContext(ctx, E.Cause(err, "write mieru response"))
		return
	}
	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	//nolint:staticcheck
	metadata.InboundDetour = h.listenOptions.Detour
	metadata.UDPDisableDomainUnmapping = h.listenOptions.UDPDisableDomainUnmapping
	metadata.Source = M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap()
	metadata.Destination = fromAddrSpec(request.DstAddr)
	if userContext, isUserContext := conn.(mierucommon.UserContext); isUserContext {
		metadata.User = userContext.UserName()
	}
	switch request.Command {
	case mieruconstant.Socks5ConnectCmd:
		if metadata.User != "" {
			h.logger.InfoContext(ctx, "[", metadata.User, "] inbound connection from ", metadata.Source, " to ", metadata.Destination)
		} else {
			h.logger.InfoContext(ctx, "inbound connection from ", metadata.Source, " to ", metadata.Destination)
		}
		h.router.RouteConnectionEx(ctx, conn, metadata, nil)
	case mieruconstant.Socks5UDPAssociateCmd:
		if metadata.User != "" {
			h.logger.InfoContext(ctx, "[", metadata.User, "] inbound packet connection from ", metadata.Source)
		} else {
			h.logger.InfoContext(ctx, "inbound packet connection from ", metadata.Source)
		}
		h.router.RoutePacketConnectionEx(ctx, newPacketConn(conn), metadata, nil)
	default:
		conn.Close()
		h.logger.WarnContext(ctx, "unsupported mieru command: ", request.Command)
	}
}
