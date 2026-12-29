package wireguard

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.ParameterizedOutbound = (*Endpoint)(nil)

func (w *Endpoint) DeriveOutbound(parameters json.RawMessage) (adapter.Outbound, error) {
	var options struct {
		Peer string `json:"peer"`
	}
	err := json.UnmarshalContextDisallowUnknownFields(w.ctx, parameters, &options)
	if err != nil {
		return nil, err
	}
	if options.Peer == "" {
		return nil, E.New("missing peer tag")
	}
	for i, peer := range w.peers {
		if peer.tag != options.Peer {
			continue
		}
		if !w.explicitRouting && i == 0 {
			return w, nil
		}
		tag := w.Tag() + "[peer=" + peer.tag + "]"
		return device.NewPeerOutbound(w.ctx, w, tag, peer.stack.prepare), nil
	}
	return nil, E.New("WireGuard peer not found: ", options.Peer)
}

type peerStack struct {
	endpoint     *Endpoint
	peer         *wireguard.Peer[struct{}]
	outboundOnly bool

	access    sync.Mutex
	device    device.Device
	activeDev atomic.Pointer[device.Device]
	closed    bool
}

func (s *peerStack) prepare(ctx context.Context) (N.Dialer, error) {
	if !s.endpoint.started.Load() {
		return nil, E.New("WireGuard is not ready yet")
	}
	if s.endpoint.suspended.Load() {
		return nil, endpoint.ErrSuspended
	}
	// A tagged peer with explicit routes can use either stack. Decide only
	// after the inner resolver has supplied a concrete destination.
	if s.outboundOnly {
		return s, nil
	}
	return s.load()
}

func (s *peerStack) usePrimary(address netip.Addr) (bool, error) {
	w := s.endpoint
	if !w.started.Load() || s.peer == nil || w.wgDevice == nil {
		return false, net.ErrClosed
	}
	if w.suspended.Load() {
		return false, endpoint.ErrSuspended
	}
	for _, local := range w.localAddresses {
		if local.Addr().Unmap() == address {
			return false, E.New("local endpoint destination is not routable via remote peer: ", address)
		}
	}
	// Use the device's longest-prefix lookup, including overlaps with
	// other peers. A failure on the chosen path must not change the peer.
	return w.wgDevice.Lookup(address) == s.peer, nil
}

func (s *peerStack) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.IsIP() {
		return nil, E.New("invalid destination: ", destination)
	}
	destination = destination.Unwrap()
	primary, err := s.usePrimary(destination.Addr)
	if err != nil {
		return nil, err
	}
	if primary {
		return s.endpoint.device.DialContext(ctx, network, destination)
	}
	stack, err := s.load()
	if err != nil {
		return nil, err
	}
	return stack.DialContext(ctx, network, destination)
}

func (s *peerStack) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return newPeerPacketConn(ctx, s.endpoint, s, destination)
}

func (s *peerStack) load() (device.Device, error) {
	if devPtr := s.activeDev.Load(); devPtr != nil {
		return *devPtr, nil
	}
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if s.device != nil {
		return s.device, nil
	}
	w := s.endpoint
	options := w.deviceOptions
	options.System = false
	options.Configuration.Routes = nil
	options.Route = nil
	options.RouteByDestination = nil
	options.StackFlow = nil
	options.InterfaceRoute = false
	options.OutboundOnly = s.outboundOnly
	if s.outboundOnly {
		options.Handler = nil
	} else {
		options.Handler = peerHandler{w}
	}
	options.MemoryPressure = oomkiller.MemoryPressure(w.ctx)
	options.PacketFrontHeadroom = w.wgDevice.FrontHeadroom()
	options.PacketRearHeadroom = w.wgDevice.RearHeadroom()
	stack, err := device.New(options)
	if err != nil {
		return nil, err
	}
	stack.SetPacketWriter(func(packets []*buf.Buffer) error {
		buf.ReleaseMulti(s.peer.WriteBuffers(packets))
		return nil
	})
	err = stack.Start()
	if err != nil {
		stack.Close()
		return nil, err
	}
	s.device = stack
	published := stack
	s.activeDev.Store(&published)
	return stack, nil
}

func (s *peerStack) writeInbound(packets []*buf.Buffer) error {
	if s.outboundOnly {
		devPtr := s.activeDev.Load()
		if devPtr == nil {
			buf.ReleaseMulti(packets)
			return nil
		}
		return (*devPtr).WriteInboundBuffers(packets)
	}
	stack, err := s.load()
	if err != nil {
		buf.ReleaseMulti(packets)
		return err
	}
	return stack.WriteInboundBuffers(packets)
}

func (s *peerStack) close() error {
	s.access.Lock()
	s.closed = true
	s.activeDev.Store(nil)
	dev := s.device
	s.device = nil
	s.access.Unlock()
	if dev != nil {
		return dev.Close()
	}
	return nil
}

type peerHandler struct {
	*Endpoint
}

func (h peerHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return h.judgeFlow(false, network, source, destination, firstPacket)
}
