package realm

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/portmap"

	"golang.org/x/sync/singleflight"
)

const (
	connectSTUNCacheTTL = 10 * time.Second
	eventBufferSize     = 16
	sseBackoffMin       = 1 * time.Second
	sseBackoffMax       = 30 * time.Second
)

type Resolver func(ctx context.Context, host string, ipv4, ipv6 bool) ([]netip.Addr, error)

type Options struct {
	ServerURL   string
	Token       string
	HTTPClient  *http.Client
	RealmID     string
	STUNServers []string
	Resolver    Resolver
	Logger      logger.Logger
	IPVersion   int
	PortMapping *PortMappingOptions
}

type addressDiscovery struct {
	ctx     context.Context
	cancel  context.CancelFunc
	ready   chan struct{}
	flight  singleflight.Group
	servers []netip.AddrPort
}

type Server struct {
	options       Options
	controlClient *ControlClient
	punchConn     *PunchPacketConn
	puncher       *ServerPuncher
	ctx           context.Context
	cancel        context.CancelFunc
	done          chan struct{}
	resetSignal   chan *addressDiscovery

	mappingRoute portmap.Route
	mappingRetry <-chan time.Time
	portMapper   atomic.Pointer[portmap.Client]

	addressAccess          sync.RWMutex
	addresses              []netip.AddrPort
	addressesAt            time.Time
	lastPublishedAddresses []netip.AddrPort
	discovery              *addressDiscovery

	sessionAccess sync.Mutex
	sessionID     string
	ttl           int
}

func NewServer(options Options) (*Server, error) {
	controlClient, err := NewControlClient(options.ServerURL, options.Token, options.HTTPClient)
	if err != nil {
		return nil, err
	}
	if options.RealmID == "" {
		return nil, E.New("realm ID is required")
	}
	if len(options.STUNServers) == 0 {
		return nil, E.New("at least one STUN server is required")
	}
	if options.Resolver == nil {
		return nil, E.New("resolver is required")
	}
	if options.IPVersion != 0 && options.IPVersion != 4 && options.IPVersion != 6 {
		return nil, E.New("invalid IP version: ", options.IPVersion)
	}
	if options.IPVersion == 6 && options.PortMapping != nil {
		return nil, E.New("port mapping requires IPv4")
	}
	return &Server{
		options:       options,
		controlClient: controlClient,
		done:          make(chan struct{}),
		resetSignal:   make(chan *addressDiscovery, 1),
	}, nil
}

func (s *Server) Start(ctx context.Context, punchConn *PunchPacketConn, transport *quic.Transport) {
	punchConn.transport = transport
	s.punchConn = punchConn
	s.addressAccess.Lock()
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.addressAccess.Unlock()
	s.puncher = NewServerPuncher(s.ctx, punchConn)
	s.Reset()
	go s.run(s.ctx)
}

func (s *Server) Close() error {
	if s.cancel != nil {
		s.cancel()
		<-s.done
	}
	if s.puncher != nil {
		s.puncher.Close()
	}
	s.sessionAccess.Lock()
	sessionID := s.sessionID
	s.sessionAccess.Unlock()
	if sessionID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.controlClient.Deregister(ctx, s.options.RealmID, sessionID)
		cancel()
		return err
	}
	return nil
}

func (s *Server) run(ctx context.Context) {
	eventStreamDone := make(chan struct{})
	go func() {
		defer close(eventStreamDone)
		s.runEventStream(ctx)
	}()
	defer func() {
		if mapper := s.portMapper.Swap(nil); mapper != nil {
			mapper.Close()
		}
		<-eventStreamDone
		close(s.done)
	}()
	heartbeatInterval := time.Duration(s.ttl/2) * time.Second
	if heartbeatInterval < time.Second {
		heartbeatInterval = time.Second
	}
	heartbeatTimer := time.NewTimer(heartbeatInterval)
	defer heartbeatTimer.Stop()
	heartbeatCtx := ctx
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.mappingRetry:
			s.startPortMapping(heartbeatCtx)
		case <-heartbeatTimer.C:
			s.handleHeartbeat(heartbeatCtx)
			s.sessionAccess.Lock()
			heartbeatInterval = time.Duration(s.ttl/2) * time.Second
			s.sessionAccess.Unlock()
			if heartbeatInterval < time.Second {
				heartbeatInterval = time.Second
			}
			heartbeatTimer.Reset(heartbeatInterval)
		case discovery := <-s.resetSignal:
			heartbeatCtx = discovery.ctx
			s.handleReset(discovery)
			if !heartbeatTimer.Stop() {
				select {
				case <-heartbeatTimer.C:
				default:
				}
			}
			heartbeatTimer.Reset(heartbeatInterval)
		}
	}
}

func (s *Server) runEventStream(ctx context.Context) {
	sseBackoff := sseBackoffMin
	for {
		streamDone := make(chan struct{})
		if s.openEventStream(ctx, streamDone) {
			sseBackoff = sseBackoffMin
			select {
			case <-streamDone:
			case <-ctx.Done():
				return
			}
		} else if ctx.Err() != nil {
			return
		}
		s.options.Logger.Info("event stream disconnected, reconnecting in ", sseBackoff)
		select {
		case <-time.After(sseBackoff):
			sseBackoff = sseBackoff * 2
			if sseBackoff > sseBackoffMax {
				sseBackoff = sseBackoffMax
			}
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) openEventStream(ctx context.Context, streamDone chan struct{}) bool {
	s.sessionAccess.Lock()
	sessionID := s.sessionID
	s.sessionAccess.Unlock()
	if sessionID == "" {
		s.options.Logger.Debug("no session ID, deferring event stream")
		close(streamDone)
		return false
	}
	stream, err := s.controlClient.Events(ctx, s.options.RealmID, sessionID)
	if err != nil {
		if ctx.Err() == nil {
			s.options.Logger.Error(E.Cause(err, "open event stream"))
		}
		close(streamDone)
		return false
	}
	go s.readEvents(ctx, stream, streamDone)
	return true
}

func (s *Server) readEvents(ctx context.Context, stream *EventStream, streamDone chan struct{}) {
	defer func() {
		stream.Close()
		close(streamDone)
	}()
	for {
		event, err := stream.Next()
		if err != nil {
			if ctx.Err() == nil {
				s.options.Logger.Error(E.Cause(err, "read event stream"))
			}
			return
		}
		peerAddresses := event.Addresses
		if s.options.IPVersion != 0 {
			peerAddresses = common.Filter(peerAddresses, func(address netip.AddrPort) bool {
				return address.Addr().Is4() == (s.options.IPVersion == 4)
			})
		}
		metadata := event.PunchMetadata
		go s.postConnectResponse(metadata)
		go func() {
			result, punchErr := s.puncher.Respond(ctx, generateAttemptID(), peerAddresses, metadata)
			if punchErr != nil {
				if !E.IsClosedOrCanceled(punchErr) {
					s.options.Logger.Error(E.Cause(punchErr, "punch respond"))
				}
				return
			}
			s.options.Logger.Info("punch successful, peer: ", result.PeerAddr)
		}()
	}
}

func (s *Server) postConnectResponse(metadata PunchMetadata) {
	s.addressAccess.RLock()
	discovery := s.discovery
	s.addressAccess.RUnlock()
	select {
	case <-discovery.ctx.Done():
		return
	case <-discovery.ready:
	}
	addresses, err := s.connectAddresses(discovery)
	if discovery.ctx.Err() != nil {
		return
	}
	if err != nil {
		s.options.Logger.Warn(E.Cause(err, "connect STUN failed; using last-known addresses"))
	}
	s.sessionAccess.Lock()
	sessionID := s.sessionID
	s.sessionAccess.Unlock()
	if sessionID == "" || len(addresses) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(discovery.ctx, 4*time.Second)
	defer cancel()
	nonceHex := hex.EncodeToString(metadata.Nonce[:])
	err = s.controlClient.ConnectResponse(ctx, s.options.RealmID, sessionID, nonceHex, addresses)
	if err != nil && discovery.ctx.Err() == nil {
		s.options.Logger.Warn(E.Cause(err, "connect response post"))
	}
}

func (s *Server) mergeMappedAddress(addresses []netip.AddrPort) []netip.AddrPort {
	mapper := s.portMapper.Load()
	if mapper == nil {
		return addresses
	}
	externalAddr := mapper.Mapping().Address
	if !externalAddr.IsValid() || slices.Contains(addresses, externalAddr) {
		return addresses
	}
	return append(slices.Clip(addresses), externalAddr)
}

func (s *Server) cachedAddresses() []netip.AddrPort {
	s.addressAccess.RLock()
	defer s.addressAccess.RUnlock()
	if s.addresses == nil || time.Since(s.addressesAt) >= connectSTUNCacheTTL {
		return nil
	}
	return slices.Clone(s.addresses)
}

func (s *Server) connectAddresses(discovery *addressDiscovery) ([]netip.AddrPort, error) {
	ctx := discovery.ctx
	cached := s.cachedAddresses()
	if cached != nil {
		return s.mergeMappedAddress(cached), nil
	}
	value, err, _ := discovery.flight.Do("stun", func() (any, error) {
		recheck := s.cachedAddresses()
		if recheck != nil {
			return recheck, nil
		}
		if discovery.servers == nil {
			servers, resolveErr := ResolveSTUNServers(ctx, s.options.STUNServers, s.options.Resolver, s.options.IPVersion != 6, s.options.IPVersion != 4)
			if resolveErr != nil {
				return nil, resolveErr
			}
			discovery.servers = servers
		}
		fresh, discoverErr := DiscoverDemuxed(ctx, s.punchConn, discovery.servers)
		if discoverErr != nil {
			return nil, discoverErr
		}
		s.addressAccess.Lock()
		defer s.addressAccess.Unlock()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s.addresses = slices.Clone(fresh)
		s.addressesAt = time.Now()
		return fresh, nil
	})
	if err != nil {
		s.addressAccess.RLock()
		fallback := slices.Clone(s.addresses)
		s.addressAccess.RUnlock()
		if len(fallback) > 0 {
			return s.mergeMappedAddress(fallback), err
		}
		return nil, err
	}
	return s.mergeMappedAddress(value.([]netip.AddrPort)), nil
}

func (s *Server) handleHeartbeat(ctx context.Context) {
	s.sessionAccess.Lock()
	sessionID := s.sessionID
	s.sessionAccess.Unlock()
	if sessionID == "" {
		s.addressAccess.RLock()
		haveAddresses := len(s.addresses) > 0
		s.addressAccess.RUnlock()
		if haveAddresses {
			s.reRegister(ctx)
		}
		return
	}
	s.addressAccess.RLock()
	current := s.mergeMappedAddress(slices.Clone(s.addresses))
	var publish []netip.AddrPort
	if !slices.Equal(current, s.lastPublishedAddresses) {
		publish = current
	}
	s.addressAccess.RUnlock()
	ttl, err := s.controlClient.Heartbeat(ctx, s.options.RealmID, sessionID, publish)
	if err != nil {
		statusErr, isStatus := E.Cast[*StatusError](err)
		switch {
		case isStatus && (statusErr.StatusCode == 401 || statusErr.StatusCode == 404):
			s.options.Logger.Warn("session invalid, re-registering")
			s.reRegister(ctx)
		case isStatus && statusErr.StatusCode == 400:
			s.options.Logger.Error(E.Cause(err, "heartbeat fatal error"))
		default:
			s.options.Logger.Error(E.Cause(err, "heartbeat"))
		}
		return
	}
	s.sessionAccess.Lock()
	s.ttl = ttl
	s.sessionAccess.Unlock()
	if publish != nil {
		s.addressAccess.Lock()
		s.lastPublishedAddresses = publish
		s.addressAccess.Unlock()
	}
}

// Reset coalesces network-change notifications; multiple calls in quick succession collapse into one re-discovery.
func (s *Server) Reset() {
	s.addressAccess.Lock()
	defer s.addressAccess.Unlock()
	if s.ctx == nil || s.ctx.Err() != nil || len(s.resetSignal) != 0 {
		return
	}
	if s.discovery != nil {
		s.discovery.cancel()
	}
	discovery := &addressDiscovery{ready: make(chan struct{})}
	discovery.ctx, discovery.cancel = context.WithCancel(s.ctx)
	s.discovery = discovery
	s.resetSignal <- discovery
}

func (s *Server) handleReset(discovery *addressDiscovery) {
	s.options.Logger.Info("network reset, re-discovering")
	ctx := discovery.ctx
	previous := s.mappingRoute
	if s.options.PortMapping != nil {
		if mapper := s.portMapper.Swap(nil); mapper != nil {
			mapper.Close()
		}
		if mapper := s.startPortMapping(ctx); mapper != nil {
			err := mapper.WaitInitial(ctx)
			if err != nil && ctx.Err() == nil {
				s.options.Logger.Warn(E.Cause(err, "port mapping unavailable; continuing without it"))
			}
		}
	}
	s.addressAccess.Lock()
	if s.mappingRoute != previous {
		s.addresses = nil
	}
	s.addressesAt = time.Time{}
	s.addressAccess.Unlock()
	close(discovery.ready)
	if ctx.Err() != nil {
		return
	}
	_, err := s.connectAddresses(discovery)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		s.options.Logger.Warn(E.Cause(err, "STUN re-discovery on reset"))
		return
	}
	s.sessionAccess.Lock()
	haveSession := s.sessionID != ""
	s.sessionAccess.Unlock()
	if !haveSession {
		s.reRegister(ctx)
		return
	}
	s.handleHeartbeat(ctx)
}

func (s *Server) startPortMapping(ctx context.Context) *portmap.Client {
	s.mappingRetry = nil
	local := M.SocksaddrFromNet(s.punchConn.LocalAddr()).Unwrap().AddrPort()
	mapper, route, err := s.options.PortMapping.start(ctx, s.options.Logger, local)
	s.mappingRoute = route
	if err != nil {
		if ctx.Err() == nil {
			s.options.Logger.Warn(E.Cause(err, "start port mapping"))
			s.mappingRetry = time.After(time.Minute)
		}
		return nil
	}
	s.portMapper.Store(mapper)
	return mapper
}

func (s *Server) reRegister(ctx context.Context) {
	s.addressAccess.RLock()
	addresses := s.mergeMappedAddress(slices.Clone(s.addresses))
	s.addressAccess.RUnlock()
	registration, err := s.controlClient.Register(ctx, s.options.RealmID, addresses)
	if err != nil {
		s.options.Logger.Warn(E.Cause(err, "re-register"))
		return
	}
	s.sessionAccess.Lock()
	s.sessionID = registration.SessionID
	s.ttl = registration.TTL
	s.sessionAccess.Unlock()
	s.addressAccess.Lock()
	s.lastPublishedAddresses = addresses
	s.addressAccess.Unlock()
	s.options.Logger.Info("re-registered with control, session: ", registration.SessionID)
}

func generateAttemptID() string {
	var buffer [8]byte
	_, _ = rand.Read(buffer[:])
	return hex.EncodeToString(buffer[:])
}
