package easytier

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	corehost "github.com/easytier/easytier/easytier-go"
	"github.com/easytier/easytier/easytier-go/platform"
)

// packetIngressBatch is the largest batch of device packets handed to an
// instance in one guest turn.
const packetIngressBatch = 64

// packetBatches recycles the packet slices passed to SendPackets.
var packetBatches = sync.Pool{New: func() any {
	batch := make([][]byte, 0, packetIngressBatch)
	return &batch
}}

// hostAccess serializes creation of core hosts: compiling the embedded core
// peaks at about 100MB of heap, and wazero lazily initializes process-wide
// state without synchronization.
var hostAccess sync.Mutex

// The core host is restarted when it stops on its own: the library never
// restarts an instance, and a trapped guest may leave the shared module
// unusable, so recovery recreates the whole host. With the compiled core
// cached that takes about 100ms.
const (
	hostRestartMinimumDelay = time.Second
	hostRestartMaximumDelay = time.Minute
	// A host that ran this long failed for a new reason; it is restarted
	// with the minimum delay again.
	hostStableDuration = time.Minute
)

const (
	hostStarting int32 = iota
	hostRunning
	hostFailed
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.FlowOutboundDomainResolver  = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.EasyTierEndpointOptions](registry, C.TypeEasyTier, NewEndpoint)
}

// Endpoint joins EasyTier networks through an embedded core. It runs the
// instance described by the local options and, when configured, every
// instance an EasyTier Web configuration server assigns to this machine. All
// instances share one device; packets are dispatched by address and route.
type Endpoint struct {
	endpoint.Adapter
	ctx                  context.Context
	cancel               context.CancelFunc
	router               adapter.Router
	logger               log.ContextLogger
	dnsRouter            adapter.DNSRouter
	innerDNSQueryOptions adapter.DNSQueryOptions
	tcpConcurrent        dialer.TCPConcurrentPolicy
	services             platform.Services
	localName            string
	localConfig          string
	localAddress         addressConfig
	localMappings        []proxyMapping
	localDNSZone         string
	webOptions           *corehost.WebClientOptions
	mtu                  uint32
	deviceOptions        *device.Options
	device               device.Device
	stateAccess          sync.Mutex
	deviceStarted        atomic.Bool
	deviceAddresses      []netip.Prefix
	instances            []*attachedInstance
	snapshot             atomic.Pointer[routingSnapshot]
	dnsTable             atomic.Pointer[magicDNSTable]
	dnsTransport         atomic.Pointer[DNSTransport]
	// hostState and hostErr describe the current host attempt. stateNotify
	// is closed and replaced, under stateAccess, whenever they or the
	// routing snapshot change.
	hostState         atomic.Int32
	hostErr           atomic.Pointer[error]
	stateNotify       chan struct{}
	done              chan struct{}
	proxyNATAccess    sync.Mutex
	proxyNATListeners map[uint16]*proxyNATListener
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.EasyTierEndpointOptions) (adapter.Endpoint, error) {
	if options.NetworkName == "" && options.Web == nil {
		return nil, E.New("missing network_name or web")
	}
	address, err := parseAddress(options.Address)
	if err != nil {
		return nil, E.Cause(err, "parse address")
	}
	mtu := options.MTU
	if mtu == 0 {
		mtu = defaultMTU
	}
	var (
		localConfig   string
		localMappings []proxyMapping
	)
	if options.NetworkName != "" {
		localConfig, err = buildConfig(options, address, mtu)
		if err != nil {
			return nil, err
		}
		localMappings, err = parseProxyNetworks(options.ProxyNetworks)
		if err != nil {
			return nil, err
		}
	} else if len(options.ProxyNetworks) > 0 || len(options.PortForwards) > 0 || len(options.Peers) > 0 || len(options.Listeners) > 0 || len(options.Address) > 0 || options.TLDDNSZone != "" {
		return nil, E.New("network options require network_name")
	}
	localDNSZone, err := parseDNSZone(options.TLDDNSZone)
	if err != nil {
		return nil, E.Cause(err, "tld_dns_zone")
	}
	webOptions, err := newWebClientOptions(ctx, options, tag)
	if err != nil {
		return nil, err
	}
	innerDNSQueryOptions, err := dialer.NewInnerDNSQueryOptions(ctx, options.InnerDomainResolver)
	if err != nil {
		return nil, E.Cause(err, "inner domain resolver")
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:   ctx,
		Options:   options.DialerOptions,
		NewDialer: true,
	})
	if err != nil {
		return nil, err
	}
	defaultDialer, _ := outboundDialer.(*dialer.DefaultDialer)
	underlayDNSQueryOptions, err := dialer.NewDNSQueryOptions(ctx, options.DomainResolver, true)
	if err != nil {
		return nil, err
	}
	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	ctx, cancel := context.WithCancel(ctx)
	ep := &Endpoint{
		Adapter:              endpoint.NewAdapterWithDialerOptions(C.TypeEasyTier, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		ctx:                  ctx,
		cancel:               cancel,
		router:               router,
		logger:               logger,
		dnsRouter:            dnsRouter,
		innerDNSQueryOptions: innerDNSQueryOptions,
		localName:            options.NetworkName,
		localConfig:          localConfig,
		localAddress:         address,
		localMappings:        localMappings,
		localDNSZone:         localDNSZone,
		webOptions:           webOptions,
		mtu:                  mtu,
		stateNotify:          make(chan struct{}),
		done:                 make(chan struct{}),
		proxyNATListeners:    make(map[uint16]*proxyNATListener),
	}
	ep.tcpConcurrent = dialer.NewTCPConcurrentPolicy(ctx, options.TCPConcurrent)
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	sockets := &socketFactory{
		endpoint:        ep,
		dialer:          outboundDialer,
		defaultDialer:   defaultDialer,
		networkManager:  networkManager,
		listenerControl: dialer.AppendEBPFSelfBypass(networkManager, nil),
	}
	ep.services = platform.Services{
		Sockets: sockets,
		DNS: &dnsResolver{
			router:  dnsRouter,
			options: underlayDNSQueryOptions,
		},
		Environment: sockets,
	}
	ep.snapshot.Store(newRoutingSnapshot(nil))
	ep.dnsTable.Store(ep.newDNSTable(nil))
	udpTimeout := time.Duration(options.UDPTimeout)
	if udpTimeout == 0 {
		udpTimeout = C.UDPTimeout
	}
	gso := options.System
	if options.GSO != nil {
		gso = *options.GSO
	}
	ep.deviceOptions = &device.Options{
		Context:         ctx,
		Logger:          logger,
		System:          options.System,
		GSO:             gso,
		Handler:         ep,
		UDPTimeout:      udpTimeout,
		ICMPTimeout:     C.ICMPTimeout,
		UDPMapping:      tun.NATMapping(options.UDPMapping),
		UDPFiltering:    tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:       options.UDPNATMax,
		InterfaceFinder: service.FromContext[adapter.NetworkManager](ctx).InterfaceFinder(),
		Name:            options.Name,
		NamePrefix:      "easytier",
		MTU:             mtu,
		SourceAddress: func(destination netip.Addr) netip.Addr {
			return ep.snapshot.Load().sourceAddress(destination)
		},
		Configuration: device.Configuration{
			MTU: mtu,
		},
	}
	return ep, nil
}

func (e *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		e.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(e.ctx)
		tunnelDevice, err := device.New(*e.deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(tunnelDevice.Close)
		tunnelDevice.SetPacketWriter(e.writePacketBuffers)
		e.device = tunnelDevice
		e.deviceOptions = nil
		if e.localAddress.inet4.IsValid() {
			// Start the device early so that L3 flows have their
			// addresses while the core is still being compiled.
			e.stateAccess.Lock()
			err = e.applyDeviceAddressesLocked(e.localAddress.prefixes())
			e.stateAccess.Unlock()
			if err != nil {
				return err
			}
		}
	case adapter.StartStatePostStart:
		// Compiling the embedded core takes seconds, so instances are
		// brought up in the background and outbound dials wait for them.
		go e.run()
		scope.Add(e.close)
	}
	return nil
}

func (e *Endpoint) close() error {
	e.cancel()
	<-e.done
	return nil
}

func (e *Endpoint) run() {
	defer close(e.done)
	e.superviseHost(e.runHost, hostRestartMinimumDelay)
}

// superviseHost runs hosts until the endpoint closes, restarting a stopped
// host after an exponentially growing delay.
func (e *Endpoint) superviseHost(runHost func() error, minimumDelay time.Duration) {
	delay := minimumDelay
	for {
		e.setHostState(hostStarting, nil)
		started := time.Now()
		err := runHost()
		if e.ctx.Err() != nil {
			break
		}
		if err == nil {
			err = E.New("EasyTier host stopped")
		}
		if time.Since(started) >= hostStableDuration {
			delay = minimumDelay
		}
		e.setHostState(hostFailed, err)
		e.logger.Error(err, ", restarting in ", delay)
		timer := time.NewTimer(delay)
		select {
		case <-e.ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
		if e.ctx.Err() != nil {
			break
		}
		delay = min(delay*2, hostRestartMaximumDelay)
	}
	e.setHostState(hostFailed, net.ErrClosed)
}

func (e *Endpoint) setHostState(state int32, err error) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	e.hostState.Store(state)
	if err != nil {
		e.hostErr.Store(&err)
	} else {
		e.hostErr.Store(nil)
	}
	e.notifyStateLocked()
}

func (e *Endpoint) notifyStateLocked() {
	close(e.stateNotify)
	e.stateNotify = make(chan struct{})
}

// runHost runs one core host until the endpoint closes or the host can no
// longer serve its configuration, which it reports as an error.
func (e *Endpoint) runHost() error {
	compileCtx, closeCache := e.coreCompileContext(e.ctx)
	defer closeCache()
	hostAccess.Lock()
	host, err := corehost.New(compileCtx, corehost.Options{Platform: e.services})
	hostAccess.Unlock()
	if err != nil {
		return E.Cause(err, "create EasyTier host")
	}
	defer closeWithTimeout(host.Close)

	var local *attachedInstance
	if e.localConfig != "" {
		instance, startErr := e.startLocalInstance(host)
		if startErr != nil {
			if e.webOptions == nil {
				return startErr
			}
			e.logger.Error(startErr)
		} else {
			local = e.attachInstance(instance, e.localName, false, e.localAddress, e.localMappings)
			defer local.close()
		}
	}
	if e.webOptions != nil {
		var localInstance *corehost.Instance
		if local != nil {
			localInstance = local.instance
		}
		return e.runWebClient(host, localInstance, local)
	}
	e.setHostState(hostRunning, nil)
	select {
	case <-e.ctx.Done():
		return nil
	case <-local.done:
		return E.New("EasyTier network ", e.localName, " stopped")
	}
}

func (e *Endpoint) startLocalInstance(host *corehost.Host) (*corehost.Instance, error) {
	instance, err := host.CreateInstanceTOML(e.ctx, e.Tag(), "", e.localConfig)
	if err != nil {
		return nil, E.Cause(err, "create EasyTier instance")
	}
	err = instance.Start(e.ctx)
	if err != nil {
		closeWithTimeout(instance.Close)
		return nil, E.Cause(err, "start EasyTier instance")
	}
	e.logger.Info("started network ", e.localName)
	return instance, nil
}

func closeWithTimeout(closer func(ctx context.Context) error) {
	ctx, cancel := context.WithTimeout(context.Background(), C.StopTimeout)
	defer cancel()
	_ = closer(ctx)
}

func (e *Endpoint) detachInstance(instance *attachedInstance) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	e.instances = slices.DeleteFunc(e.instances, func(it *attachedInstance) bool {
		return it == instance
	})
	err := e.updateDeviceLocked()
	if err != nil {
		e.logger.Error(err)
	}
}

// updateDeviceLocked publishes a new routing snapshot and moves the device to
// the addresses of the configured instances.
func (e *Endpoint) updateDeviceLocked() error {
	snapshot := newRoutingSnapshot(e.instances)
	e.snapshot.Store(snapshot)
	e.dnsTable.Store(e.newDNSTable(e.instances))
	e.notifyStateLocked()
	if len(snapshot.localAddresses) == 0 {
		return nil
	}
	return e.applyDeviceAddressesLocked(snapshot.localAddresses)
}

func (e *Endpoint) applyDeviceAddressesLocked(addresses []netip.Prefix) error {
	if e.deviceStarted.Load() && slices.Equal(e.deviceAddresses, addresses) {
		return nil
	}
	err := e.device.UpdateConfiguration(device.Configuration{
		MTU:     e.mtu,
		Address: addresses,
	})
	if err != nil {
		return E.Cause(err, "update device configuration")
	}
	e.deviceAddresses = addresses
	if !e.deviceStarted.Load() {
		err = e.device.Start()
		if err != nil {
			return E.Cause(err, "start device")
		}
		e.deviceStarted.Store(true)
	}
	return nil
}

// waitReady waits up to the TCP timeout for a configured instance while the
// host is starting or running, and fails at once while it waits to restart.
func (e *Endpoint) waitReady(ctx context.Context) error {
	if len(e.snapshot.Load().instances) > 0 {
		return nil
	}
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	for {
		e.stateAccess.Lock()
		notify := e.stateNotify
		e.stateAccess.Unlock()
		if len(e.snapshot.Load().instances) > 0 {
			return nil
		}
		if e.hostState.Load() == hostFailed {
			if err := e.hostErr.Load(); err != nil {
				return E.Cause(*err, "EasyTier endpoint is not running")
			}
			return E.New("EasyTier endpoint is not running")
		}
		select {
		case <-notify:
		case <-waitCtx.Done():
			if e.hostState.Load() == hostRunning {
				return E.New("no EasyTier instance is running")
			}
			return E.New("EasyTier endpoint is not ready yet")
		}
	}
}

// MemoryTun may queue packets past the return of WriteInboundBuffers. The
// device owns each copy, while loopEgress returns the originals to EasyTier.
func (e *Endpoint) writeInbound(packets [][]byte, packetBuffers []*buf.Buffer) {
	if !e.deviceStarted.Load() {
		return
	}
	for i, packet := range packets {
		packetBuffers[i] = buf.As(packet).ToOwned()
	}
	err := e.device.WriteInboundBuffers(packetBuffers)
	if err != nil {
		e.logger.Trace(E.Cause(err, "write inbound packets"))
	}
}

// writePacketBuffers dispatches packets leaving the device to the instance
// owning their source or destination. Consecutive packets of one instance are
// submitted in one guest turn, and the guest has copied them when
// SendPackets returns.
func (e *Endpoint) writePacketBuffers(packetBuffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(packetBuffers)
	snapshot := e.snapshot.Load()
	if len(snapshot.instances) == 0 {
		return E.New("no EasyTier instance is running")
	}
	batchPointer := packetBatches.Get().(*[][]byte)
	batch := (*batchPointer)[:0]
	var batchInstance *attachedInstance
	for _, packetBuffer := range packetBuffers {
		packet := packetBuffer.Bytes()
		source, destination, valid := packetAddresses(packet)
		if !valid {
			continue
		}
		instance := snapshot.outgoingInstance(source, destination)
		if instance == nil {
			continue
		}
		if instance != batchInstance || len(batch) == packetIngressBatch {
			e.sendPackets(batchInstance, batch)
			clear(batch)
			batch = batch[:0]
			batchInstance = instance
		}
		batch = append(batch, packet)
	}
	e.sendPackets(batchInstance, batch)
	clear(batch)
	*batchPointer = batch[:0]
	packetBatches.Put(batchPointer)
	return nil
}

func (e *Endpoint) sendPackets(instance *attachedInstance, packets [][]byte) {
	if instance == nil || len(packets) == 0 {
		return
	}
	err := instance.instance.SendPackets(instance.ctx, packets)
	if err != nil && instance.ctx.Err() == nil {
		e.logger.Trace(E.Cause(err, instance.logPrefix(), "send packets"))
	}
}

func (e *Endpoint) WritePackets(packets [][]byte) error {
	return e.writePacketBuffers(common.Map(packets, func(packet []byte) *buf.Buffer {
		packetBuffer := buf.NewSize(len(packet))
		common.Must1(packetBuffer.Write(packet))
		return packetBuffer
	}))
}

func (e *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return e.device.PortAddresses()
}

func (e *Endpoint) PortMTU() uint32 {
	return e.device.PortMTU()
}

func (e *Endpoint) UpstreamPort() any {
	return e.device
}

func (e *Endpoint) AttachReturn(returnPath tun.Return) error {
	return e.device.AttachReturn(returnPath)
}

func (e *Endpoint) DetachReturn(returnPath tun.Return) error {
	return e.device.DetachReturn(returnPath)
}

// PreMatchFlow forwards flows at L3 only towards destinations of the primary
// instance: L3 flows are translated to the device's primary addresses, which
// other instances do not own.
func (e *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	snapshot := e.snapshot.Load()
	if len(snapshot.instances) > 1 && snapshot.destinationInstance(destination) != snapshot.primary() {
		return adapter.PreMatchContinue
	}
	return adapter.PreMatchFlow
}

func (e *Endpoint) FlowDomainResolveOptions() adapter.DNSQueryOptions {
	return e.innerDNSQueryOptions
}

func (e *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	snapshot := e.snapshot.Load()
	if snapshot.isLocalAddress(destination.Addr()) {
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	metadata := adapter.InboundContext{Inbound: e.Tag(), InboundType: e.Type()}
	if realAddress, mapped := snapshot.translateMapped(destination.Addr()); mapped {
		realDestination := netip.AddrPortFrom(realAddress, destination.Port())
		verdict := adapter.JudgeFlow(e.router, metadata, network, source, realDestination, firstPacket)
		if verdict.Action == tun.ActionFlow && !verdict.Destination.IsValid() {
			verdict.Destination = realDestination
		}
		return verdict
	}
	return adapter.JudgeFlow(e.router, metadata, network, source, destination, firstPacket)
}

func (e *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(e.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	e.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	e.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

// rewriteInboundDestination returns the destination to route for traffic
// arriving from a peer: the loopback address for this node's own addresses
// and the real address for a mapped proxy network.
func (e *Endpoint) rewriteInboundDestination(destination M.Socksaddr) (M.Socksaddr, bool) {
	snapshot := e.snapshot.Load()
	if snapshot.isLocalAddress(destination.Addr) {
		destination.Addr = loopbackAddressFor(destination.Addr)
		return destination, true
	}
	if realAddress, mapped := snapshot.translateMapped(destination.Addr); mapped {
		destination.Addr = realAddress
		return destination, true
	}
	return destination, false
}

func (e *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if e.snapshot.Load().isLocalAddress(destination.Addr) {
		if listener := e.proxyNATListenerFor(destination.Port); listener != nil {
			proxyConn := &proxyNATConn{
				Conn:       conn,
				localAddr:  net.TCPAddrFromAddrPort(destination.Unwrap().AddrPort()),
				remoteAddr: net.TCPAddrFromAddrPort(source.Unwrap().AddrPort()),
			}
			if onClose != nil {
				proxyConn.onClose = N.OnceClose(onClose)
			}
			if !listener.deliver(proxyConn) {
				_ = proxyConn.Close()
			}
			return
		}
	}
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	if rewritten, changed := e.rewriteInboundDestination(destination); changed {
		metadata.OriginDestination = destination
		destination = rewritten
	}
	metadata.Destination = destination
	e.logger.InfoContext(ctx, "inbound connection from ", source)
	e.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	e.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (e *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	if rewritten, changed := e.rewriteInboundDestination(destination); changed {
		metadata.OriginDestination = destination
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), destination, rewritten)
		destination = rewritten
	}
	metadata.Destination = destination
	e.logger.InfoContext(ctx, "inbound packet connection from ", source)
	e.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	e.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	err := e.waitReady(ctx)
	if err != nil {
		return nil, err
	}
	if destination.IsDomain() {
		destinationAddresses, lookupErr := e.lookupDomain(ctx, destination.Fqdn)
		if lookupErr != nil {
			return nil, lookupErr
		}
		return dialer.DialSerialConcurrent(ctx, e.tcpConcurrent, e.device, network, destination, destinationAddresses)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return e.device.DialContext(ctx, network, destination)
}

// DialParallel dials route-resolved addresses through the tunnel and races
// them with dns.tcp_concurrent.
func (e *Endpoint) DialParallel(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	err := e.waitReady(ctx)
	if err != nil {
		return nil, err
	}
	return dialer.DialSerialConcurrent(ctx, e.tcpConcurrent, e.device, network, destination, destinationAddresses)
}

func (e *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	err := e.waitReady(ctx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsDomain() {
		destinationAddresses, lookupErr := e.lookupDomain(ctx, destination.Fqdn)
		if lookupErr != nil {
			return nil, netip.Addr{}, lookupErr
		}
		packetConn, destinationAddress, listenErr := N.ListenSerial(ctx, e.device, destination, destinationAddresses)
		if listenErr != nil {
			return nil, netip.Addr{}, listenErr
		}
		return iponly.NewPacketConn(e.logger, packetConn), destinationAddress, nil
	}
	packetConn, err := e.device.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return iponly.NewPacketConn(e.logger, packetConn), destination.Addr, nil
	}
	return iponly.NewPacketConn(e.logger, packetConn), netip.Addr{}, nil
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := e.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

// PreferredDomain reports Magic DNS names when an EasyTier DNS server is
// attached to the endpoint.
func (e *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	transport := e.dnsTransport.Load()
	if transport == nil {
		return false
	}
	return e.dnsTable.Load().preferred(domain, transport.acceptSearchDomain)
}

// lookupDomain resolves a destination domain. Magic DNS names are answered
// from the endpoint's own records when an EasyTier DNS server is attached;
// other names go through the DNS router.
func (e *Endpoint) lookupDomain(ctx context.Context, domain string) ([]netip.Addr, error) {
	if transport := e.dnsTransport.Load(); transport != nil {
		addresses, handled, err := e.dnsTable.Load().lookup(domain, transport.acceptSearchDomain)
		if handled {
			if err != nil {
				return nil, err
			}
			addresses = filterAddresses(addresses, e.innerDNSQueryOptions.Strategy)
			if len(addresses) == 0 {
				return nil, E.New("EasyTier Magic DNS: no address for ", domain, " with strategy ", e.innerDNSQueryOptions.Strategy)
			}
			return addresses, nil
		}
	}
	return e.dnsRouter.Lookup(ctx, domain, e.innerDNSQueryOptions)
}

// newDNSTable collects the Magic DNS zones and records of the instances. The
// zone of the local network is claimed before its instance is up, so early
// queries are answered instead of leaking to other servers.
func (e *Endpoint) newDNSTable(instances []*attachedInstance) *magicDNSTable {
	var zones []string
	if e.localConfig != "" {
		zones = append(zones, e.localDNSZone)
	}
	hostLists := make([][]magicDNSHost, 0, len(instances))
	for _, instance := range instances {
		state := instance.state.Load()
		zones = append(zones, state.dnsZone)
		hostLists = append(hostLists, state.dnsHosts)
	}
	return newMagicDNSTable(zones, hostLists...)
}

// PreferredAddress reports destinations inside the EasyTier networks: virtual
// subnets, peers and the proxy networks they advertise. The local subnets are
// known before the core is up, so early connections wait for it instead of
// taking another route.
func (e *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	if e.snapshot.Load().preferred(address) {
		return true
	}
	return slices.ContainsFunc(e.localAddress.prefixes(), func(prefix netip.Prefix) bool {
		return prefix.Masked().Contains(address)
	})
}
