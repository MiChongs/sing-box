package provider

import (
	"context"
	"errors"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/batch"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

type Adapter struct {
	ctx             context.Context
	outbound        adapter.OutboundManager
	endpoint        adapter.EndpointManager
	router          adapter.Router
	logFactory      log.Factory
	logger          log.ContextLogger
	providerType    string
	providerTag     string
	outboundsAccess sync.RWMutex
	outbounds       []adapter.Outbound
	outboundsByTag  map[string]adapter.Outbound
	ticker          *time.Ticker
	checking        atomic.Bool
	history         adapter.URLTestHistoryStorage
	callbackAccess  sync.Mutex
	callbacks       list.List[adapter.ProviderUpdateCallback]

	link     string
	enabled  bool
	timeout  time.Duration
	interval time.Duration

	udp *udpHealthCheck

	// dns answers for the nodes when provider_domain_resolver is enabled.
	dns              *providerDNS
	dnsUseNameserver bool
	// subscription is set for local / remote providers: their nodes come
	// from subscription content or its cache, whose resolvers may name DNS
	// servers this box does not have.
	subscription bool
	// nodeResolver is the domain_resolver override_dialer gives the nodes.
	nodeResolver *option.DomainResolveOptions
}

// udpHealthCheck probes the real UDP support of the provider nodes on every
// health check round.
type udpHealthCheck struct {
	server  M.Socksaddr
	domain  string
	timeout time.Duration
	ttl     time.Duration
}

func newUDPHealthCheck(options *option.ProviderUDPHealthCheckOptions, interval time.Duration) *udpHealthCheck {
	if options == nil || !options.Enabled {
		return nil
	}
	serverString := options.Server
	if serverString == "" {
		serverString = urltest.DefaultUDPTestServer
	}
	server := M.ParseSocksaddr(serverString)
	if server.Port == 0 {
		server.Port = 53
	}
	domain := options.Domain
	if domain == "" {
		domain = urltest.DefaultUDPTestDomain
	}
	timeout := time.Duration(options.Timeout)
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	ttl := time.Duration(options.TTL)
	if ttl == 0 {
		// survives two missed rounds before falling back to "unknown"
		ttl = 3 * interval
	}
	return &udpHealthCheck{server: server, domain: domain, timeout: timeout, ttl: ttl}
}

func NewAdapter(ctx context.Context, router adapter.Router, outbound adapter.OutboundManager, endpoint adapter.EndpointManager, logFactory log.Factory, logger log.ContextLogger, providerTag string, providerType string, options option.ProviderHealthCheckOptions) Adapter {
	timeout := time.Duration(options.Timeout)
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	interval := time.Duration(options.Interval)
	if interval == 0 {
		interval = 10 * time.Minute
	}
	if interval < time.Minute {
		interval = time.Minute
	}
	return Adapter{
		ctx:          ctx,
		outbound:     outbound,
		endpoint:     endpoint,
		router:       router,
		logFactory:   logFactory,
		logger:       logger,
		providerType: providerType,
		providerTag:  providerTag,

		enabled:  options.Enabled,
		link:     options.URL,
		timeout:  timeout,
		interval: interval,
		udp:      newUDPHealthCheck(options.UDP, interval),
	}
}

func (a *Adapter) Start() error {
	a.history = service.FromContext[adapter.URLTestHistoryStorage](a.ctx)
	if a.history == nil {
		// Fallback to context-pointer (upstream alpha34 layout) or new storage.
		if hp := service.PtrFromContext[urltest.HistoryStorage](a.ctx); hp != nil {
			a.history = hp
		} else {
			a.history = urltest.NewHistoryStorage()
		}
	}
	if a.enabled || a.udp != nil {
		a.ticker = time.NewTicker(a.interval)
		go a.loopCheck()
	}
	return nil
}

func (a *Adapter) Type() string {
	return a.providerType
}

func (a *Adapter) Tag() string {
	return a.providerTag
}

func (a *Adapter) Outbounds() []adapter.Outbound {
	a.outboundsAccess.RLock()
	defer a.outboundsAccess.RUnlock()
	return a.outbounds
}

func (a *Adapter) Outbound(tag string) (adapter.Outbound, bool) {
	a.outboundsAccess.RLock()
	defer a.outboundsAccess.RUnlock()
	if a.outboundsByTag == nil {
		return nil, false
	}
	detour, ok := a.outboundsByTag[tag]
	return detour, ok
}

func (a *Adapter) resolveOutboundTags(newOpts []option.Outbound) []string {
	tags := make([]string, len(newOpts))
	seen := make(map[string]bool)
	for i, opt := range newOpts {
		var baseTag string
		if opt.Tag != "" {
			baseTag = F.ToString(a.providerTag, "/", opt.Tag)
		} else {
			baseTag = F.ToString(a.providerTag, "/", i)
		}
		tag := baseTag
		for n := 2; seen[tag]; n++ {
			tag = F.ToString(baseTag, " (", n, ")")
		}
		if tag != baseTag {
			a.logger.Warn("duplicate outbound tag ", baseTag, " in provider, renamed to ", tag)
		}
		seen[tag] = true
		tags[i] = tag
	}
	return tags
}

func (a *Adapter) UpdateOutbounds(oldOpts []option.Outbound, newOpts []option.Outbound) {
	a.repairDomainResolvers(newOpts, nil)
	newTags := a.resolveOutboundTags(newOpts)
	var (
		oldOptByTag    = make(map[string]option.Outbound)
		outbounds      = make([]adapter.Outbound, 0, len(newOpts))
		outboundsByTag = make(map[string]adapter.Outbound)
	)
	for _, opt := range oldOpts {
		oldOptByTag[opt.Tag] = opt
	}
	a.removeUseless(newTags)
	for i, opt := range newOpts {
		tag := newTags[i]
		outbound, exist := a.outbound.Outbound(tag)
		if !exist || !reflect.DeepEqual(opt, oldOptByTag[opt.Tag]) {
			err := a.outbound.Create(
				adapter.WithContext(a.ctx, &adapter.InboundContext{
					Outbound: tag,
				}),
				a.router,
				a.logFactory.NewLogger(F.ToString("outbound/", opt.Type, "[", tag, "]")),
				tag,
				opt.Type,
				opt.Options,
			)
			if err != nil {
				a.logger.Warn(err, " in ", tag, ", skip create this outbound")
				continue
			}
			outbound, _ = a.outbound.Outbound(tag)
		}
		outbounds = append(outbounds, outbound)
		outboundsByTag[tag] = outbound
	}
	a.outboundsAccess.Lock()
	a.outbounds = outbounds
	a.outboundsByTag = outboundsByTag
	a.outboundsAccess.Unlock()
	if (a.enabled || a.udp != nil) && a.history != nil {
		go a.HealthCheck(a.ctx)
	}
}

func (a *Adapter) HealthCheck(ctx context.Context) (map[string]uint16, error) {
	if a.ticker != nil {
		a.ticker.Reset(a.interval)
	}
	return a.healthcheck(ctx)
}

func (a *Adapter) RegisterCallback(callback adapter.ProviderUpdateCallback) *list.Element[adapter.ProviderUpdateCallback] {
	a.callbackAccess.Lock()
	defer a.callbackAccess.Unlock()
	return a.callbacks.PushBack(callback)
}

func (a *Adapter) UnregisterCallback(element *list.Element[adapter.ProviderUpdateCallback]) {
	a.callbackAccess.Lock()
	defer a.callbackAccess.Unlock()
	a.callbacks.Remove(element)
}

func (a *Adapter) UpdateGroups() {
	a.callbackAccess.Lock()
	callbacks := make([]adapter.ProviderUpdateCallback, 0, a.callbacks.Len())
	for element := a.callbacks.Front(); element != nil; element = element.Next() {
		callbacks = append(callbacks, element.Value)
	}
	a.callbackAccess.Unlock()
	for _, callback := range callbacks {
		callback(a.providerTag)
	}
}

func (a *Adapter) Close() error {
	if a.ticker != nil {
		a.ticker.Stop()
	}
	defer a.closeProviderDNS()
	a.outboundsAccess.Lock()
	outbounds := a.outbounds
	a.outbounds = nil
	a.outboundsAccess.Unlock()
	var err error
	for _, ob := range outbounds {
		if _, isEndpoint := a.endpoint.Get(ob.Tag()); isEndpoint {
			if err2 := a.removeEndpoint(ob.Tag()); err2 != nil {
				err = E.Append(err, err2, func(err error) error {
					return E.Cause(err, "close endpoint [", ob.Tag(), "]")
				})
			}
		} else {
			if err2 := a.removeOutbound(ob.Tag()); err2 != nil {
				err = E.Append(err, err2, func(err error) error {
					return E.Cause(err, "close outbound [", ob.Tag(), "]")
				})
			}
		}
	}
	return err
}

func (a *Adapter) loopCheck() {
	a.healthcheck(a.ctx)
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-a.ticker.C:
			a.healthcheck(a.ctx)
		}
	}
}

func (a *Adapter) healthcheck(ctx context.Context) (map[string]uint16, error) {
	result := make(map[string]uint16)
	if a.checking.Swap(true) {
		return result, nil
	}
	defer a.checking.Store(false)
	a.outboundsAccess.RLock()
	outbounds := make([]adapter.Outbound, len(a.outbounds))
	copy(outbounds, a.outbounds)
	a.outboundsAccess.RUnlock()
	b, _ := batch.New(ctx, batch.WithConcurrencyNum[any](10))
	var (
		resultAccess sync.Mutex
		udpChanged   atomic.Bool
	)
	checked := make(map[string]bool)
	for _, detour := range outbounds {
		tag := detour.Tag()
		if checked[tag] {
			continue
		}
		checked[tag] = true
		b.Go(tag, func() (any, error) {
			if a.enabled {
				ctx, cancel := context.WithTimeout(a.ctx, a.timeout)
				t, err := urltest.URLTest(ctx, a.link, detour)
				cancel()
				if err != nil {
					a.logger.Debug("outbound ", tag, " unavailable: ", err)
					a.history.DeleteURLTestHistory(tag)
				} else {
					a.logger.Debug("outbound ", tag, " available: ", t, "ms")
					a.history.StoreURLTestHistory(tag, &adapter.URLTestHistory{
						Time:  time.Now(),
						Delay: t,
					})
					resultAccess.Lock()
					result[tag] = t
					resultAccess.Unlock()
				}
			}
			if a.udp != nil && a.udpCheck(detour) {
				udpChanged.Store(true)
			}
			return nil, nil
		})
	}
	b.Wait()
	if udpChanged.Load() {
		// groups filtering on network: udp drop or restore members
		a.UpdateGroups()
	}
	return result, nil
}

// udpCheck probes one outbound and reports whether its UDP availability, as
// groups see it, changed.
func (a *Adapter) udpCheck(detour adapter.Outbound) bool {
	udpHistory, isUDP := a.history.(adapter.UDPTestHistoryStorage)
	if !isUDP || !common.Contains(detour.Network(), N.NetworkUDP) {
		return false
	}
	tag := detour.Tag()
	now := time.Now()
	wasFailed := udpHistory.LoadUDPTestHistory(tag).Failed(now)
	ctx, cancel := context.WithTimeout(a.ctx, a.udp.timeout)
	delay, err := urltest.UDPTest(ctx, detour, a.udp.server, a.udp.domain)
	cancel()
	if a.ctx.Err() != nil {
		// closing, not a verdict on the node
		return false
	}
	now = time.Now()
	history := &adapter.UDPTestHistory{Time: now, Expire: now.Add(a.udp.ttl), Delay: delay}
	if err != nil {
		history.Error = err.Error()
	}
	udpHistory.StoreUDPTestHistory(tag, history)
	isFailed := history.Failed(now)
	if isFailed != wasFailed {
		if isFailed {
			a.logger.Info("outbound ", tag, " does not relay UDP: ", err)
		} else {
			a.logger.Info("outbound ", tag, " relays UDP again: ", delay, "ms")
		}
	} else if err != nil {
		a.logger.Debug("outbound ", tag, " UDP unavailable: ", err)
	} else {
		a.logger.Debug("outbound ", tag, " UDP available: ", delay, "ms")
	}
	return isFailed != wasFailed
}

func (a *Adapter) RewriteDetourForProvider(opts []option.Outbound) {
	tagMapping := make(map[string]string)
	for _, opt := range opts {
		if opt.Tag != "" {
			tagMapping[opt.Tag] = F.ToString(a.providerTag, "/", opt.Tag)
		}
	}
	for _, opt := range opts {
		if dialerWrapper, ok := opt.Options.(option.DialerOptionsWrapper); ok {
			dialerOptions := dialerWrapper.TakeDialerOptions()
			if newDetour, found := tagMapping[dialerOptions.Detour.Tag]; found {
				dialerOptions.Detour.Tag = newDetour
				dialerWrapper.ReplaceDialerOptions(dialerOptions)
			}
		}
	}
}

func (a *Adapter) RewriteDetourForProviderEndpoints(opts []option.Endpoint) {
	tagMapping := make(map[string]string)
	for _, opt := range opts {
		if opt.Tag != "" {
			tagMapping[opt.Tag] = F.ToString(a.providerTag, "/", opt.Tag)
		}
	}
	for _, opt := range opts {
		if dialerWrapper, ok := opt.Options.(option.DialerOptionsWrapper); ok {
			dialerOptions := dialerWrapper.TakeDialerOptions()
			if newDetour, found := tagMapping[dialerOptions.Detour.Tag]; found {
				dialerOptions.Detour.Tag = newDetour
				dialerWrapper.ReplaceDialerOptions(dialerOptions)
			}
		}
	}
}

func (a *Adapter) resolveEndpointTags(newOpts []option.Endpoint) []string {
	tags := make([]string, len(newOpts))
	seen := make(map[string]bool)
	for i, opt := range newOpts {
		var baseTag string
		if opt.Tag != "" {
			baseTag = F.ToString(a.providerTag, "/", opt.Tag)
		} else {
			baseTag = F.ToString(a.providerTag, "/endpoint-", i)
		}
		tag := baseTag
		for n := 2; seen[tag]; n++ {
			tag = F.ToString(baseTag, " (", n, ")")
		}
		if tag != baseTag {
			a.logger.Warn("duplicate endpoint tag ", baseTag, " in provider, renamed to ", tag)
		}
		seen[tag] = true
		tags[i] = tag
	}
	return tags
}

func (a *Adapter) UpdateEndpoints(oldOpts []option.Endpoint, newOpts []option.Endpoint) {
	a.repairDomainResolvers(nil, newOpts)
	newTags := a.resolveEndpointTags(newOpts)
	var (
		oldOptByTag = make(map[string]option.Endpoint)
		endpoints   []adapter.Outbound
	)
	for _, opt := range oldOpts {
		oldOptByTag[opt.Tag] = opt
	}
	a.removeUselessEndpoints(newTags)
	for i, opt := range newOpts {
		tag := newTags[i]
		ep, exist := a.endpoint.Get(tag)
		if !exist || !reflect.DeepEqual(opt, oldOptByTag[opt.Tag]) {
			err := a.endpoint.Create(
				adapter.WithContext(a.ctx, &adapter.InboundContext{
					Outbound: tag,
				}),
				a.router,
				a.logFactory.NewLogger(F.ToString("endpoint/", opt.Type, "[", tag, "]")),
				tag,
				opt.Type,
				opt.Options,
			)
			if err != nil {
				a.logger.Warn(err, " in ", tag, ", skip create this endpoint")
				continue
			}
			ep, _ = a.endpoint.Get(tag)
		}
		endpoints = append(endpoints, ep)
	}
	a.outboundsAccess.Lock()
	a.outbounds = append(a.outbounds, endpoints...)
	if a.outboundsByTag == nil {
		a.outboundsByTag = make(map[string]adapter.Outbound)
	}
	for _, ep := range endpoints {
		a.outboundsByTag[ep.Tag()] = ep
	}
	a.outboundsAccess.Unlock()
}

func (a *Adapter) removeUselessEndpoints(newTags []string) {
	exists := make(map[string]bool)
	for _, tag := range newTags {
		exists[tag] = true
	}
	a.outboundsAccess.RLock()
	snap := make([]adapter.Outbound, len(a.outbounds))
	copy(snap, a.outbounds)
	a.outboundsAccess.RUnlock()
	var remaining []adapter.Outbound
	var toDelete []string
	for _, ob := range snap {
		if _, isEndpoint := a.endpoint.Get(ob.Tag()); isEndpoint && !exists[ob.Tag()] {
			if err := a.removeEndpoint(ob.Tag()); err != nil {
				a.logger.Error(err, "close endpoint [", ob.Tag(), "]")
			}
			toDelete = append(toDelete, ob.Tag())
			continue
		}
		remaining = append(remaining, ob)
	}
	a.outboundsAccess.Lock()
	for _, tag := range toDelete {
		delete(a.outboundsByTag, tag)
	}
	a.outbounds = remaining
	a.outboundsAccess.Unlock()
}

func (a *Adapter) removeUseless(newTags []string) {
	a.outboundsAccess.RLock()
	if len(a.outbounds) == 0 {
		a.outboundsAccess.RUnlock()
		return
	}
	exists := make(map[string]bool)
	for _, tag := range newTags {
		exists[tag] = true
	}
	snap := make([]adapter.Outbound, len(a.outbounds))
	copy(snap, a.outbounds)
	a.outboundsAccess.RUnlock()
	for _, opt := range snap {
		if !exists[opt.Tag()] {
			if err := a.removeOutbound(opt.Tag()); err != nil {
				a.logger.Error(err, "close outbound [", opt.Tag(), "]")
			}
		}
	}
}

// removeOutbound and removeEndpoint drop provider members while the box is
// running, through the managers' runtime removal.
func (a *Adapter) removeOutbound(tag string) error {
	remover, loaded := a.outbound.(adapter.RuntimeComponentRemover)
	if !loaded {
		return E.New("outbound manager does not support runtime removal")
	}
	return remover.Remove(tag)
}

func (a *Adapter) removeEndpoint(tag string) error {
	remover, loaded := a.endpoint.(adapter.RuntimeComponentRemover)
	if !loaded {
		return E.New("endpoint manager does not support runtime removal")
	}
	return remover.Remove(tag)
}

// EnableProviderDNS prepares the dialer overrides of a subscription
// provider: when provider_domain_resolver is enabled it registers the
// provider DNS server and points the nodes at it. memberDialer carries the
// override_dialer dial fields the subscription DNS servers dial with. Call it
// from the provider constructor, last.
func (a *Adapter) EnableProviderDNS(overrideDialer *option.OverrideDialerOptions, memberDialer option.DialerOptions) (*option.OverrideDialerOptions, error) {
	a.subscription = true
	if overrideDialer == nil {
		return nil, nil
	}
	a.nodeResolver = overrideDialer.DomainResolver
	if !overrideDialer.ProviderDomainResolver.IsEnabled() {
		return overrideDialer, nil
	}
	options := overrideDialer.ProviderDomainResolver
	transport, err := newProviderDNS(a.ctx, a.logFactory, a.providerTag, options, overrideDialer.DomainResolver, memberDialer)
	if err != nil {
		return nil, err
	}
	adder, loaded := transport.manager.(adapter.DNSTransportAdder)
	if !loaded {
		return nil, E.New("DNS transport manager does not support provider DNS")
	}
	err = adder.AddTransport(transport)
	if err != nil {
		return nil, E.Cause(err, "register provider DNS")
	}
	a.dns = transport
	a.dnsUseNameserver = options.NameserverEnabled()
	effective := *overrideDialer
	var domainResolver option.DomainResolveOptions
	if overrideDialer.DomainResolver != nil {
		// keep timeout / cache / client_subnet, the server moves to the fallback
		domainResolver = *overrideDialer.DomainResolver
	}
	domainResolver.Server = transport.Tag()
	if options.OutboundStrategy != option.DomainStrategy(C.DomainStrategyAsIS) {
		domainResolver.Strategy = options.OutboundStrategy
	}
	effective.DomainResolver = &domainResolver
	a.nodeResolver = &domainResolver
	return &effective, nil
}

// ProviderDNSUseNameserver reports whether the subscription's general DNS
// servers stand in when it names none for its nodes.
func (a *Adapter) ProviderDNSUseNameserver() bool {
	return a.dnsUseNameserver
}

// ProviderDNSEnabled reports whether the subscription DNS servers are used.
func (a *Adapter) ProviderDNSEnabled() bool {
	return a.dns != nil
}

// UpdateDNSServers replaces the subscription DNS servers behind the provider
// DNS server. It does nothing when provider_domain_resolver is disabled.
func (a *Adapter) UpdateDNSServers(servers []option.DNSServerOptions) {
	if a.dns == nil {
		return
	}
	a.dns.Update(servers)
}

func (a *Adapter) closeProviderDNS() {
	if a.dns == nil {
		return
	}
	a.dns.close()
	remover, loaded := a.dns.manager.(adapter.RuntimeComponentRemover)
	if loaded {
		if err := remover.Remove(a.dns.Tag()); err != nil && !errors.Is(err, os.ErrInvalid) {
			a.logger.Error(E.Cause(err, "close provider DNS"))
		}
	}
}

// repairDomainResolvers points node resolvers naming a DNS server this box
// does not have at the current override_dialer resolver (or drops them).
// Such resolvers come from a cache written while provider_domain_resolver
// was enabled, a cache written under another provider tag sharing the same
// path, or a sing-box subscription naming its own DNS servers; the node would
// otherwise fail to be created.
func (a *Adapter) repairDomainResolvers(outbounds []option.Outbound, endpoints []option.Endpoint) {
	if !a.subscription {
		return
	}
	manager := service.FromContext[adapter.DNSTransportManager](a.ctx)
	if manager == nil {
		return
	}
	repair := func(tag string, options any) {
		wrapper, isWrapper := options.(option.DialerOptionsWrapper)
		if !isWrapper {
			return
		}
		dialerOptions := wrapper.TakeDialerOptions()
		if dialerOptions.DomainResolver == nil || dialerOptions.DomainResolver.Server == "" {
			return
		}
		if _, loaded := manager.Transport(dialerOptions.DomainResolver.Server); loaded {
			return
		}
		missing := dialerOptions.DomainResolver.Server
		if a.nodeResolver != nil && a.nodeResolver.Server != "" {
			resolver := *a.nodeResolver
			dialerOptions.DomainResolver = &resolver
		} else {
			dialerOptions.DomainResolver = nil
		}
		wrapper.ReplaceDialerOptions(dialerOptions)
		a.logger.Debug("node ", tag, ": DNS server ", missing, " not found, use the provider resolver")
	}
	for _, outbound := range outbounds {
		repair(outbound.Tag, outbound.Options)
	}
	for _, endpoint := range endpoints {
		repair(endpoint.Tag, endpoint.Options)
	}
}
