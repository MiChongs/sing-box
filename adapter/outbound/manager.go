package outbound

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

var (
	_ adapter.OutboundManager         = (*Manager)(nil)
	_ adapter.RuntimeComponentRemover = (*Manager)(nil)
	_ adapter.OutboundAdder           = (*Manager)(nil)
)

type Manager struct {
	// referenceTracker is taken from the context of the first Create.
	referenceTracker    adapter.DomainResolverReferenceTracker
	registry            adapter.OutboundRegistry
	endpoint            adapter.EndpointManager
	defaultReference    option.OutboundReference
	references          map[referenceKey]*referenceBinding
	pending             []*referenceBinding
	sortedOutbounds     []adapter.Outbound
	access              sync.RWMutex
	outbounds           []adapter.Outbound
	outboundByTag       map[string]adapter.Outbound
	outboundOptionByTag map[string]option.Outbound
	defaultOutbound     adapter.Outbound
	// scope is set once the manager starts; outbounds created after that
	// (outbound providers) are started through it as runtime outbounds.
	scope   *adapter.Scope
	runtime map[adapter.Outbound]struct{}
}

func NewManager(registry adapter.OutboundRegistry, endpoint adapter.EndpointManager, defaultReference option.OutboundReference) *Manager {
	return &Manager{
		registry:            registry,
		endpoint:            endpoint,
		defaultReference:    defaultReference,
		references:          make(map[referenceKey]*referenceBinding),
		outboundByTag:       make(map[string]adapter.Outbound),
		outboundOptionByTag: make(map[string]option.Outbound),
		runtime:             make(map[adapter.Outbound]struct{}),
	}
}

func (m *Manager) Initialize(defaultOutboundFallback func() (adapter.Outbound, error)) error {
	m.access.Lock()
	defer m.access.Unlock()
	defaultTag := m.defaultReference.Tag
	if len(m.defaultReference.Parameters) > 0 {
		m.registerReference(m.defaultReference, &defaultTag)
	}
	if defaultTag == "" && m.defaultOutbound == nil {
		directOutbound, err := defaultOutboundFallback()
		if err != nil {
			return E.Cause(err, "create direct outbound for fallback")
		}
		m.outbounds = append(m.outbounds, directOutbound)
		m.outboundByTag[directOutbound.Tag()] = directOutbound
		m.defaultOutbound = directOutbound
	}
	if len(m.pending) > 0 {
		err := m.resolveReferences()
		if err != nil {
			return err
		}
	}
	if defaultTag != "" && m.defaultOutbound == nil {
		defaultOutbound, loaded := m.lookup(defaultTag)
		if !loaded {
			return E.New("default outbound not found: ", defaultTag)
		}
		m.defaultOutbound = defaultOutbound
	}
	sortedOutbounds, err := sortOutbounds(slices.Concat(m.outbounds, common.Map(m.endpoint.Endpoints(), func(it adapter.Endpoint) adapter.Outbound { return it })))
	if err != nil {
		return err
	}
	m.sortedOutbounds = sortedOutbounds
	return nil
}

func (m *Manager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	m.access.Lock()
	m.scope = scope
	// Runtime outbounds were already started through every stage on creation.
	outbounds := common.Filter(m.outbounds, func(it adapter.Outbound) bool {
		_, isRuntime := m.runtime[it]
		return !isRuntime
	})
	m.access.Unlock()
	sortedOutbounds, err := sortOutbounds(slices.Concat(outbounds, common.Map(m.endpoint.Endpoints(), func(it adapter.Endpoint) adapter.Outbound { return it })))
	if err != nil {
		return err
	}
	for _, outbound := range sortedOutbounds {
		if endpoint, isEndpoint := outbound.(adapter.Endpoint); isEndpoint {
			if stage == adapter.StartStateStart {
				err = m.endpoint.StartEndpoint(endpoint)
				if err != nil {
					return err
				}
			}
			continue
		}
		lifecycle, isLifecycle := outbound.(adapter.Lifecycle)
		if !isLifecycle {
			continue
		}
		name := "outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
		err = scope.Start(name, lifecycle, stage)
		if err != nil {
			return err
		}
	}
	return nil
}

func sortOutbounds(outbounds []adapter.Outbound) ([]adapter.Outbound, error) {
	sortedOutbounds := make([]adapter.Outbound, 0, len(outbounds))
	sorted := make(map[string]bool)
	for {
		canContinue := false
	sortOne:
		for _, outboundToSort := range outbounds {
			outboundTag := outboundToSort.Tag()
			if sorted[outboundTag] {
				continue
			}
			dependencies := outboundToSort.Dependencies()
			for _, dependency := range dependencies {
				if !sorted[dependency] {
					continue sortOne
				}
			}
			sorted[outboundTag] = true
			canContinue = true
			sortedOutbounds = append(sortedOutbounds, outboundToSort)
		}
		if len(sorted) == len(outbounds) {
			break
		}
		if canContinue {
			continue
		}
		currentOutbound := common.Find(outbounds, func(it adapter.Outbound) bool {
			return !sorted[it.Tag()]
		})
		var lintOutbound func(oTree []string, oCurrent adapter.Outbound) error
		lintOutbound = func(oTree []string, oCurrent adapter.Outbound) error {
			problemOutboundTag := common.Find(oCurrent.Dependencies(), func(it string) bool {
				return !sorted[it]
			})
			if common.Contains(oTree, problemOutboundTag) {
				return E.New("circular outbound dependency: ", strings.Join(oTree, " -> "), " -> ", problemOutboundTag)
			}
			problemOutbound := common.Find(outbounds, func(it adapter.Outbound) bool {
				return it.Tag() == problemOutboundTag
			})
			if problemOutbound == nil {
				return E.New("dependency[", problemOutboundTag, "] not found for outbound[", oCurrent.Tag(), "]")
			}
			return lintOutbound(append(oTree, problemOutboundTag), problemOutbound)
		}
		return nil, lintOutbound([]string{currentOutbound.Tag()}, currentOutbound)
	}
	return sortedOutbounds, nil
}

func (m *Manager) Outbounds() []adapter.Outbound {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.outbounds
}

func (m *Manager) Outbound(tag string) (adapter.Outbound, bool) {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.lookup(tag)
}

func (m *Manager) lookup(tag string) (adapter.Outbound, bool) {
	if outbound, found := m.outboundByTag[tag]; found {
		return outbound, true
	}
	return m.endpoint.Get(tag)
}

func (m *Manager) Default() adapter.Outbound {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.defaultOutbound
}

func (m *Manager) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, inboundType string, options any) error {
	if tag == "" {
		return os.ErrInvalid
	}
	outbound, err := m.registry.CreateOutbound(ctx, router, logger, tag, inboundType, options)
	if err != nil {
		return err
	}
	err = m.add(tag, outbound, false)
	if err != nil {
		return err
	}
	m.access.Lock()
	if m.outboundByTag[tag] == outbound {
		m.outboundOptionByTag[tag] = option.Outbound{Type: inboundType, Tag: tag, Options: options}
	}
	if m.referenceTracker == nil {
		m.referenceTracker = service.FromContext[adapter.DomainResolverReferenceTracker](ctx)
	}
	referenceTracker := m.referenceTracker
	m.access.Unlock()
	if referenceTracker != nil {
		referenceTracker.UpdateDomainResolvers(tag, false, options)
	}
	return nil
}

// OutboundOption returns the options an outbound was created with through Create
// (static outbounds and provider nodes), so groups such as nested can derive
// variants of it.
func (m *Manager) OutboundOption(tag string) (option.Outbound, bool) {
	m.access.RLock()
	defer m.access.RUnlock()
	options, found := m.outboundOptionByTag[tag]
	return options, found
}

// RegisterOutbound adds an outbound built by a group at runtime (nested shadow
// outbounds), replacing one with the same tag.
func (m *Manager) RegisterOutbound(outbound adapter.Outbound) error {
	return m.AddOutbound(outbound)
}

// UnregisterOutbound removes a runtime outbound; a missing tag is not an error.
func (m *Manager) UnregisterOutbound(tag string) error {
	m.access.RLock()
	_, loaded := m.outboundByTag[tag]
	m.access.RUnlock()
	if !loaded {
		return nil
	}
	return m.Remove(tag)
}

// AddOutbound registers an outbound its owner constructed itself (the region
// views of a smart-loadbalance group). Going through Create from inside a
// constructor would re-enter the registry, which holds its lock while a
// constructor runs. Before the manager starts, a duplicate tag is an error;
// afterwards the outbound is started as a runtime outbound and replaces any
// outbound with the same tag. A generated outbound only becomes the default
// outbound when route.final names it: owners register it before themselves,
// so it must not take the "first outbound" default from its owner.
func (m *Manager) AddOutbound(outbound adapter.Outbound) error {
	if outbound == nil || outbound.Tag() == "" {
		return os.ErrInvalid
	}
	return m.add(outbound.Tag(), outbound, true)
}

func (m *Manager) add(tag string, outbound adapter.Outbound, generated bool) error {
	var err error
	m.access.Lock()
	scope := m.scope
	_, loaded := m.outboundByTag[tag]
	m.access.Unlock()
	if scope == nil {
		if loaded {
			return E.New("duplicate outbound tag: ", tag)
		}
	} else if lifecycle, isLifecycle := outbound.(adapter.Lifecycle); isLifecycle {
		// Start before swapping, so a replaced outbound keeps serving until
		// its successor is ready.
		err = adapter.StartRuntimeComponent(scope, "outbound/"+outbound.Type()+"["+tag+"]", lifecycle)
		if err != nil {
			return err
		}
	}
	m.access.Lock()
	replaced := m.outboundByTag[tag]
	if replaced != nil {
		m.outbounds = common.Filter(m.outbounds, func(it adapter.Outbound) bool {
			return it != replaced
		})
		delete(m.runtime, replaced)
	}
	m.outbounds = append(m.outbounds, outbound)
	m.outboundByTag[tag] = outbound
	delete(m.outboundOptionByTag, tag)
	if scope != nil {
		m.runtime[outbound] = struct{}{}
	}
	if (len(m.defaultReference.Parameters) == 0 && (tag == m.defaultReference.Tag || (!generated && m.defaultReference.Tag == "" && m.defaultOutbound == nil))) || (replaced != nil && m.defaultOutbound == replaced) {
		m.defaultOutbound = outbound
	}
	m.access.Unlock()
	if replaced != nil {
		return adapter.CloseRuntimeComponent(scope, replaced)
	}
	return nil
}

// Remove drops an outbound while the box is running (outbound providers).
func (m *Manager) Remove(tag string) error {
	m.access.Lock()
	outbound, loaded := m.outboundByTag[tag]
	if !loaded {
		m.access.Unlock()
		return os.ErrInvalid
	}
	delete(m.outboundByTag, tag)
	delete(m.outboundOptionByTag, tag)
	delete(m.runtime, outbound)
	m.outbounds = common.Filter(m.outbounds, func(it adapter.Outbound) bool {
		return it != outbound
	})
	if m.defaultOutbound == outbound {
		m.defaultOutbound = nil
		if len(m.outbounds) > 0 {
			m.defaultOutbound = m.outbounds[0]
		}
	}
	scope := m.scope
	referenceTracker := m.referenceTracker
	m.access.Unlock()
	if referenceTracker != nil {
		referenceTracker.RemoveDomainResolvers(tag, false)
	}
	return adapter.CloseRuntimeComponent(scope, outbound)
}
