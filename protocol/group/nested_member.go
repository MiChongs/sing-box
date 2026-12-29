package group

import (
	"context"
	"crypto/sha256"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	_ adapter.Outbound                    = (*nestedMember)(nil)
	_ adapter.Lifecycle                   = (*nestedMember)(nil)
	_ adapter.OutboundWithMultiplex       = (*nestedMember)(nil)
	_ adapter.OutboundWithPreferredRoutes = (*nestedMember)(nil)
	_ adapter.InterfaceUpdateListener     = (*nestedMember)(nil)
	_ adapter.IdleConnectionKeeper        = (*nestedMember)(nil)
)

// nestedBuildRetryDelay keeps a member whose copy fails to build from
// rebuilding on every connection.
const nestedBuildRetryDelay = 5 * time.Second

// nestedMember is the exit <raw>@<group> of a nested group. Until a
// connection or probe needs it, it answers from the exit outbound (type,
// networks, preferred routes) and holds only the exit's encoded options.
type nestedMember struct {
	parent *Nested
	tag    string
	rawTag string
	raw    common.TypedValue[adapter.Outbound]

	// group: the exit is a group; each connection chains its current node.
	group bool
	// err: the exit cannot be chained; connections are refused with it.
	err error

	outboundType string
	content      []byte
	hash         [32]byte

	access     sync.Mutex
	scope      *adapter.Scope
	innerScope *adapter.Scope
	inner      common.TypedValue[adapter.Outbound]
	closed     bool
	failure    error
	failedAt   time.Time
}

func (m *nestedMember) Type() string {
	if m.group {
		if leaf, err := m.leaf(nil, N.NetworkTCP); err == nil {
			return leaf.Type()
		}
	}
	return m.raw.Load().Type()
}

func (m *nestedMember) Tag() string {
	return m.tag
}

func (m *nestedMember) Network() []string {
	return m.raw.Load().Network()
}

func (m *nestedMember) Dependencies() []string {
	return nil
}

// sameExit reports whether raw still describes this member's exit, so the
// member and the copy it built can be kept.
func (m *nestedMember) sameExit(raw adapter.Outbound) bool {
	if raw == nil || raw.Tag() != m.rawTag {
		return false
	}
	_, isGroup := raw.(adapter.OutboundGroup)
	if m.group || isGroup {
		return m.group == isGroup
	}
	options, loaded := m.parent.findOutboundOption(raw.Tag())
	if m.err != nil {
		return !loaded
	}
	if !loaded || options.Type != m.outboundType {
		return false
	}
	content, err := json.Marshal(options.Options)
	if err != nil {
		return false
	}
	return sha256.Sum256(append([]byte(options.Type+"\x00"), content...)) == m.hash
}

func (m *nestedMember) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	m.access.Lock()
	defer m.access.Unlock()
	if m.scope == nil {
		m.scope = scope
		scope.Add(func() error {
			m.close()
			return nil
		})
	}
	return nil
}

func (m *nestedMember) close() {
	m.access.Lock()
	m.closed = true
	innerScope := m.innerScope
	m.innerScope = nil
	m.inner.Store(nil)
	m.access.Unlock()
	if innerScope != nil {
		innerScope.Close()
	}
}

// outbound returns the copy of the exit that dials through the entry,
// building and starting it on first use.
func (m *nestedMember) outbound() (adapter.Outbound, error) {
	if inner := m.inner.Load(); inner != nil {
		return inner, nil
	}
	if m.err != nil {
		return nil, m.err
	}
	m.access.Lock()
	defer m.access.Unlock()
	if inner := m.inner.Load(); inner != nil {
		return inner, nil
	}
	if m.closed {
		return nil, net.ErrClosed
	}
	if m.scope == nil {
		return nil, E.New("nested member [", m.tag, "] is not started")
	}
	if m.failure != nil && time.Since(m.failedAt) < nestedBuildRetryDelay {
		return nil, m.failure
	}
	inner, innerScope, err := m.build()
	if err != nil {
		m.failure, m.failedAt = err, time.Now()
		m.parent.logger.Error(err)
		return nil, err
	}
	m.failure = nil
	m.innerScope = innerScope
	m.inner.Store(inner)
	return inner, nil
}

func (m *nestedMember) build() (adapter.Outbound, *adapter.Scope, error) {
	parent := m.parent
	options, loaded := parent.registry.CreateOptions(m.outboundType)
	if !loaded {
		return nil, nil, E.New("nested member [", m.tag, "]: unknown outbound type: ", m.outboundType)
	}
	err := json.UnmarshalContext(parent.ctx, m.content, options)
	if err != nil {
		return nil, nil, E.Cause(err, "nested member [", m.tag, "]: decode options")
	}
	wrapper, isWrapper := options.(option.DialerOptionsWrapper)
	if !isWrapper {
		return nil, nil, E.New("nested member [", m.tag, "]: outbound type ", m.outboundType, " does not dial through a detour")
	}
	dialerOptions := wrapper.TakeDialerOptions()
	if dialerOptions.Detour.Tag != "" && dialerOptions.Detour.Tag != parent.detour {
		parent.logger.Debug("nested member [", m.tag, "]: detour [", dialerOptions.Detour.Tag, "] of [", m.rawTag, "] is replaced by [", parent.detour, "]")
	}
	dialerOptions.Detour = option.OutboundReference{Tag: parent.detour}
	wrapper.ReplaceDialerOptions(dialerOptions)
	inner, err := parent.registry.CreateOutbound(parent.ctx, parent.router, parent.logger, m.tag, m.outboundType, options)
	if err != nil {
		return nil, nil, E.Cause(err, "nested member [", m.tag, "]: create outbound")
	}
	innerScope := adapter.NewScope(m.scope.Context(), parent.logger)
	if lifecycle, isLifecycle := inner.(adapter.Lifecycle); isLifecycle {
		for _, stage := range adapter.ListStartStages {
			err = lifecycle.Start(stage, innerScope)
			if err != nil {
				innerScope.Close()
				return nil, nil, E.Cause(err, "nested member [", m.tag, "]: ", stage)
			}
		}
	}
	return inner, innerScope, nil
}

// leaf resolves a group exit to the node it currently uses.
func (m *nestedMember) leaf(metadata *adapter.InboundContext, network string) (adapter.Outbound, error) {
	current := m.raw.Load()
	for range 32 {
		group, isGroup := current.(adapter.OutboundGroup)
		if !isGroup {
			return current, nil
		}
		if _, isDialing := group.(adapter.DialingOutboundGroup); isDialing {
			return nil, E.New("nested member [", m.tag, "]: group [", group.Tag(), "] picks its node while dialing and cannot be chained")
		}
		if connectionGroup, isConnectionGroup := group.(adapter.ConnectionOutboundGroup); isConnectionGroup && metadata != nil {
			selectionMetadata := *metadata
			selectionMetadata.Network = network
			current = connectionGroup.SelectConnection(&selectionMetadata)
		} else {
			current = group.Selected(network)
		}
		if current == nil {
			return nil, E.New("nested member [", m.tag, "]: group [", group.Tag(), "] has no node for ", network)
		}
	}
	return nil, E.New("nested member [", m.tag, "]: group nesting is too deep")
}

// target is the outbound a connection through this member dials.
func (m *nestedMember) target(ctx context.Context, network string) (adapter.Outbound, error) {
	err := m.parent.checkDetourAvailable()
	if err != nil {
		return nil, err
	}
	if !m.group {
		return m.outbound()
	}
	metadata := adapter.ContextFrom(ctx)
	leaf, err := m.leaf(metadata, network)
	if err != nil {
		return nil, err
	}
	target, err := m.parent.chainFor(leaf)
	if err != nil {
		return nil, err
	}
	adapter.RecordGroupDial(ctx, m.tag, leaf)
	return target, nil
}

func (m *nestedMember) DialThroughGroup() {}

func (m *nestedMember) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	target, err := m.target(ctx, N.NetworkName(network))
	if err != nil {
		return nil, err
	}
	return target.DialContext(ctx, network, destination)
}

func (m *nestedMember) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	target, err := m.target(ctx, N.NetworkUDP)
	if err != nil {
		return nil, err
	}
	return target.ListenPacket(ctx, destination)
}

func (m *nestedMember) MultiplexEnabled() bool {
	multiplex, isMultiplex := m.raw.Load().(adapter.OutboundWithMultiplex)
	return isMultiplex && multiplex.MultiplexEnabled()
}

func (m *nestedMember) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	routes, withRoutes := m.raw.Load().(adapter.OutboundWithPreferredRoutes)
	return withRoutes && routes.PreferredDomain(metadata, domain)
}

func (m *nestedMember) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	routes, withRoutes := m.raw.Load().(adapter.OutboundWithPreferredRoutes)
	return withRoutes && routes.PreferredAddress(metadata, address)
}

// The copy is not registered with the outbound manager, so the network and
// idle connection notifications the manager's outbounds get are passed on.

func (m *nestedMember) InterfaceUpdated(ctx context.Context) {
	if listener, isListener := m.inner.Load().(adapter.InterfaceUpdateListener); isListener {
		listener.InterfaceUpdated(ctx)
	}
}

func (m *nestedMember) SetKeepIdleConnections(keep bool) {
	if keeper, isKeeper := m.inner.Load().(adapter.IdleConnectionKeeper); isKeeper {
		keeper.SetKeepIdleConnections(keep)
	}
}

func (m *nestedMember) CloseIdleConnections() {
	if keeper, isKeeper := m.inner.Load().(adapter.IdleConnectionKeeper); isKeeper {
		keeper.CloseIdleConnections()
	}
}
