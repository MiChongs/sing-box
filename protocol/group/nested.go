package group

import (
	"context"
	"crypto/sha256"
	"net"
	"slices"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterNested(registry *outbound.Registry) {
	outbound.Register[option.NestedOutboundOptions](registry, C.TypeNested, NewNested)
}

var (
	_ adapter.Outbound              = (*Nested)(nil)
	_ adapter.OutboundGroup         = (*Nested)(nil)
	_ adapter.Referrer              = (*Nested)(nil)
	_ adapter.PreMatchOutboundGroup = (*Nested)(nil)
	_ adapter.Lifecycle             = (*Nested)(nil)
)

// Nested is a selector whose members dial through detour: each connection
// goes to the entry (detour) first, then to the selected exit.
//
// Every exit gets a member outbound <exit>@<group>, registered with the
// outbound manager so that dashboards, URL tests and the connection list see
// the chained path. A member is only a description of the chain: the outbound
// that actually dials (a copy of the exit with detour set to the entry) is
// built on the first connection or probe through it, so a provider with
// hundreds of nodes costs one copy per node that is used, not per node listed.
//
// A member that is itself a group follows that group's selection on every
// connection, chaining whichever node the group currently uses.
type Nested struct {
	*Selector
	router     adapter.Router
	registry   adapter.OutboundRegistry
	detour     string
	directTags []string
	blocked    *nestedBlocked

	scope       *adapter.Scope
	memberLock  sync.Mutex
	members     map[string]*nestedMember
	chainLock   sync.Mutex
	leafChains  map[string]*nestedMember
	chainClosed bool
}

func NewNested(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.NestedOutboundOptions) (adapter.Outbound, error) {
	if options.Detour == "" {
		return nil, E.New("missing detour in nested outbound: ", tag)
	}
	if options.Detour == tag {
		return nil, E.New("circular detour in nested outbound: ", tag)
	}
	registry := service.FromContext[adapter.OutboundRegistry](ctx)
	if registry == nil {
		return nil, E.New("missing outbound registry in context")
	}
	selector, err := NewSelector(ctx, router, logger, tag, options.SelectorOutboundOptions)
	if err != nil {
		return nil, err
	}
	return &Nested{
		Selector:   selector.(*Selector),
		router:     router,
		registry:   registry,
		detour:     options.Detour,
		directTags: selector.(*Selector).tags,
		blocked:    &nestedBlocked{tag: nestedFallbackTag},
		members:    make(map[string]*nestedMember),
		leafChains: make(map[string]*nestedMember),
	}, nil
}

const nestedFallbackTag = "Compatible"

func (n *Nested) Type() string {
	return C.TypeNested
}

// Detour returns the tag of the entry outbound.
func (n *Nested) Detour() string {
	return n.detour
}

func (n *Nested) Dependencies() []string {
	dependencies := slices.Clone(n.directTags)
	if !slices.Contains(dependencies, n.detour) {
		dependencies = append(dependencies, n.detour)
	}
	return dependencies
}

func (n *Nested) References() ([]string, []string) {
	references, dnsServers := n.Selector.References()
	if !slices.Contains(references, n.detour) {
		references = append(references, n.detour)
	}
	return references, dnsServers
}

func (n *Nested) memberTag(rawTag string) string {
	return rawTag + "@" + n.Tag()
}

func (n *Nested) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	n.providerAccess.Lock()
	defer n.providerAccess.Unlock()

	if _, loaded := n.outbound.Outbound(n.detour); !loaded {
		return E.New("detour outbound not found: ", n.detour)
	}
	n.scope = scope

	if n.useAllProviders {
		var providerTags []string
		for _, p := range n.provider.Providers() {
			providerTags = append(providerTags, p.Tag())
			n.providers[p.Tag()] = p
		}
		n.providerTags = providerTags
	} else {
		for i, tag := range n.providerTags {
			p, loaded := n.provider.Get(tag)
			if !loaded {
				return E.New("outbound provider ", i, " not found: ", tag)
			}
			n.providers[tag] = p
		}
	}
	if len(n.directTags)+len(n.providerTags) == 0 {
		return E.New("missing outbound and provider tags")
	}

	rawOutbounds := make([]adapter.Outbound, 0, len(n.directTags))
	for i, tag := range n.directTags {
		detour, loaded := n.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		rawOutbounds = append(rawOutbounds, detour)
	}
	if len(rawOutbounds) == 0 {
		fallback, loaded := n.outbound.Outbound(nestedFallbackTag)
		if !loaded {
			return E.New("fallback outbound not found: ", nestedFallbackTag)
		}
		rawOutbounds = append(rawOutbounds, fallback)
	}

	tags, outboundByTag, err := n.syncMembers(rawOutbounds)
	if err != nil {
		return err
	}
	selected, err := n.outboundSelect(outboundByTag, tags)
	if err != nil {
		return err
	}
	n.stateAccess.Lock()
	n.tags, n.outbounds = tags, outboundByTag
	n.selected.Store(selected)
	n.stateAccess.Unlock()

	scope.Add(n.Close)
	for _, providerTag := range n.providerTags {
		p := n.providers[providerTag]
		element := p.RegisterCallback(n.onProviderUpdated)
		scope.Add(func() error { p.UnregisterCallback(element); return nil })
	}
	return nil
}

func (n *Nested) onProviderUpdated(tag string) error {
	n.providerAccess.Lock()
	_, rawOutbounds, outboundsCache, err := collectProviderOutbounds(
		tag,
		n.directTags,
		n.outbound,
		n.providers,
		n.providerTags,
		n.outboundsCache,
		n.filter,
	)
	if err != nil {
		n.providerAccess.Unlock()
		return E.Cause(err, n.Tag())
	}
	tags, outboundByTag, err := n.syncMembers(rawOutbounds)
	if err != nil {
		n.providerAccess.Unlock()
		return E.Cause(err, n.Tag())
	}
	n.stateAccess.Lock()
	selected, err := n.outboundSelect(outboundByTag, tags)
	if err != nil {
		n.stateAccess.Unlock()
		n.providerAccess.Unlock()
		return err
	}
	n.tags, n.outbounds, n.outboundsCache = tags, outboundByTag, outboundsCache
	previous := n.selected.Swap(selected)
	n.stateAccess.Unlock()
	n.providerAccess.Unlock()

	n.pruneLeafChains()
	if previous != selected {
		n.interruptGroup.Interrupt(n.interruptExternalConnections)
		if n.history != nil {
			n.history.NotifyUpdated()
		}
	}
	return nil
}

// syncMembers maps the raw exits to member outbounds, reusing a member while
// its exit is the same outbound or has the same options, and registers the
// new members. Members whose exit left the group are unregistered, which
// closes the outbounds they built. The returned map also holds each member
// under its exit's tag, so a selection stored or requested by the plain tag
// still resolves.
func (n *Nested) syncMembers(rawOutbounds []adapter.Outbound) ([]string, map[string]adapter.Outbound, error) {
	n.memberLock.Lock()
	defer n.memberLock.Unlock()

	tags := make([]string, 0, len(rawOutbounds))
	outboundByTag := make(map[string]adapter.Outbound, len(rawOutbounds)*2)
	members := make(map[string]*nestedMember, len(rawOutbounds))
	var created []*nestedMember

	for _, raw := range rawOutbounds {
		rawTag := raw.Tag()
		if nestedPassthrough(raw) {
			tags = append(tags, rawTag)
			outboundByTag[rawTag] = raw
			continue
		}
		memberTag := n.memberTag(rawTag)
		if _, duplicated := members[memberTag]; duplicated {
			continue
		}
		member, err := n.reuseOrNewMember(n.members[memberTag], raw, memberTag)
		if err != nil {
			n.unregisterMembers(created)
			return nil, nil, err
		}
		if member != n.members[memberTag] {
			err = n.outbound.RegisterOutbound(member)
			if err != nil {
				n.unregisterMembers(created)
				return nil, nil, E.Cause(err, "register nested member [", memberTag, "]")
			}
			created = append(created, member)
		}
		members[memberTag] = member
		tags = append(tags, memberTag)
		outboundByTag[memberTag] = member
		outboundByTag[rawTag] = member
	}

	for memberTag, member := range n.members {
		if _, kept := members[memberTag]; !kept {
			n.unregisterMember(member)
		}
	}
	n.members = members
	return tags, outboundByTag, nil
}

func (n *Nested) reuseOrNewMember(existing *nestedMember, raw adapter.Outbound, memberTag string) (*nestedMember, error) {
	if existing != nil && existing.raw.Load() == raw {
		return existing, nil
	}
	if existing != nil && existing.sameExit(raw) {
		existing.raw.Store(raw)
		return existing, nil
	}
	return n.newMember(raw, memberTag)
}

func (n *Nested) newMember(raw adapter.Outbound, memberTag string) (*nestedMember, error) {
	member := &nestedMember{
		parent: n,
		tag:    memberTag,
		rawTag: raw.Tag(),
	}
	member.raw.Store(raw)
	if _, isGroup := raw.(adapter.OutboundGroup); isGroup {
		member.group = true
		return member, nil
	}
	options, loaded := n.findOutboundOption(raw.Tag())
	if !loaded {
		// Without its options the exit cannot be copied onto the entry.
		// Dialing it directly would expose the exit to the local network,
		// so the member refuses connections instead.
		member.err = E.New("nested [", n.Tag(), "]: options of [", raw.Tag(), "] are unavailable (endpoints and nested chains cannot be chained again)")
		n.logger.Warn(member.err)
		return member, nil
	}
	content, err := json.Marshal(options.Options)
	if err != nil {
		return nil, E.Cause(err, "encode options of [", raw.Tag(), "]")
	}
	member.outboundType = options.Type
	member.content = content
	member.hash = sha256.Sum256(append([]byte(options.Type+"\x00"), content...))
	return member, nil
}

func (n *Nested) unregisterMembers(members []*nestedMember) {
	for _, member := range members {
		n.unregisterMember(member)
	}
}

func (n *Nested) unregisterMember(member *nestedMember) {
	// Removing the member closes its scope and with it the outbound it built.
	// A member that never reached the manager is closed here.
	err := n.outbound.UnregisterOutbound(member.tag)
	if err != nil {
		n.logger.Debug(E.Cause(err, "unregister nested member [", member.tag, "]"))
	}
	member.close()
}

func (n *Nested) findOutboundOption(tag string) (option.Outbound, bool) {
	if opt, loaded := n.outbound.OutboundOption(tag); loaded {
		return opt, true
	}
	for _, p := range n.providers {
		if po, ok := p.(interface {
			OutboundOption(string) (option.Outbound, bool)
		}); ok {
			if opt, loaded := po.OutboundOption(tag); loaded {
				return opt, true
			}
		}
	}
	return option.Outbound{}, false
}

// chainFor returns what a group member dials for the group's current node:
// the registered member of the same exit when there is one, otherwise a
// hidden chained copy kept per node.
func (n *Nested) chainFor(leaf adapter.Outbound) (adapter.Outbound, error) {
	if nestedPassthrough(leaf) {
		if leaf.Tag() == nestedFallbackTag {
			return nil, E.New("nested [", n.Tag(), "]: member group has no available node, blocking to prevent direct leak")
		}
		return leaf, nil
	}
	if _, isMember := leaf.(*nestedMember); isMember {
		return nil, E.New("nested [", n.Tag(), "]: [", leaf.Tag(), "] is already a nested chain and cannot be chained again")
	}
	n.memberLock.Lock()
	member := n.members[n.memberTag(leaf.Tag())]
	n.memberLock.Unlock()
	if member != nil && !member.group && member.raw.Load() == leaf {
		return member.outbound()
	}

	n.chainLock.Lock()
	if n.chainClosed {
		n.chainLock.Unlock()
		return nil, net.ErrClosed
	}
	chain := n.leafChains[leaf.Tag()]
	var replaced *nestedMember
	if chain == nil || chain.raw.Load() != leaf {
		if chain != nil && chain.sameExit(leaf) {
			chain.raw.Store(leaf)
		} else {
			newChain, err := n.newMember(leaf, n.memberTag(leaf.Tag()))
			if err != nil {
				n.chainLock.Unlock()
				return nil, err
			}
			newChain.scope = n.scope
			replaced = chain
			chain = newChain
			n.leafChains[leaf.Tag()] = chain
		}
	}
	n.chainLock.Unlock()
	if replaced != nil {
		replaced.close()
	}
	if chain.group {
		return nil, E.New("nested [", n.Tag(), "]: [", leaf.Tag(), "] did not resolve to a node")
	}
	return chain.outbound()
}

// pruneLeafChains drops hidden chains whose node left its provider.
func (n *Nested) pruneLeafChains() {
	n.chainLock.Lock()
	var stale []*nestedMember
	for tag, chain := range n.leafChains {
		current, loaded := n.outbound.Outbound(tag)
		if !loaded || !chain.sameExit(current) {
			stale = append(stale, chain)
			delete(n.leafChains, tag)
		}
	}
	n.chainLock.Unlock()
	for _, chain := range stale {
		chain.close()
	}
}

func (n *Nested) Close() error {
	n.interruptGroup.Interrupt(true)
	n.memberLock.Lock()
	members := n.members
	n.members = make(map[string]*nestedMember)
	n.memberLock.Unlock()
	for _, member := range members {
		n.unregisterMember(member)
	}
	n.chainLock.Lock()
	chains := n.leafChains
	n.leafChains = make(map[string]*nestedMember)
	n.chainClosed = true
	n.chainLock.Unlock()
	for _, chain := range chains {
		chain.close()
	}
	return nil
}

func (n *Nested) checkDetourAvailable() error {
	detourOutbound, loaded := n.outbound.Outbound(n.detour)
	if !loaded {
		return E.New("nested [", n.Tag(), "]: detour [", n.detour, "] not found")
	}
	realTag := RealTag(detourOutbound, N.NetworkTCP)
	if realTag == "" || realTag == nestedFallbackTag {
		return E.New("nested [", n.Tag(), "]: detour [", n.detour, "] degraded to Compatible, blocking to prevent direct leak")
	}
	return nil
}

func (n *Nested) checkAvailable() error {
	selected := n.selected.Load()
	if selected == nil || selected.Tag() == nestedFallbackTag {
		return E.New("nested [", n.Tag(), "]: current outbound is not ready or degraded to Compatible, blocking to prevent direct leak")
	}
	return n.checkDetourAvailable()
}

// Selected never hands the router the Compatible fallback: the router dials
// the selected member itself, so a direct fallback would bypass the entry.
func (n *Nested) Selected(network string) adapter.Outbound {
	selected := n.selected.Load()
	if selected == nil || selected.Tag() == nestedFallbackTag {
		return n.blocked
	}
	return selected
}

func (n *Nested) SelectPreMatchOutbound(metadata *adapter.InboundContext, selectOutbound func(adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction)) (adapter.Outbound, adapter.PreMatchAction) {
	return selectOutbound(n.Selected(metadata.Network))
}

func (n *Nested) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := n.checkAvailable(); err != nil {
		return nil, err
	}
	return n.Selector.DialContext(ctx, network, destination)
}

func (n *Nested) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if err := n.checkAvailable(); err != nil {
		return nil, err
	}
	return n.Selector.ListenPacket(ctx, destination)
}

// NestedMemberInfo reports the group and exit of a nested member outbound.
func NestedMemberInfo(outbound adapter.Outbound) (group string, exit string, isMember bool) {
	member, isMember := outbound.(*nestedMember)
	if !isMember {
		return "", "", false
	}
	return member.parent.Tag(), member.rawTag, true
}

func nestedPassthrough(outbound adapter.Outbound) bool {
	switch outbound.Type() {
	case C.TypeDirect, C.TypeBlock:
		return true
	}
	return outbound.Tag() == nestedFallbackTag
}

// nestedBlocked stands in for the selection while the group has no usable
// member.
type nestedBlocked struct {
	tag string
}

func (b *nestedBlocked) Type() string           { return C.TypeBlock }
func (b *nestedBlocked) Tag() string            { return b.tag }
func (b *nestedBlocked) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (b *nestedBlocked) Dependencies() []string { return nil }

func (b *nestedBlocked) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, E.New("nested group has no available member, blocking to prevent direct leak")
}

func (b *nestedBlocked) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("nested group has no available member, blocking to prevent direct leak")
}
