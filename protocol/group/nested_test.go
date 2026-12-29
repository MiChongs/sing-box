package group

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func startNestedTestManager(t *testing.T) (context.Context, *nestedTestManager, *adapter.Scope) {
	t.Helper()
	registry := outbound.NewRegistry()
	direct.RegisterOutbound(registry)
	socks.RegisterOutbound(registry)
	RegisterSelector(registry)
	RegisterNested(registry)
	endpointManager := endpoint.NewManager(nil)
	manager := outbound.NewManager(registry, endpointManager, option.OutboundReference{})
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), manager)
	ctx = service.ContextWith[adapter.OutboundRegistry](ctx, registry)
	scope := adapter.NewScope(ctx, logger.NOP())
	t.Cleanup(func() { scope.Close() })
	return ctx, &nestedTestManager{Manager: manager, endpoint: endpointManager, ctx: ctx}, scope
}

type nestedTestManager struct {
	*outbound.Manager
	endpoint *endpoint.Manager
	ctx      context.Context
}

func (m *nestedTestManager) startAll(t *testing.T, scope *adapter.Scope) {
	t.Helper()
	// The box initializes the manager once every configured outbound exists.
	require.NoError(t, m.Manager.Initialize(func() (adapter.Outbound, error) {
		return direct.NewOutbound(m.ctx, nil, log.NewNOPFactory().Logger(), "direct", option.DirectOutboundOptions{})
	}))
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, m.Manager.Start(stage, scope))
		if stage == adapter.StartStateInitialize {
			require.NoError(t, m.endpoint.Start(stage, scope))
		}
	}
}

func createNestedTestSocks(t *testing.T, ctx context.Context, manager *nestedTestManager, tag string, port uint16) {
	t.Helper()
	require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), tag, C.TypeSOCKS, &option.SOCKSOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: port},
	}))
}

func TestNestedCreatesDetouredMembers(t *testing.T) {
	ctx, manager, scope := startNestedTestManager(t)
	createNestedTestSocks(t, ctx, manager, "entry", 1080)
	createNestedTestSocks(t, ctx, manager, "exit-a", 1081)
	createNestedTestSocks(t, ctx, manager, "exit-b", 1082)
	require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "chain", C.TypeNested, &option.NestedOutboundOptions{
		SelectorOutboundOptions: option.SelectorOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "exit-a"}, {Tag: "exit-b"}}}, Default: option.OutboundReference{Tag: "exit-b"}},
		Detour:                  "entry",
	}))
	manager.startAll(t, scope)

	options, loaded := manager.OutboundOption("exit-a")
	require.True(t, loaded)
	require.Equal(t, C.TypeSOCKS, options.Type)

	chain, loaded := manager.Outbound("chain")
	require.True(t, loaded)
	nested := chain.(*Nested)
	require.Equal(t, C.TypeNested, nested.Type())
	require.Equal(t, []string{"exit-a@chain", "exit-b@chain"}, nested.All())
	require.Equal(t, "exit-b@chain", nested.Selected("").Tag())
	require.Contains(t, nested.Dependencies(), "entry")

	for _, tag := range []string{"exit-a@chain", "exit-b@chain"} {
		registered, loaded := manager.Outbound(tag)
		require.True(t, loaded, tag)
		member := registered.(*nestedMember)
		require.Equal(t, C.TypeSOCKS, member.Type())
		group, exit, isMember := NestedMemberInfo(member)
		require.True(t, isMember)
		require.Equal(t, "chain", group)
		require.Equal(t, tag[:len("exit-a")], exit)

		// The copy dialing through the entry is built on first use, once.
		require.Nil(t, member.inner.Load(), tag)
		inner, err := member.outbound()
		require.NoError(t, err)
		require.Contains(t, inner.Dependencies(), "entry", tag)
		again, err := member.outbound()
		require.NoError(t, err)
		require.Same(t, inner, again)
	}
	// The originals keep dialing directly.
	original, _ := manager.Outbound("exit-a")
	require.NotContains(t, original.Dependencies(), "entry")

	require.True(t, nested.SelectOutbound("exit-a"))
	require.Equal(t, "exit-a@chain", nested.Selected("").Tag())
	require.True(t, nested.SelectOutbound("exit-b@chain"))
	require.Equal(t, "exit-b@chain", nested.Selected("").Tag())

	member, _ := manager.Outbound("exit-a@chain")
	require.NoError(t, nested.Close())
	_, loaded = manager.Outbound("exit-a@chain")
	require.False(t, loaded)
	require.Nil(t, member.(*nestedMember).inner.Load(), "closing the group releases the built copies")
}

func TestNestedReusesUnchangedMembers(t *testing.T) {
	ctx, manager, scope := startNestedTestManager(t)
	createNestedTestSocks(t, ctx, manager, "entry", 1080)
	createNestedTestSocks(t, ctx, manager, "exit", 1081)
	require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "chain", C.TypeNested, &option.NestedOutboundOptions{
		SelectorOutboundOptions: option.SelectorOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "exit"}}}},
		Detour:                  "entry",
	}))
	manager.startAll(t, scope)
	chain, _ := manager.Outbound("chain")
	nested := chain.(*Nested)
	before, _ := manager.Outbound("exit@chain")
	inner, err := before.(*nestedMember).outbound()
	require.NoError(t, err)

	exit, _ := manager.Outbound("exit")
	_, _, err = nested.syncMembers([]adapter.Outbound{exit})
	require.NoError(t, err)
	after, _ := manager.Outbound("exit@chain")
	require.Same(t, before, after)
	afterInner, err := after.(*nestedMember).outbound()
	require.NoError(t, err)
	require.Same(t, inner, afterInner)
}

func TestNestedChainsGroupMember(t *testing.T) {
	ctx, manager, scope := startNestedTestManager(t)
	createNestedTestSocks(t, ctx, manager, "entry", 1080)
	createNestedTestSocks(t, ctx, manager, "exit-a", 1081)
	createNestedTestSocks(t, ctx, manager, "exit-b", 1082)
	require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "exits", C.TypeSelector, &option.SelectorOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "exit-a"}, {Tag: "exit-b"}}},
	}))
	require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "chain", C.TypeNested, &option.NestedOutboundOptions{
		SelectorOutboundOptions: option.SelectorOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "exits"}, {Tag: "exit-b"}}}},
		Detour:                  "entry",
	}))
	manager.startAll(t, scope)

	registered, loaded := manager.Outbound("exits@chain")
	require.True(t, loaded)
	member := registered.(*nestedMember)
	require.True(t, member.group)
	require.Equal(t, C.TypeSOCKS, member.Type())

	target, err := member.target(ctx, N.NetworkTCP)
	require.NoError(t, err)
	require.Equal(t, "exit-a@chain", target.Tag())
	require.Contains(t, target.Dependencies(), "entry")

	// The group's node is also a member: its copy is shared.
	exits, _ := manager.Outbound("exits")
	require.True(t, exits.(*Selector).SelectOutbound("exit-b"))
	target, err = member.target(ctx, N.NetworkTCP)
	require.NoError(t, err)
	registeredB, _ := manager.Outbound("exit-b@chain")
	innerB, err := registeredB.(*nestedMember).outbound()
	require.NoError(t, err)
	require.Same(t, innerB, target)
}

func TestNestedRefusesExitWithoutOptions(t *testing.T) {
	ctx, manager, scope := startNestedTestManager(t)
	createNestedTestSocks(t, ctx, manager, "entry", 1080)
	exit, err := socks.NewOutbound(ctx, nil, log.NewNOPFactory().Logger(), "exit", option.SOCKSOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 1081},
	})
	require.NoError(t, err)
	require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "chain", C.TypeNested, &option.NestedOutboundOptions{
		SelectorOutboundOptions: option.SelectorOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "entry"}}}},
		Detour:                  "entry-group",
	}))
	require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "entry-group", C.TypeSelector, &option.SelectorOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "entry"}}},
	}))
	manager.startAll(t, scope)
	chain, _ := manager.Outbound("chain")
	nested := chain.(*Nested)
	// An exit whose options are unknown (an endpoint, a runtime outbound)
	// would dial without the entry: the member refuses instead.
	require.NoError(t, manager.AddOutbound(exit))
	manager.Manager.Remove("exit")
	_, _, err = nested.syncMembers([]adapter.Outbound{exit})
	require.NoError(t, err)
	registered, loaded := manager.Outbound("exit@chain")
	require.True(t, loaded)
	_, err = registered.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:80"))
	require.ErrorContains(t, err, "unavailable")
}

func TestNestedBlocksFallback(t *testing.T) {
	ctx, manager, scope := startNestedTestManager(t)
	createNestedTestSocks(t, ctx, manager, "entry", 1080)
	require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "chain", C.TypeNested, &option.NestedOutboundOptions{
		SelectorOutboundOptions: option.SelectorOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "entry"}}}},
		Detour:                  "entry",
	}))
	manager.startAll(t, scope)
	chain, _ := manager.Outbound("chain")
	nested := chain.(*Nested)
	// A group left without members falls back to Compatible; the router
	// dials the selection itself, so it must never see the direct fallback.
	compatible, _ := manager.Outbound("Compatible")
	if compatible == nil {
		compatible, _ = manager.Outbound("direct")
	}
	nested.selected.Store(compatible)
	selected := nested.Selected(N.NetworkTCP)
	require.Equal(t, C.TypeBlock, selected.Type())
	_, err := selected.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:80"))
	require.Error(t, err)
}

func TestNestedRejectsMissingDetour(t *testing.T) {
	ctx, manager, _ := startNestedTestManager(t)
	err := manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "chain", C.TypeNested, &option.NestedOutboundOptions{
		SelectorOutboundOptions: option.SelectorOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "exit"}}}},
	})
	require.ErrorContains(t, err, "missing detour")
	err = manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "chain", C.TypeNested, &option.NestedOutboundOptions{
		SelectorOutboundOptions: option.SelectorOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "exit"}}}},
		Detour:                  "chain",
	})
	require.ErrorContains(t, err, "circular detour")
}

func TestNestedBlocksWhenDetourDegraded(t *testing.T) {
	ctx, manager, scope := startNestedTestManager(t)
	createNestedTestSocks(t, ctx, manager, "exit", 1081)
	require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "entry-group", C.TypeSelector, &option.SelectorOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "exit"}}},
	}))
	require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "chain", C.TypeNested, &option.NestedOutboundOptions{
		SelectorOutboundOptions: option.SelectorOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "exit"}}}},
		Detour:                  "entry-group",
	}))
	manager.startAll(t, scope)
	chain, _ := manager.Outbound("chain")
	require.NoError(t, chain.(*Nested).checkAvailable())
}
