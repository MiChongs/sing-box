package clashapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func newNestedTestServer(t *testing.T) *Server {
	t.Helper()
	registry := outbound.NewRegistry()
	direct.RegisterOutbound(registry)
	socks.RegisterOutbound(registry)
	group.RegisterSelector(registry)
	group.RegisterNested(registry)
	endpointManager := endpoint.NewManager(nil)
	manager := outbound.NewManager(registry, endpointManager, option.OutboundReference{})
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), manager)
	ctx = service.ContextWith[adapter.OutboundRegistry](ctx, registry)
	scope := adapter.NewScope(ctx, logger.NOP())
	t.Cleanup(func() { scope.Close() })
	nopLogger := log.NewNOPFactory().Logger()
	for index, tag := range []string{"entry", "exit-a", "exit-b"} {
		require.NoError(t, manager.Create(ctx, nil, nopLogger, tag, C.TypeSOCKS, &option.SOCKSOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(1080 + index)},
		}))
	}
	require.NoError(t, manager.Create(ctx, nil, nopLogger, "chain", C.TypeNested, &option.NestedOutboundOptions{
		SelectorOutboundOptions: option.SelectorOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "exit-a"}, {Tag: "exit-b"}}}},
		Detour:                  "entry",
	}))
	require.NoError(t, manager.Initialize(func() (adapter.Outbound, error) {
		return direct.NewOutbound(ctx, nil, nopLogger, "direct", option.DirectOutboundOptions{})
	}))
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, manager.Start(stage, scope))
		if stage == adapter.StartStateInitialize {
			require.NoError(t, endpointManager.Start(stage, scope))
		}
	}
	return &Server{
		ctx:            ctx,
		outbound:       manager,
		endpoint:       endpointManager,
		urlTestHistory: urltest.NewHistoryStorage(),
	}
}

func TestProxiesReportNestedGroupAsSelector(t *testing.T) {
	server := newNestedTestServer(t)
	recorder := httptest.NewRecorder()
	getProxies(server)(recorder, httptest.NewRequest(http.MethodGet, "/proxies", nil))
	require.Equal(t, http.StatusOK, recorder.Code)
	var response struct {
		Proxies map[string]map[string]any `json:"proxies"`
	}
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))

	chain := response.Proxies["chain"]
	require.Equal(t, "Selector", chain["type"])
	require.Equal(t, true, chain["nested"])
	require.Equal(t, "entry", chain["detour"])
	require.Equal(t, "entry", chain["detourNow"])
	require.Equal(t, []any{"exit-a@chain", "exit-b@chain"}, chain["all"])
	require.Equal(t, "exit-a@chain", chain["now"])

	member := response.Proxies["exit-b@chain"]
	require.Equal(t, C.ProxyDisplayName(C.TypeSOCKS), member["type"])
	require.Equal(t, "chain", member["nestedGroup"])
	require.Equal(t, "exit-b", member["exit"])

	global := response.Proxies["GLOBAL"]["all"].([]any)
	require.Contains(t, global, "chain")
	require.Contains(t, global, "exit-a")
	require.NotContains(t, global, "exit-a@chain")
}

func TestUpdateNestedProxySelection(t *testing.T) {
	server := newNestedTestServer(t)
	chain, _ := server.outbound.Outbound("chain")
	for _, name := range []string{"exit-b", "exit-a@chain"} {
		request := httptest.NewRequest(http.MethodPut, "/proxies/chain", bytes.NewReader([]byte(`{"name":"`+name+`"}`)))
		request = request.WithContext(context.WithValue(request.Context(), CtxKeyProxy, chain))
		recorder := httptest.NewRecorder()
		updateProxy(recorder, request)
		require.Equal(t, http.StatusNoContent, recorder.Code, name)
	}
	require.Equal(t, "exit-a@chain", chain.(adapter.OutboundGroup).Selected("tcp").Tag())
}
