package main

import (
	"context"
	"net"
	"net/netip"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

func TestMieruSelf(t *testing.T) {
	testCases := []struct {
		name          string
		transport     string
		multiplexing  string
		handshakeMode string
	}{
		{name: "tcp", transport: "TCP"},
		{name: "tcp-multiplexing-off", transport: "TCP", multiplexing: "off"},
		{name: "tcp-multiplexing-high-no-wait", transport: "TCP", multiplexing: "MULTIPLEXING_HIGH", handshakeMode: "no_wait"},
		{name: "udp", transport: "UDP"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			ports := snellFreePorts(t, 3)
			serverPort, clientPort, testPort := ports[0], ports[1], ports[2]
			loopback := common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1")))
			startInstance(t, option.Options{
				Inbounds: []option.Inbound{
					{Type: C.TypeMixed, Tag: "mixed", Options: &option.HTTPMixedInboundOptions{
						ListenOptions: option.ListenOptions{Listen: loopback, ListenPort: clientPort},
					}},
					{Type: C.TypeMieru, Tag: "mieru-in", Options: &option.MieruInboundOptions{
						ListenOptions: option.ListenOptions{Listen: loopback, ListenPort: serverPort},
						Transport:     testCase.transport,
						Users:         []option.MieruUser{{Name: "alice", Password: "password"}},
					}},
				},
				Outbounds: []option.Outbound{
					{Type: C.TypeDirect, Tag: "direct"},
					{Type: C.TypeMieru, Tag: "mieru-out", Options: &option.MieruOutboundOptions{
						ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: serverPort},
						Transport:     testCase.transport,
						UserName:      "alice",
						Password:      "password",
						Multiplexing:  testCase.multiplexing,
						HandshakeMode: testCase.handshakeMode,
					}},
				},
				Route: &option.RouteOptions{Rules: []option.Rule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{Inbound: []string{"mixed"}},
					RuleAction:     option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: "mieru-out"}}},
				}}}},
			})
			testSuit(t, clientPort, testPort)
		})
	}
}

// TestMieruNestedChain chains a SOCKS exit behind a mieru entry with a nested
// group. With a wrong entry password the chain must fail rather than reach the
// exit directly.
func TestMieruNestedChain(t *testing.T) {
	for _, entryPassword := range []string{"password", "wrong"} {
		t.Run("entry-password-"+entryPassword, func(t *testing.T) {
			ports := snellFreePorts(t, 4)
			entryPort, exitPort, clientPort, testPort := ports[0], ports[1], ports[2], ports[3]
			loopback := common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1")))
			startInstance(t, option.Options{
				Inbounds: []option.Inbound{
					{Type: C.TypeMixed, Tag: "mixed", Options: &option.HTTPMixedInboundOptions{
						ListenOptions: option.ListenOptions{Listen: loopback, ListenPort: clientPort},
					}},
					{Type: C.TypeMieru, Tag: "entry-in", Options: &option.MieruInboundOptions{
						ListenOptions: option.ListenOptions{Listen: loopback, ListenPort: entryPort},
						Users:         []option.MieruUser{{Name: "alice", Password: "password"}},
					}},
					{Type: C.TypeSOCKS, Tag: "exit-in", Options: &option.SocksInboundOptions{
						ListenOptions: option.ListenOptions{Listen: loopback, ListenPort: exitPort},
					}},
				},
				Outbounds: []option.Outbound{
					{Type: C.TypeDirect, Tag: "direct"},
					{Type: C.TypeMieru, Tag: "entry", Options: &option.MieruOutboundOptions{
						ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: entryPort},
						UserName:      "alice",
						Password:      entryPassword,
					}},
					{Type: C.TypeSOCKS, Tag: "exit", Options: &option.SOCKSOutboundOptions{
						ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: exitPort},
					}},
					{Type: C.TypeNested, Tag: "chain", Options: &option.NestedOutboundOptions{
						SelectorOutboundOptions: option.SelectorOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "exit"}}}},
						Detour:                  "entry",
					}},
				},
				Route: &option.RouteOptions{
					Final: option.OutboundReference{Tag: "direct"},
					Rules: []option.Rule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{Inbound: []string{"mixed"}},
						RuleAction:     option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: "chain"}}},
					}}},
				},
			})
			if entryPassword == "password" {
				testSuit(t, clientPort, testPort)
				return
			}
			dialer := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", clientPort), socks.Version5, "", "")
			require.Error(t, testPingPongWithConn(t, testPort, func() (net.Conn, error) {
				return dialer.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", testPort))
			}))
		})
	}
}
