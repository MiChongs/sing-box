package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

// Only the IPv4 echo server is listening. Matching must see the IPv6 answer,
// while connecting must use either the direct resolver or the earlier resolve.
func TestResolveRouteOnlyDirect(t *testing.T) {
	const domain = "resolve-route-only.test"
	for _, normalFirst := range []bool{false, true} {
		name := "direct_resolver"
		if normalFirst {
			name = "previous_resolve"
		}
		t.Run(name, func(t *testing.T) {
			entryPort, echoPort := reserveLoopbackTCPPort(t), reserveEchoPort(t)
			startTCPConcurrentEcho(t, echoPort)
			var rules []option.Rule
			directResolver := "dial"
			if normalFirst {
				rules = append(rules, tcpConcurrentRule(domain, tcpConcurrentResolve("dial")))
				directResolver = "routing"
			}
			resolve := tcpConcurrentResolve("routing")
			resolve.ResolveOptions.RouteOnly = true
			route := tcpConcurrentRule(domain, tcpConcurrentRoute("direct"))
			route.DefaultOptions.IPVersion = 6
			route.DefaultOptions.IPCIDR = []*badoption.Prefixable{common.Ptr(badoption.Prefixable(netip.MustParsePrefix("::1/128")))}
			rules = append(rules, tcpConcurrentRule(domain, resolve), route,
				tcpConcurrentRule(domain, option.RuleAction{Action: C.RuleActionTypeReject}))
			startInstance(t, option.Options{
				DNS: &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
					Servers: []option.DNSServerOptions{
						tcpConcurrentHosts("dial", map[string][]string{domain: {"127.0.0.1"}}),
						tcpConcurrentHosts("routing", map[string][]string{domain: {"::1"}}),
					},
				}},
				Inbounds: []option.Inbound{{
					Type: C.TypeMixed, Tag: "entry",
					Options: &option.HTTPMixedInboundOptions{ListenOptions: option.ListenOptions{
						Listen: common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))), ListenPort: entryPort,
					}},
				}},
				Outbounds: []option.Outbound{{
					Type: C.TypeDirect, Tag: "direct",
					Options: &option.DirectOutboundOptions{DialerOptions: option.DialerOptions{
						AbstractDialerOptions: option.AbstractDialerOptions{
							DomainResolver: &option.DomainResolveOptions{Server: directResolver},
						},
					}},
				}},
				Route: &option.RouteOptions{Rules: rules},
			})
			tcpConcurrentEcho(t, entryPort, M.ParseSocksaddrHostPort(domain, echoPort))
		})
	}
}

// Smart chooses its member after the router has finished matching. Deliver
// the IP only when that member actually uses the packetaddr wire format.
func TestResolveRouteOnlySmartPacketAddr(t *testing.T) {
	const domain = "packetaddr.test"
	const user = "258d6732-6b66-4b32-82d3-e86992654127"
	for _, protocol := range []string{C.TypeVMess, C.TypeVLESS} {
		t.Run(protocol, func(t *testing.T) {
			probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			defer probe.Close()
			echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer echo.Close()
			entryPort, serverPort := reserveLoopbackTCPPort(t), reserveLoopbackTCPPort(t)
			listen := func(port uint16) option.ListenOptions {
				return option.ListenOptions{Listen: common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))), ListenPort: port}
			}
			server := option.ServerOptions{Server: "127.0.0.1", ServerPort: serverPort}
			in := option.Inbound{Type: protocol, Tag: "server"}
			out := option.Outbound{Type: protocol, Tag: "node"}
			if protocol == C.TypeVMess {
				in.Options = &option.VMessInboundOptions{ListenOptions: listen(serverPort), Users: []option.VMessUser{{UUID: user}}}
				out.Options = &option.VMessOutboundOptions{ServerOptions: server, Security: "auto", UUID: user, PacketEncoding: "packetaddr"}
			} else {
				in.Options = &option.VLESSInboundOptions{ListenOptions: listen(serverPort), Users: []option.VLESSUser{{UUID: user}}}
				out.Options = &option.VLESSOutboundOptions{ServerOptions: server, UUID: user, PacketEncoding: common.Ptr("packetaddr")}
			}
			resolve := tcpConcurrentResolve("routing")
			resolve.ResolveOptions.RouteOnly = true
			startInstance(t, option.Options{
				DNS: &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
					Servers: []option.DNSServerOptions{tcpConcurrentHosts("routing", map[string][]string{domain: {"127.0.0.1"}})},
				}},
				Inbounds: []option.Inbound{
					{Type: C.TypeMixed, Tag: "entry", Options: &option.HTTPMixedInboundOptions{ListenOptions: listen(entryPort)}}, in,
				},
				Outbounds: []option.Outbound{
					{Type: C.TypeDirect, Tag: "direct"}, out,
					{Type: C.TypeSmart, Tag: "smart", Options: &option.SmartOutboundOptions{
						GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{{Tag: "node"}}},
						URL:               probe.URL,
					}},
				},
				Route: &option.RouteOptions{Rules: []option.Rule{
					tcpConcurrentRule(domain, resolve),
					tcpConcurrentRule(domain, tcpConcurrentRoute("smart")),
				}, Final: option.OutboundReference{Tag: "direct"}},
			})
			target := M.ParseSocksaddrHostPort(domain, M.SocksaddrFromNet(echo.LocalAddr()).Port)
			client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", entryPort), socks.Version5, "", "")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := client.ListenPacket(ctx, target)
			require.NoError(t, err)
			defer conn.Close()
			deadline := time.Now().Add(5 * time.Second)
			require.NoError(t, conn.SetDeadline(deadline))
			require.NoError(t, echo.SetDeadline(deadline))
			_, err = conn.WriteTo([]byte("ping"), target)
			require.NoError(t, err)
			var data [32]byte
			n, source, err := echo.ReadFrom(data[:])
			require.NoError(t, err)
			require.Equal(t, "ping", string(data[:n]))
			_, err = echo.WriteTo([]byte("pong"), source)
			require.NoError(t, err)
			n, _, err = conn.ReadFrom(data[:])
			require.NoError(t, err)
			require.Equal(t, "pong", string(data[:n]))
		})
	}
}
