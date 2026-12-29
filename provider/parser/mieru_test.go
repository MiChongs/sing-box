package parser

import (
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func TestParseClashMieru(t *testing.T) {
	outbounds, _, warnings := parseClashWithWarnings(t, `proxies:
  - name: mieru-node
    type: mieru
    server: mieru.example.com
    port: 2999
    port-range: 3000-3010, 4000
    transport: TCP
    udp: true
    username: alice
    password: secret
    multiplexing: MULTIPLEXING_LOW
    handshake-mode: HANDSHAKE_NO_WAIT
    dialer-proxy: entry
`)
	require.Empty(t, warnings)
	require.Len(t, outbounds, 1)
	require.Equal(t, C.TypeMieru, outbounds[0].Type)
	require.Equal(t, "mieru-node", outbounds[0].Tag)
	options := outbounds[0].Options.(*option.MieruOutboundOptions)
	require.Equal(t, "mieru.example.com", options.Server)
	require.Equal(t, uint16(2999), options.ServerPort)
	require.Equal(t, badoption.Listable[string]{"3000-3010", "4000-4000"}, options.ServerPorts)
	require.Equal(t, "TCP", options.Transport)
	require.Equal(t, "alice", options.UserName)
	require.Equal(t, "secret", options.Password)
	require.Equal(t, "MULTIPLEXING_LOW", options.Multiplexing)
	require.Equal(t, "HANDSHAKE_NO_WAIT", options.HandshakeMode)
	require.Equal(t, "entry", options.Detour.Tag)
	require.Equal(t, []string{"tcp", "udp"}, options.Network.Build())
}

func TestParseMieruLink(t *testing.T) {
	outbound, err := ParseSubscriptionLink("mierus://alice:secret@1.2.3.4?profile=default&port=6666&protocol=TCP&port=9998-9999&protocol=TCP&port=7000&protocol=UDP&multiplexing=MULTIPLEXING_HIGH&handshake-mode=HANDSHAKE_STANDARD&mtu=1400")
	require.NoError(t, err)
	require.Equal(t, C.TypeMieru, outbound.Type)
	require.Equal(t, "default", outbound.Tag)
	options := outbound.Options.(*option.MieruOutboundOptions)
	require.Equal(t, "1.2.3.4", options.Server)
	require.Equal(t, uint16(6666), options.ServerPort)
	require.Equal(t, badoption.Listable[string]{"9998-9999"}, options.ServerPorts)
	require.Equal(t, "TCP", options.Transport)
	require.Equal(t, "alice", options.UserName)
	require.Equal(t, "secret", options.Password)
	require.Equal(t, "MULTIPLEXING_HIGH", options.Multiplexing)
	require.Equal(t, "HANDSHAKE_STANDARD", options.HandshakeMode)
	require.Zero(t, options.MTU, "mtu only applies to the UDP transport")

	outbound, err = ParseSubscriptionLink("mierus://alice:secret@1.2.3.4?profile=default&port=7000&protocol=UDP&mtu=1400#named")
	require.NoError(t, err)
	require.Equal(t, "named", outbound.Tag)
	options = outbound.Options.(*option.MieruOutboundOptions)
	require.Equal(t, "UDP", options.Transport)
	require.Equal(t, int32(1400), options.MTU)

	_, err = ParseSubscriptionLink("mierus://alice@1.2.3.4?port=7000&protocol=TCP")
	require.ErrorContains(t, err, "password")
}
