package parser

import (
	"testing"

	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestProviderOpenVPNCacheMigration(t *testing.T) {
	registry := endpoint.NewRegistry()
	endpoint.Register[option.OpenVPNClientEndpointOptions](registry, C.TypeOpenVPNClient, nil)
	ctx := service.ContextWith[option.EndpointOptionsRegistry](t.Context(), registry)
	_, eps, err := ParseBoxSubscription(ctx, `{"endpoints":[
		{"type":"openvpn-client","tag":"old","cipher":"AES-128-CBC","data_ciphers":["AES-128-CBC"],"auth":"SHA1","tls":{}},
		{"type":"openvpn-client","tag":"explicit","mode":"tls","cipher":"AES-128-CBC","data_ciphers":["AES-256-GCM"],"data_ciphers_fallback":"AES-256-CBC","tls":{}},
		{"type":"openvpn-client","tag":"static","mode":"static_key","cipher":"AES-256-CBC"},
		{"type":"openvpn-client","tag":"legacy","cipher":"AES-256-GCM","tls":{},"inner_dns_servers":["1.1.1.1","8.8.8.8"]}
	]}`)
	require.NoError(t, err)
	require.Len(t, eps, 4)
	old := eps[0].Options.(*option.OpenVPNClientEndpointOptions)
	require.Empty(t, old.Cipher)
	require.Equal(t, []string{"AES-128-CBC"}, []string(old.DataCiphers))
	require.Equal(t, "AES-128-CBC", old.DataCiphersFallback)
	require.Equal(t, "SHA1", old.Auth)
	explicit := eps[1].Options.(*option.OpenVPNClientEndpointOptions)
	require.Empty(t, explicit.Cipher)
	require.Equal(t, []string{"AES-256-GCM"}, []string(explicit.DataCiphers))
	require.Equal(t, "AES-256-CBC", explicit.DataCiphersFallback)
	static := eps[2].Options.(*option.OpenVPNClientEndpointOptions)
	require.Equal(t, "AES-256-CBC", static.Cipher)
	require.Empty(t, static.DataCiphers)
	require.Empty(t, static.DataCiphersFallback)
	legacy := eps[3].Options.(*option.OpenVPNClientEndpointOptions)
	require.Equal(t, []string{"AES-256-GCM"}, []string(legacy.DataCiphers))
	require.Len(t, legacy.InnerDNSServers, 2)
	data, err := json.MarshalContext(ctx, option.Options{Endpoints: eps})
	require.NoError(t, err)
	_, restored, err := ParseBoxSubscription(ctx, string(data))
	require.NoError(t, err)
	require.Equal(t, eps, restored)
}
