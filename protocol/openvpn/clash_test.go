package openvpn

import (
	"testing"
	"time"

	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/provider/parser"
	ovpn "github.com/sagernet/sing-openvpn"

	"github.com/stretchr/testify/require"
)

func TestClashOpenVPNCreateTLSClient(t *testing.T) {
	ctx := t.Context()
	_, endpoints, err := parser.ParseClashSubscription(ctx, `
proxies:
  - {name: vpn, type: openvpn, server: 192.0.2.1, port: 1194, cipher: AES-256-CBC, auth: SHA256, username: test, password: test}
`)
	require.NoError(t, err)
	require.Len(t, endpoints, 1)
	options := *endpoints[0].Options.(*option.OpenVPNClientEndpointOptions)
	_, certificate, err := boxTLS.GenerateCertificate(nil, nil, time.Now, "vpn.example", time.Now().Add(time.Hour))
	require.NoError(t, err)
	options.TLS.Certificate = []string{string(certificate)}
	endpoint := &ClientEndpoint{loopContext: ctx}
	endpoint.logger = log.NewNOPFactory().NewLogger("test")
	clientOptions, err := endpoint.buildClientOptions(options)
	require.NoError(t, err)
	require.Equal(t, ovpn.ModeTLS, clientOptions.Mode)
	client, err := ovpn.NewClient(clientOptions)
	require.NoError(t, err)
	require.NoError(t, client.Close())

	// Native TLS endpoints must continue to reject static-key-only options.
	options.Cipher = "AES-256-CBC"
	_, err = endpoint.buildClientOptions(options)
	require.ErrorContains(t, err, "static_key")
}
