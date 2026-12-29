package parser

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func TestClashMASQUEProvider(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(private)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	key := base64.StdEncoding.EncodeToString(der)
	pub := base64.StdEncoding.EncodeToString(spki)
	pin := sha256.Sum256(spki)
	content := fmt.Sprintf(`proxies:
  - name: WARP
    type: masque
    server: 192.0.2.1
    port: 443
    sni: test.example
    private-key: %s
    public-key: %s
    ip: 192.0.2.2
    ipv6: 2001:db8::1/128
    uri: https://authority.example/test?q=1
    mtu: 1340
    dialer-proxy: parent
    handshake-timeout: 12
    remote-dns-resolve: true
    dns: [1.1.1.1, 8.8.8.8]
  - {name: invalid, type: masque, server: a, port: 443, private-key: %s, public-key: INVALID}
  - {name: l4, type: masque, server: a, port: 443, network: h3-l4proxy}
  - {name: vpn, type: openvpn, server: b, port: 1194, cipher: AES-256-GCM}
  - {name: parent, type: direct}
`, key, pub, key)
	outbounds, eps, warnings := parseClashWithWarnings(t, content)
	require.Len(t, outbounds, 1)
	require.Len(t, eps, 2)
	require.Len(t, warnings, 2)
	require.Contains(t, warnings[0], "public-key")
	require.NotContains(t, warnings[0], key)
	require.NotContains(t, warnings[0], "INVALID")
	require.Contains(t, warnings[1], "network")
	require.Equal(t, C.TypeOpenVPNClient, eps[1].Type)
	require.Equal(t, C.TypeMASQUEClient, eps[0].Type)
	o := eps[0].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, 3, o.Version)
	require.Equal(t, "cf-connect-ip", o.Protocol)
	require.True(t, o.DisableVersionFallback)
	require.Equal(t, "/test?q=1", o.Path)
	require.Equal(t, "authority.example", o.Headers.Build().Get("Host"))
	require.Equal(t, "test.example", o.TLS.ServerName)
	require.Equal(t, 12*time.Second, time.Duration(o.TLS.HandshakeTimeout))
	require.Equal(t, "192.0.2.2/32", o.Address[0].String())
	require.Equal(t, "2001:db8::1/128", o.Address[1].String())
	require.EqualValues(t, 1340, o.MTU)
	require.Equal(t, "parent", o.Detour.Tag)
	require.False(t, o.TLS.Insecure)
	require.Equal(t, pin[:], o.TLS.CertificatePublicKeySHA256[0])
	_, second, _ := parseClashWithWarnings(t, content)
	require.Equal(t, eps, second, "unchanged subscriptions must keep the same endpoints")
	encoded, err := json.Marshal(o)
	require.NoError(t, err)
	var restored option.MASQUEClientEndpointOptions
	require.NoError(t, json.UnmarshalContext(t.Context(), encoded, &restored))
	require.Equal(t, o.TLS.ClientKey, restored.TLS.ClientKey)
	require.Equal(t, o.TLS.CertificatePublicKeySHA256, restored.TLS.CertificatePublicKeySHA256)
	require.Equal(t, o.InnerDNSServers, restored.InnerDNSServers)
	require.Len(t, restored.InnerDNSServers, 2)
	require.Equal(t, "1.1.1.1", restored.InnerDNSServers[0].String())
	require.Equal(t, "8.8.8.8", restored.InnerDNSServers[1].String())
}
