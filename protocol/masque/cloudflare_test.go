//go:build with_quic

package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/provider/parser"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestClashMASQUEConnect(t *testing.T) {
	for _, version := range []int{3, 2} {
		t.Run(fmt.Sprintf("h%d", version), func(t *testing.T) {
			serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			serverSPKI, err := x509.MarshalPKIXPublicKey(&serverKey.PublicKey)
			require.NoError(t, err)
			clientDER, err := x509.MarshalECPrivateKey(clientKey)
			require.NoError(t, err)
			template := &x509.Certificate{NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
			der, err := x509.CreateCertificate(rand.Reader, template, template, &serverKey.PublicKey, serverKey)
			require.NoError(t, err)
			config := &tls.Config{
				Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: serverKey}},
				ClientAuth:   tls.RequireAnyClientCert,
				VerifyConnection: func(state tls.ConnectionState) error {
					if !clientKey.PublicKey.Equal(state.PeerCertificates[0].PublicKey) || state.ServerName != "consumer-masque.cloudflareclient.com" {
						return fmt.Errorf("unexpected WARP client identity or SNI")
					}
					return nil
				},
			}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ok := r.Method == http.MethodConnect && r.Header.Get("Authorization") == ""
				if version == 3 {
					ok = ok && r.Proto == "cf-connect-ip" && r.Host == "cloudflareaccess.com" && r.URL.Path == "/" && r.Header.Get("Capsule-Protocol") == "?1"
				} else {
					ok = ok && r.ProtoMajor == 2 && r.Host == "cloudflareaccess.com:443" && r.Header.Get("Cf-Connect-Proto") == "cf-connect-ip"
				}
				if !ok {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
			})
			var port int
			if version == 3 {
				socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
				require.NoError(t, err)
				defer socket.Close()
				server := &http3.Server{TLSConfig: config, Handler: handler, EnableDatagrams: true}
				defer server.Close()
				go server.Serve(socket)
				port = socket.LocalAddr().(*net.UDPAddr).Port
			} else {
				server := httptest.NewUnstartedServer(handler)
				server.TLS = config
				server.EnableHTTP2 = true
				server.StartTLS()
				defer server.Close()
				port = server.Listener.Addr().(*net.TCPAddr).Port
			}
			content := fmt.Sprintf(`proxies:
  - {name: test, type: masque, server: 127.0.0.1, port: %d, network: h%d, ip: 192.0.2.2, private-key: "%s", public-key: "%s"}`,
				port, version, base64.StdEncoding.EncodeToString(clientDER), base64.StdEncoding.EncodeToString(serverSPKI))
			_, endpoints, err := parser.ParseClashSubscription(t.Context(), content)
			require.NoError(t, err)
			require.Len(t, endpoints, 1)
			opts := *endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
			request, err := transportHTTP.NewClientTunnelRequest(opts.Protocol, opts.Path, opts.HTTP2ConnectMode)
			require.NoError(t, err)
			connect := func() error {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				client, err := newTunnelHTTPClient(ctx, log.NewNOPFactory().NewLogger("test"), N.SystemDialer, opts, opts.ResolvedVersion(), opts.HTTP2Options)
				require.NoError(t, err)
				defer client.Close()
				stream, err := client.OpenTunnel(ctx, request)
				if err == nil {
					stream.Close()
				}
				return err
			}
			require.NoError(t, connect())
			require.NotEmpty(t, opts.TLS.ClientKey)
			opts.TLS.CertificatePublicKeySHA256 = [][]byte{make([]byte, 32)}
			require.Error(t, connect(), "untrusted peer must be rejected")
		})
	}
}

func TestWARPDatagramSettings(t *testing.T) {
	settings := &http3.Settings{EnableDatagrams: true}
	require.True(t, settings.SupportsExtendedConnect("cf-connect-ip"))
	require.False(t, settings.SupportsExtendedConnect("connect-ip"))
	require.False(t, settings.SupportsExtendedConnect("connect-udp"))
	settings.EnableDatagrams = false
	require.False(t, settings.SupportsExtendedConnect("cf-connect-ip"))
	settings.EnableExtendedConnect = true
	require.True(t, settings.SupportsExtendedConnect("connect-ip"))
}
