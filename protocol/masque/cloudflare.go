package masque

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/http"
	E "github.com/sagernet/sing/common/exceptions"
)

// WARP authenticates the enrolled EC key, carried in a short-lived certificate.
// Issue it at handshake time so subscriptions remain stable across refreshes and
// long-running endpoints can reconnect after the certificate has expired.
func configureCloudflareClient(options *option.OutboundTLSOptions, client *http.ClientOptions) error {
	if client.Version == 3 {
		// WARP advertises the draft H3_DATAGRAM setting alongside RFC 9297.
		client.HTTP3AdditionalSettings = map[uint64]uint64{0x276: 1}
	}
	if len(options.ClientKey) == 0 || len(options.ClientCertificate) != 0 || options.ClientCertificatePath != "" {
		return nil
	}
	if !options.Enabled || len(options.CertificatePublicKeySHA256) == 0 {
		return E.New("WARP MASQUE requires TLS and a server public key pin")
	}
	block, _ := pem.Decode([]byte(strings.Join(options.ClientKey, "\n")))
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return E.New("expected a WARP MASQUE EC private key")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return E.Cause(err, "parse WARP MASQUE client key")
	}
	options.ClientKey = nil
	client.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		now := time.Now()
		template := &x509.Certificate{
			NotBefore:   now.Add(-time.Minute),
			NotAfter:    now.Add(24 * time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			return nil, E.Cause(err, "create WARP MASQUE client certificate")
		}
		return &tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: key}, nil
	}
	return nil
}
