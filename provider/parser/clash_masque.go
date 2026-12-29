package parser

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

type ClashMASQUEOption struct {
	DialerOptions    `yaml:",inline"`
	ServerOptions    `yaml:",inline"`
	Network          string   `yaml:"network,omitempty"`
	PrivateKey       string   `yaml:"private-key"`
	PublicKey        string   `yaml:"public-key"`
	IPv4             string   `yaml:"ip,omitempty"`
	IPv6             string   `yaml:"ipv6,omitempty"`
	URI              string   `yaml:"uri,omitempty"`
	SNI              string   `yaml:"sni,omitempty"`
	MTU              int      `yaml:"mtu,omitempty"`
	HandshakeTimeout int      `yaml:"handshake-timeout,omitempty"`
	RemoteDNSResolve bool     `yaml:"remote-dns-resolve,omitempty"`
	DNS              []string `yaml:"dns,omitempty"`

	endpoint *option.MASQUEClientEndpointOptions
}

func (o *ClashMASQUEOption) unsupported() string {
	var reason string
	o.endpoint, reason = o.convert()
	return reason
}

func (o *ClashMASQUEOption) Build() any {
	if o.endpoint == nil {
		o.endpoint, _ = o.convert()
	}
	return o.endpoint
}

func (o *ClashMASQUEOption) convert() (*option.MASQUEClientEndpointOptions, string) {
	version := 3
	switch strings.ToLower(strings.TrimSpace(o.Network)) {
	case "", "h3":
	case "h2":
		version = 2
	default:
		return nil, "WARP MASQUE requires network h3 or h2"
	}
	if o.Server == "" || o.Port <= 0 || o.Port > 65535 {
		return nil, "invalid WARP MASQUE server or port"
	}
	if o.MTU < 0 || o.MTU > 65535 || o.HandshakeTimeout < 0 || int64(o.HandshakeTimeout) > (1<<63-1)/int64(time.Second) {
		return nil, "invalid WARP MASQUE mtu or handshake-timeout"
	}
	if o.RemoteDNSResolve && len(o.DNS) > 0 {
		return nil, "WARP MASQUE custom remote DNS requires an inner_domain_resolver"
	}
	// Never put key material or x509 decoder input in subscription warnings.
	keyDER, err := base64.StdEncoding.DecodeString(strings.TrimSpace(o.PrivateKey))
	if err != nil {
		return nil, "invalid WARP MASQUE private-key"
	}
	if _, err = x509.ParseECPrivateKey(keyDER); err != nil {
		return nil, "WARP MASQUE requires an EC private-key in base64 SEC1 format"
	}
	spki, err := base64.StdEncoding.DecodeString(strings.TrimSpace(o.PublicKey))
	if err != nil {
		return nil, "invalid WARP MASQUE public-key"
	}
	publicKey, err := x509.ParsePKIXPublicKey(spki)
	if _, ok := publicKey.(*ecdsa.PublicKey); err != nil || !ok {
		return nil, "WARP MASQUE requires an EC public-key in base64 PKIX format"
	}
	pin := sha256.Sum256(spki)
	uri := strings.TrimSpace(o.URI)
	if uri == "" {
		uri = "https://cloudflareaccess.com/"
	}
	target, err := url.Parse(uri)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Fragment != "" {
		return nil, "invalid WARP MASQUE https uri"
	}
	endpoint := &option.MASQUEClientEndpointOptions{
		DialerOptions:          o.DialerOptions.Build(),
		ServerOptions:          o.ServerOptions.Build(),
		Protocol:               "cf-connect-ip",
		Version:                version,
		DisableVersionFallback: true,
		Path:                   target.RequestURI(),
		Headers:                badoption.HTTPHeader{"Host": {target.Host}, "User-Agent": {""}},
	}
	endpoint.MTU = uint32(o.MTU)
	for index, value := range []string{o.IPv4, o.IPv6} {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			address, addrErr := netip.ParseAddr(value)
			if addrErr != nil || address.Zone() != "" {
				return nil, "invalid WARP MASQUE ip or ipv6"
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		if prefix.Addr().Is4() != (index == 0) || prefix.Addr().Is4In6() {
			return nil, "wrong address family in WARP MASQUE ip or ipv6"
		}
		endpoint.Address = append(endpoint.Address, prefix)
	}
	if len(endpoint.Address) == 0 {
		return nil, "WARP MASQUE requires an ip or ipv6 tunnel address"
	}
	sni := strings.TrimSpace(o.SNI)
	if sni == "" {
		sni = "consumer-masque.cloudflareclient.com"
	}
	endpoint.TLS = &option.OutboundTLSOptions{
		Enabled:                    true,
		ServerName:                 sni,
		HandshakeTimeout:           badoption.Duration(time.Duration(o.HandshakeTimeout) * time.Second),
		CertificatePublicKeySHA256: [][]byte{pin[:]},
		ClientKey:                  []string{string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))},
	}
	if version == 2 {
		endpoint.HTTP2ConnectMode = "plain"
		endpoint.DisableCapsuleContextID = true
		endpoint.Headers["Cf-Connect-Proto"] = []string{endpoint.Protocol}
		endpoint.Headers["Pq-Enabled"] = []string{"false"}
	} else {
		endpoint.HTTP3Options.InitialPacketSize = 1242
		endpoint.HTTP3Options.KeepAlivePeriod = badoption.Duration(30 * time.Second)
	}
	return endpoint, ""
}
