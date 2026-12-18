package ptls

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

type InspectOptions struct {
	Target  string
	SNI     string
	Mode    string
	Timeout time.Duration
	Dialer  DialContextFunc
}

type CertDetail struct {
	SubjectCN string
	IssuerCN  string
	DERSize   int
	PEMSize   int
	Entropy   float64
}

type CertProbeResult struct {
	Host               string
	Port               uint16
	Mode               string
	SNI                string
	NegotiatedVersion  string
	Certificates       []*x509.Certificate
	SubjectCN          string
	IssuerCN           string
	KeyTypeStr         string
	DNSNames           []string
	LeafDERSize        int
	LeafPEMSize        int
	LeafEntropy        float64
	ChainDetails       []CertDetail
	ChainDERSize       int
	ChainPEMSize       int
	ChainEntropy       float64
	LeafTypeConfig     string
	UnsupportedWarning string
}

func InspectCert(ctx context.Context, opts InspectOptions) (*CertProbeResult, error) {
	host, portStr, err := net.SplitHostPort(opts.Target)
	if err != nil {
		host = strings.Trim(opts.Target, "[]")
		portStr = "443"
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, E.Cause(err, "ptls: parse port")
	}

	sni := opts.SNI
	if sni == "" {
		sni = host
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	mode := strings.ToLower(opts.Mode)
	if mode == "" {
		mode = "tcp"
	}

	var (
		certs      []*x509.Certificate
		versionStr string
	)

	switch mode {
	case "tcp":
		certs, versionStr, err = inspectCertTCP(ctx, host, portStr, uint16(port), sni, timeout, opts.Dialer)
	case "udp", "quic":
		certs, versionStr, err = inspectCertQUIC(ctx, host, portStr, uint16(port), sni, timeout, opts.Dialer)
	default:
		return nil, E.New("ptls: unsupported mode: ", opts.Mode, " (expected tcp or udp)")
	}
	if err != nil {
		return nil, err
	}

	if len(certs) == 0 {
		return nil, errors.New("ptls: no peer certificates returned")
	}

	// 1. 测量叶子证书尺寸与信息熵
	leafRaw := certs[0].Raw
	leafDERSize := len(leafRaw)
	leafPEMBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafRaw})
	leafPEMSize := len(leafPEMBytes)
	leafEntropy := CalculateEntropy(leafRaw)

	// 2. 测量证书链各节点与整链尺寸及联合熵
	derSlices := make([][]byte, len(certs))
	chainDERSize := 0
	chainPEMSize := 0
	chainDetails := make([]CertDetail, len(certs))

	for i, cert := range certs {
		cRaw := cert.Raw
		chainDERSize += len(cRaw)
		derSlices[i] = cRaw
		pemBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cRaw})
		pemLen := len(pemBlock)
		chainPEMSize += pemLen
		cEntropy := CalculateEntropy(cRaw)
		chainDetails[i] = CertDetail{
			SubjectCN: cert.Subject.CommonName,
			IssuerCN:  cert.Issuer.CommonName,
			DERSize:   len(cRaw),
			PEMSize:   pemLen,
			Entropy:   cEntropy,
		}
	}
	chainEntropy := CalculateEntropy(derSlices...)

	// 3. 提取公钥算法并映射为 PTLS 推荐配置
	var (
		keyTypeStr         string
		leafTypeConfig     string
		unsupportedWarning string
	)
	switch pub := certs[0].PublicKey.(type) {
	case *ecdsa.PublicKey:
		curveName := pub.Curve.Params().Name
		keyTypeStr = fmt.Sprintf("ECDSA (%s)", curveName)
		switch curveName {
		case "P-256":
			leafTypeConfig = "ecdsa-p256"
		case "P-384":
			leafTypeConfig = "ecdsa-p384"
		case "P-521":
			leafTypeConfig = "ecdsa-p521"
		default:
			unsupportedWarning = fmt.Sprintf("Target certificate uses unsupported curve %s. PTLS supports ECDSA (P-256, P-384, P-521), RSA (2048, 4096), and Ed25519.", curveName)
		}
	case *rsa.PublicKey:
		bits := pub.Size() * 8
		keyTypeStr = fmt.Sprintf("RSA (%d-bit)", bits)
		switch bits {
		case 2048:
			leafTypeConfig = "rsa-2048"
		case 4096:
			leafTypeConfig = "rsa-4096"
		default:
			unsupportedWarning = fmt.Sprintf("Target certificate uses RSA %d-bit. PTLS supports 2048-bit and 4096-bit RSA keys.", bits)
		}
	case ed25519.PublicKey:
		keyTypeStr = "Ed25519"
		leafTypeConfig = "ed25519"
	default:
		keyTypeStr = "Unknown"
		unsupportedWarning = "Target certificate uses an unsupported public key algorithm. PTLS supports ECDSA (P-256, P-384, P-521), RSA (2048, 4096), and Ed25519."
	}

	return &CertProbeResult{
		Host:               host,
		Port:               uint16(port),
		Mode:               opts.Mode,
		SNI:                sni,
		NegotiatedVersion:  versionStr,
		Certificates:       certs,
		SubjectCN:          certs[0].Subject.CommonName,
		IssuerCN:           certs[0].Issuer.CommonName,
		KeyTypeStr:         keyTypeStr,
		DNSNames:           certs[0].DNSNames,
		LeafDERSize:        leafDERSize,
		LeafPEMSize:        leafPEMSize,
		LeafEntropy:        leafEntropy,
		ChainDetails:       chainDetails,
		ChainDERSize:       chainDERSize,
		ChainPEMSize:       chainPEMSize,
		ChainEntropy:       chainEntropy,
		LeafTypeConfig:     leafTypeConfig,
		UnsupportedWarning: unsupportedWarning,
	}, nil
}

func inspectCertTCP(ctx context.Context, host, portStr string, port uint16, sni string, timeout time.Duration, dialFn DialContextFunc) ([]*x509.Certificate, string, error) {
	var (
		rawConn net.Conn
		err     error
	)
	targetAddr := net.JoinHostPort(host, portStr)
	if dialFn != nil {
		rawConn, err = dialFn(ctx, "tcp", targetAddr)
		if err != nil {
			return nil, "", E.Cause(err, "dial tcp")
		}
	} else {
		dialer := &net.Dialer{Timeout: timeout}
		rawConn, err = dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			return nil, "", E.Cause(err, "dial tcp")
		}
	}
	defer rawConn.Close()

	tlsConfig := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	tlsConn := tls.Client(rawConn, tlsConfig)
	defer tlsConn.Close()

	if err = tlsConn.HandshakeContext(ctx); err != nil {
		return nil, "", E.Cause(err, "tls handshake")
	}

	state := tlsConn.ConnectionState()
	versionStr := "TLS 1.2"
	if state.Version == tls.VersionTLS13 {
		versionStr = "TLS 1.3"
	}
	return state.PeerCertificates, versionStr, nil
}