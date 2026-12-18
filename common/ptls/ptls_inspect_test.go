package ptls_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/ptls"
)

func TestPTLS_InspectCert_TCP(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成 RSA 密钥失败: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		Subject:      pkix.Name{CommonName: "inspect-tcp.apple.com"},
		DNSNames:     []string{"inspect-tcp.apple.com", "alt-inspect.apple.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaPriv.PublicKey, rsaPriv)
	if err != nil {
		t.Fatalf("签发测试服务端证书失败: %v", err)
	}

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: rsaPriv}},
	})
	if err != nil {
		t.Fatalf("启动测试 TLS 监听失败: %v", err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	res, err := ptls.InspectCert(context.Background(), ptls.InspectOptions{
		Target:  listener.Addr().String(),
		SNI:     "inspect-tcp.apple.com",
		Mode:    "tcp",
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("InspectCert TCP 执行失败: %v", err)
	}

	if res.LeafTypeConfig != "rsa-2048" {
		t.Fatalf("公钥算法识别错误: 期望 rsa-2048, 实际得到 %s", res.LeafTypeConfig)
	}
	if res.SubjectCN != "inspect-tcp.apple.com" {
		t.Fatalf("Subject CN 识别错误: %s", res.SubjectCN)
	}
	if res.LeafDERSize != len(certDER) {
		t.Fatalf("LeafDERSize 测量偏差: 期望 %d, 实际 %d", len(certDER), res.LeafDERSize)
	}
	if res.ChainDERSize != len(certDER) {
		t.Fatalf("ChainDERSize 测量偏差: 期望 %d, 实际 %d", len(certDER), res.ChainDERSize)
	}
	if len(res.DNSNames) != 2 || res.DNSNames[0] != "inspect-tcp.apple.com" || res.DNSNames[1] != "alt-inspect.apple.com" {
		t.Fatalf("SAN 列表提取不匹配: %v", res.DNSNames)
	}
	if res.ChainEntropy <= 0 {
		t.Fatalf("香农信息熵未正确计算: %.4f", res.ChainEntropy)
	}
	if res.UnsupportedWarning != "" {
		t.Fatalf("出现非预期的不兼容告警: %s", res.UnsupportedWarning)
	}
}

func TestPTLS_InspectCert_DialerFunc(t *testing.T) {
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(888),
		Subject:      pkix.Name{CommonName: "dialer.apple.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaPriv.PublicKey, rsaPriv)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: rsaPriv}},
	})
	if err != nil {
		t.Fatalf("启动监听失败: %v", err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	var dialCount int32
	customDialer := func(ctx context.Context, network, address string) (net.Conn, error) {
		atomic.AddInt32(&dialCount, 1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}

	res, err := ptls.InspectCert(context.Background(), ptls.InspectOptions{
		Target:  listener.Addr().String(),
		SNI:     "dialer.apple.com",
		Mode:    "tcp",
		Timeout: 3 * time.Second,
		Dialer:  customDialer,
	})
	if err != nil {
		t.Fatalf("带自定义拨号器的 InspectCert 失败: %v", err)
	}

	if atomic.LoadInt32(&dialCount) < 1 {
		t.Fatal("自定义 DialContextFunc 未被底层网络探测调用，代理抽象层失效")
	}
	if res.LeafDERSize != len(certDER) {
		t.Fatalf("证书尺寸测量异常: %d", res.LeafDERSize)
	}
}

func TestPTLS_InspectCert_IncompatibleAlgorithm_Warning(t *testing.T) {
	rsa3072Priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatalf("生成 RSA-3072 密钥失败: %v", err)
	}

	targetSNI := "incompatible.apple.com"
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1122),
		Subject:      pkix.Name{CommonName: targetSNI},
		DNSNames:     []string{targetSNI},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	rsa3072DER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsa3072Priv.PublicKey, rsa3072Priv)
	if err != nil {
		t.Fatalf("签发 RSA-3072 证书失败: %v", err)
	}

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{rsa3072DER}, PrivateKey: rsa3072Priv}},
	})
	if err != nil {
		t.Fatalf("启动监听失败: %v", err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	res, err := ptls.InspectCert(context.Background(), ptls.InspectOptions{
		Target:  listener.Addr().String(),
		SNI:     targetSNI,
		Mode:    "tcp",
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("InspectCert 执行失败: %v", err)
	}

	if res.UnsupportedWarning == "" || !strings.Contains(res.UnsupportedWarning, "RSA 3072-bit") {
		t.Fatalf("针对 RSA-3072 算法未产生预期的不兼容告警: %q", res.UnsupportedWarning)
	}
	if res.LeafTypeConfig != "" {
		t.Fatalf("不兼容算法错误地输出了推荐配置类型: %s", res.LeafTypeConfig)
	}
	if res.LeafDERSize != len(rsa3072DER) {
		t.Fatalf("叶子尺寸测量偏差: 期望 %d, 实际 %d", len(rsa3072DER), res.LeafDERSize)
	}
}