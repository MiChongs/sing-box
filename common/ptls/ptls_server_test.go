package ptls_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/ptls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

func TestPTLS_Server_EmptyServerName_Error(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	serverOpts := option.InboundTLSOptions{
		Enabled: true,
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
		},
	}

	_, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err == nil {
		t.Fatal("期望空 server_name 抛出错误，实际成功创建")
	}
	if err.Error() != "ptls: server_name cannot be empty" {
		t.Fatalf("错误信息不匹配: %v", err)
	}
}

func TestPTLS_Certificate_DefaultAndCustomValidity(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	defaultOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
		},
	}
	serverDefault, err := ptls.NewServer(context.Background(), nil, defaultOpts)
	if err != nil {
		t.Fatalf("创建默认 Server 失败: %v", err)
	}
	defer serverDefault.Close()

	stdCfgDefault, _ := serverDefault.STDConfig()
	certDefault, err := stdCfgDefault.GetCertificate(&tls.ClientHelloInfo{ServerName: "image.apple.com"})
	if err != nil {
		t.Fatalf("获取默认动态证书失败: %v", err)
	}
	leafCertDefault, _ := x509.ParseCertificate(certDefault.Certificate[0])

	defaultDuration := leafCertDefault.NotAfter.Sub(leafCertDefault.NotBefore)
	expectedDefault := 90*24*time.Hour + 1*time.Hour
	if defaultDuration != expectedDefault {
		t.Fatalf("默认证书有效期不匹配: 期望 %v, 实际 %v", expectedDefault, defaultDuration)
	}

	customValidity := 30 * 24 * time.Hour
	customOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:             true,
			PSK:                 badoption.Listable[string]{pskHex},
			CACertificate:       badoption.Listable[string]{string(caCertPEM)},
			CAKey:               badoption.Listable[string]{string(caKeyPEM)},
			CertificateValidity: badoption.Duration(customValidity),
		},
	}
	serverCustom, err := ptls.NewServer(context.Background(), nil, customOpts)
	if err != nil {
		t.Fatalf("创建自定义 Server 失败: %v", err)
	}
	defer serverCustom.Close()

	stdCfgCustom, _ := serverCustom.STDConfig()
	certCustom, err := stdCfgCustom.GetCertificate(&tls.ClientHelloInfo{ServerName: "image.apple.com"})
	if err != nil {
		t.Fatalf("获取自定义动态证书失败: %v", err)
	}
	leafCertCustom, _ := x509.ParseCertificate(certCustom.Certificate[0])

	customDuration := leafCertCustom.NotAfter.Sub(leafCertCustom.NotBefore)
	expectedCustom := customValidity + 1*time.Hour
	if customDuration != expectedCustom {
		t.Fatalf("自定义证书有效期不匹配: 期望 %v, 实际 %v", expectedCustom, customDuration)
	}
}

func TestPTLS_Certificate_RenewalOnOneThirdValidity(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	validity := 27 * time.Second

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:             true,
			PSK:                 badoption.Listable[string]{pskHex},
			CACertificate:       badoption.Listable[string]{string(caCertPEM)},
			CAKey:               badoption.Listable[string]{string(caKeyPEM)},
			CertificateValidity: badoption.Duration(validity),
			ChainDERSize:        3000,
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	stdCfg, err := server.STDConfig()
	if err != nil {
		t.Fatalf("获取 STDConfig 失败: %v", err)
	}

	helloInfo := &tls.ClientHelloInfo{ServerName: "image.apple.com"}

	cert1, err := stdCfg.GetCertificate(helloInfo)
	if err != nil {
		t.Fatalf("首次获取证书失败: %v", err)
	}

	if cert1.Leaf == nil {
		t.Fatal("生产代码缺陷: 签发的初始证书 cert1.Leaf 为 nil")
	}

	leaf1 := cert1.Leaf
	serial1 := leaf1.SerialNumber
	pubKey1, ok1 := leaf1.PublicKey.(*ecdsa.PublicKey)
	if !ok1 {
		t.Fatalf("叶子公钥不是 ECDSA: %T", leaf1.PublicKey)
	}
	pub1X := new(big.Int).Set(pubKey1.X)
	pub1Y := new(big.Int).Set(pubKey1.Y)

	t.Log("等待后台定时器轮转检测 (约 22 秒)...")
	time.Sleep(22 * time.Second)

	cert2, err := stdCfg.GetCertificate(helloInfo)
	if err != nil {
		t.Fatalf("轮转后获取证书失败: %v", err)
	}

	if cert2.Leaf == nil {
		t.Fatal("生产代码缺陷: 轮转签发的新证书 cert2.Leaf 为 nil")
	}

	leaf2 := cert2.Leaf
	serial2 := leaf2.SerialNumber
	pubKey2, ok2 := leaf2.PublicKey.(*ecdsa.PublicKey)
	if !ok2 {
		t.Fatalf("轮转后叶子公钥不是 ECDSA: %T", leaf2.PublicKey)
	}

	if serial1.Cmp(serial2) == 0 {
		t.Fatalf("证书未在最后 1/3 周期内刷新: 序列号未变 (%v)", serial1)
	}

	if !leaf2.NotAfter.After(leaf1.NotAfter) {
		t.Fatalf("新证书的到期时间未延长: 原 %v, 新 %v", leaf1.NotAfter, leaf2.NotAfter)
	}

	if pub1X.Cmp(pubKey2.X) == 0 && pub1Y.Cmp(pubKey2.Y) == 0 {
		t.Fatal("生产代码缺陷: 证书轮转后公钥坐标未变，未落实无状态私钥工厂化要求")
	}
}

func TestPTLS_Server_MultiPSK(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	psk1 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	psk2 := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	invalidPSK := "1111111111111111111111111111111111111111111111111111111111111111"

	fallbackAddr, closeFallback, _ := startDummyFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{psk1, psk2},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			ChainDERSize:  3000,
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
			},
			TimeTolerance:    badoption.Duration(30 * time.Second),
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建多 PSK Server 失败: %v", err)
	}
	defer server.Close()

	testWithClient := func(t *testing.T, clientPSK string, expectFallback bool) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("监听失败: %v", err)
		}
		defer l.Close()

		var sWg sync.WaitGroup
		var sErr error
		sWg.Add(1)
		go func() {
			defer sWg.Done()
			conn, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			sConn, err := server.ServerHandshake(context.Background(), conn)
			sErr = err
			if sConn != nil {
				_ = sConn.Close()
			}
		}()

		clientOpts := option.OutboundTLSOptions{
			Enabled:     true,
			ServerName:  "image.apple.com",
			Certificate: badoption.Listable[string]{string(caCertPEM)},
			PTLS: &option.OutboundPTLSOptions{
				Enabled:          true,
				PSK:              clientPSK,
				HandshakeTimeout: badoption.Duration(2 * time.Second),
			},
		}
		client, err := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)
		if err != nil {
			t.Fatalf("创建客户端失败: %v", err)
		}

		cRaw, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("拨号失败: %v", err)
		}
		defer cRaw.Close()

		cTLS, cErr := client.ClientHandshake(context.Background(), cRaw)
		if cTLS != nil {
			_ = cTLS.Close()
		}
		sWg.Wait()

		if expectFallback {
			if !errors.Is(sErr, ptls.ErrFallbackCompleted) {
				t.Fatalf("期望触发 Fallback，实际错误: %v", sErr)
			}
		} else {
			if cErr != nil || sErr != nil {
				t.Fatalf("握手失败: cErr=%v, sErr=%v", cErr, sErr)
			}
		}
	}

	t.Run("匹配首个PSK", func(t *testing.T) { testWithClient(t, psk1, false) })
	t.Run("匹配列表中间PSK", func(t *testing.T) { testWithClient(t, psk2, false) })
	t.Run("全不匹配触发Fallback", func(t *testing.T) { testWithClient(t, invalidPSK, true) })
}

func TestPTLS_Server_EmptyPSK_Error(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)

	testCases := []struct {
		name string
		psk  badoption.Listable[string]
	}{
		{"空列表 []", badoption.Listable[string]{}},
		{"空字符串 \"\"", badoption.Listable[string]{""}},
		{"纯空格字符串 \"   \"", badoption.Listable[string]{"   "}},
		{"多项全空列表 [\"\", \"   \"]", badoption.Listable[string]{"", "   "}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			serverOpts := option.InboundTLSOptions{
				Enabled:    true,
				ServerName: "image.apple.com",
				PTLS: &option.InboundPTLSOptions{
					Enabled:       true,
					PSK:           tc.psk,
					CACertificate: badoption.Listable[string]{string(caCertPEM)},
					CAKey:         badoption.Listable[string]{string(caKeyPEM)},
				},
			}

			_, err := ptls.NewServer(context.Background(), nil, serverOpts)
			if err == nil || !strings.Contains(err.Error(), "psk cannot be empty") {
				t.Fatalf("[%s] 期望空 PSK 拦截错误，实际: %v", tc.name, err)
			}
		})
	}
}

func TestPTLS_Certificate_Domains_DecoupledAndWildcard(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	t.Run("配置CertificateDomains优先且解耦外层ServerName", func(t *testing.T) {
		serverOpts := option.InboundTLSOptions{
			Enabled:     true,
			ServerName:  "inbound-entry.example.com",
			ServerNames: badoption.Listable[string]{"other-route.example.com"},
			PTLS: &option.InboundPTLSOptions{
				Enabled:            true,
				PSK:                badoption.Listable[string]{pskHex},
				CACertificate:      badoption.Listable[string]{string(caCertPEM)},
				CAKey:              badoption.Listable[string]{string(caKeyPEM)},
				CertificateDomains: badoption.Listable[string]{"*.apple.com", "apple.com", "*.cdn-apple.com"},
				ChainDERSize:       3000,
			},
		}

		server, err := ptls.NewServer(context.Background(), nil, serverOpts)
		if err != nil {
			t.Fatalf("创建解耦 Server 失败: %v", err)
		}
		defer server.Close()

		stdCfg, err := server.STDConfig()
		if err != nil {
			t.Fatalf("获取 STDConfig 失败: %v", err)
		}

		cert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "image.apple.com"})
		if err != nil {
			t.Fatalf("获取动态证书失败: %v", err)
		}

		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatalf("解析叶子证书失败: %v", err)
		}

		if leaf.Subject.CommonName != "*.apple.com" {
			t.Fatalf("证书 CommonName 不匹配: %s", leaf.Subject.CommonName)
		}

		expectedSANs := []string{"*.apple.com", "apple.com", "*.cdn-apple.com"}
		if len(leaf.DNSNames) != len(expectedSANs) {
			t.Fatalf("SAN 数量不匹配: %v", leaf.DNSNames)
		}

		for _, name := range leaf.DNSNames {
			if name == "inbound-entry.example.com" || name == "other-route.example.com" {
				t.Fatalf("证书 SAN 发生了外层路由域名泄露: %s", name)
			}
		}

		rootPool := x509.NewCertPool()
		rootPool.AppendCertsFromPEM(caCertPEM)

		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "foo.apple.com", Roots: rootPool}); err != nil {
			t.Fatalf("验证泛域名 foo.apple.com 失败: %v", err)
		}
	})

	t.Run("未配置CertificateDomains时向后兼容回退", func(t *testing.T) {
		serverOpts := option.InboundTLSOptions{
			Enabled:     true,
			ServerName:  "image.apple.com",
			ServerNames: badoption.Listable[string]{"*.cdn-apple.com"},
			PTLS: &option.InboundPTLSOptions{
				Enabled:       true,
				PSK:           badoption.Listable[string]{pskHex},
				CACertificate: badoption.Listable[string]{string(caCertPEM)},
				CAKey:         badoption.Listable[string]{string(caKeyPEM)},
				ChainDERSize:  3000,
			},
		}

		server, err := ptls.NewServer(context.Background(), nil, serverOpts)
		if err != nil {
			t.Fatalf("创建兼容 Server 失败: %v", err)
		}
		defer server.Close()

		stdCfg, _ := server.STDConfig()
		cert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "image.apple.com"})
		if err != nil {
			t.Fatalf("获取回退证书失败: %v", err)
		}

		leaf, _ := x509.ParseCertificate(cert.Certificate[0])
		if leaf.Subject.CommonName != "image.apple.com" || len(leaf.DNSNames) != 2 {
			t.Fatalf("回退 SAN 列表不匹配: CN=%s, SANs=%v", leaf.Subject.CommonName, leaf.DNSNames)
		}
	})
}

func TestPTLS_Wildcard_SNI_Matching_Matrix(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	fallbackAddr, closeFallback, fbBuf := startDummyFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	serverOpts := option.InboundTLSOptions{
		Enabled:          true,
		ServerName:       "apple.com",
		ServerNames:      badoption.Listable[string]{"*.apple.com", "specific.service.net"},
		RejectUnknownSNI: true,
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			ChainDERSize:  3000,
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
			},
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 Server 失败: %v", err)
	}
	defer server.Close()

	testMatrix := []struct {
		name        string
		sni         string
		expectMatch bool
	}{
		{"精确匹配根域名", "apple.com", true},
		{"精确匹配列表独立域名", "specific.service.net", true},
		{"泛域名单级子域", "image.apple.com", true},
		{"泛域名字母数字子域", "a123-node.apple.com", true},
		{"大小写无关不敏感", "IMAGE.APPLE.COM", true},
		{"尾部带点完全限定域名", "image.apple.com.", true},
		{"多级跨级子域名拒绝", "cdn.image.apple.com", false},
		{"无前置点前缀伪造拒绝", "fakeapple.com", false},
		{"后缀扩展伪造拒绝", "image.apple.com.cn", false},
		{"攻击者后置劫持拒绝", "image.apple.com.attacker.com", false},
		{"完全无关域名拒绝", "google.com", false},
		{"空SNI请求拒绝", "", false},
	}

	for _, tc := range testMatrix {
		t.Run(tc.name, func(t *testing.T) {
			fbBuf.Reset()

			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("监听失败: %v", err)
			}
			defer l.Close()

			var sWg sync.WaitGroup
			var sErr error
			sWg.Add(1)
			go func() {
				defer sWg.Done()
				conn, acceptErr := l.Accept()
				if acceptErr != nil {
					return
				}
				defer conn.Close()
				_, sErr = server.ServerHandshake(context.Background(), conn)
			}()

			clientConn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatalf("客户端拨号失败: %v", err)
			}
			defer clientConn.Close()

			ch := craftTestClientHello(tc.sni)
			_, _ = clientConn.Write(ch)
			sWg.Wait()

			if tc.expectMatch {
				if !errors.Is(sErr, ptls.ErrFallbackCompleted) || fbBuf.Len() == 0 {
					t.Fatalf("[%s] 期望通过 SNI 校验并 Fallback: err=%v, fbLen=%d", tc.name, sErr, fbBuf.Len())
				}
			} else {
				if sErr == nil || !strings.Contains(sErr.Error(), "sni rejected") || fbBuf.Len() > 0 {
					t.Fatalf("[%s] 期望拒绝未知 SNI: err=%v, fbLen=%d", tc.name, sErr, fbBuf.Len())
				}
			}
		})
	}
}

func TestPTLS_RejectUnknownSNI_DirectClose_NoFallback(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	fallbackAddr, closeFallback, fbBuf := startDummyFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	t.Run("开启RejectUnknownSNI时直接断开连接且零Fallback穿透", func(t *testing.T) {
		fbBuf.Reset()

		serverOpts := option.InboundTLSOptions{
			Enabled:          true,
			ServerName:       "image.apple.com",
			RejectUnknownSNI: true,
			PTLS: &option.InboundPTLSOptions{
				Enabled:       true,
				PSK:           badoption.Listable[string]{pskHex},
				CACertificate: badoption.Listable[string]{string(caCertPEM)},
				CAKey:         badoption.Listable[string]{string(caKeyPEM)},
				ChainDERSize:  3000,
				Fallback: &option.InboundPTLSFallbackOptions{
					Server:     fbHost,
					ServerPort: fbPort,
				},
				HandshakeTimeout: badoption.Duration(2 * time.Second),
			},
		}

		server, err := ptls.NewServer(context.Background(), nil, serverOpts)
		if err != nil {
			t.Fatalf("创建 Server 失败: %v", err)
		}
		defer server.Close()

		l, _ := net.Listen("tcp", "127.0.0.1:0")
		defer l.Close()

		var sWg sync.WaitGroup
		var sErr error
		sWg.Add(1)
		go func() {
			defer sWg.Done()
			conn, _ := l.Accept()
			if conn != nil {
				defer conn.Close()
				_, sErr = server.ServerHandshake(context.Background(), conn)
			}
		}()

		clientConn, _ := net.Dial("tcp", l.Addr().String())
		defer clientConn.Close()

		ch := craftTestClientHello("unauthorized-probe.evil.com")
		_, _ = clientConn.Write(ch)
		sWg.Wait()

		if sErr == nil || !strings.Contains(sErr.Error(), "sni rejected") || fbBuf.Len() > 0 {
			t.Fatalf("未授权流量发生 Fallback 穿透泄露: err=%v, fbLen=%d", sErr, fbBuf.Len())
		}
	})

	t.Run("关闭RejectUnknownSNI时正常回退到Fallback后端", func(t *testing.T) {
		fbBuf.Reset()

		serverOpts := option.InboundTLSOptions{
			Enabled:          true,
			ServerName:       "image.apple.com",
			RejectUnknownSNI: false,
			PTLS: &option.InboundPTLSOptions{
				Enabled:       true,
				PSK:           badoption.Listable[string]{pskHex},
				CACertificate: badoption.Listable[string]{string(caCertPEM)},
				CAKey:         badoption.Listable[string]{string(caKeyPEM)},
				ChainDERSize:  3000,
				Fallback: &option.InboundPTLSFallbackOptions{
					Server:     fbHost,
					ServerPort: fbPort,
				},
				HandshakeTimeout: badoption.Duration(2 * time.Second),
			},
		}

		server, err := ptls.NewServer(context.Background(), nil, serverOpts)
		if err != nil {
			t.Fatalf("创建 Server 失败: %v", err)
		}
		defer server.Close()

		l, _ := net.Listen("tcp", "127.0.0.1:0")
		defer l.Close()

		var sWg sync.WaitGroup
		var sErr error
		sWg.Add(1)
		go func() {
			defer sWg.Done()
			conn, _ := l.Accept()
			if conn != nil {
				defer conn.Close()
				_, sErr = server.ServerHandshake(context.Background(), conn)
			}
		}()

		clientConn, _ := net.Dial("tcp", l.Addr().String())
		defer clientConn.Close()

		ch := craftTestClientHello("unknown-probe.com")
		_, _ = clientConn.Write(ch)
		sWg.Wait()

		if !errors.Is(sErr, ptls.ErrFallbackCompleted) || fbBuf.Len() == 0 {
			t.Fatalf("关闭 reject_unknown_sni 时未成功 Fallback: err=%v, fbLen=%d", sErr, fbBuf.Len())
		}
	})
}

func TestPTLS_Server_RSALeafType_E2E(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	targetLeafSize := 1758
	targetChainSize := 2986

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "fastcdn.hoyoverse.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			LeafType:      "rsa",
			LeafDERSize:   targetLeafSize,
			ChainDERSize:  targetChainSize,
			TargetEntropy: 7.40,
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 RSA Server 失败: %v", err)
	}
	defer server.Close()

	stdCfg, err := server.STDConfig()
	if err != nil {
		t.Fatalf("获取 STDConfig 失败: %v", err)
	}

	cert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "fastcdn.hoyoverse.com"})
	if err != nil {
		t.Fatalf("获取证书失败: %v", err)
	}

	parsedLeaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("解析叶子证书失败: %v", err)
	}

	rsaPub, ok := parsedLeaf.PublicKey.(*rsa.PublicKey)
	if !ok || rsaPub.Size()*8 != 2048 {
		t.Fatalf("叶子公钥不是 RSA-2048: %T", parsedLeaf.PublicKey)
	}

	totalLen := 0
	for _, c := range cert.Certificate {
		totalLen += len(c)
	}
	if totalLen != targetChainSize || len(cert.Certificate[0]) != targetLeafSize {
		t.Fatalf("尺寸偏差: chain=%d (exp %d), leaf=%d (exp %d)", totalLen, targetChainSize, len(cert.Certificate[0]), targetLeafSize)
	}
}

func TestPTLS_Server_JointEntropy_DualCert_E2E(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	targetLeafSize := 1758
	targetChainSize := 2986
	targetEntropy := 7.40

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "fastcdn.hoyoverse.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			LeafType:      "rsa",
			LeafDERSize:   targetLeafSize,
			ChainDERSize:  targetChainSize,
			TargetEntropy: targetEntropy,
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 Server 失败: %v", err)
	}
	defer server.Close()

	stdCfg, err := server.STDConfig()
	if err != nil {
		t.Fatalf("获取 STDConfig 失败: %v", err)
	}

	cert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "fastcdn.hoyoverse.com"})
	if err != nil {
		t.Fatalf("获取证书失败: %v", err)
	}

	if len(cert.Certificate) != 2 {
		t.Fatalf("预期下发双证书模式, 实际: %d", len(cert.Certificate))
	}

	leafDER := cert.Certificate[0]
	attachedDER := cert.Certificate[1]

	if len(leafDER) != targetLeafSize || len(leafDER)+len(attachedDER) != targetChainSize {
		t.Fatalf("尺寸未命中: leaf=%d, total=%d", len(leafDER), len(leafDER)+len(attachedDER))
	}

	chainEntropy := calculateTestEntropy(leafDER, attachedDER)
	entropyDiff := chainEntropy - targetEntropy
	if entropyDiff < 0 {
		entropyDiff = -entropyDiff
	}
	if entropyDiff > 0.035 {
		t.Fatalf("E2E 联合整链熵偏差过大: 目标 %.2f, 实测 %.4f", targetEntropy, chainEntropy)
	}
}

func TestPTLS_E2E_CartesianMatrix_AllCombinations(t *testing.T) {
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	caTypes := []string{"p256", "p384", "p521", "rsa-2048", "rsa-4096", "ed25519"}
	leafTypes := []string{"p256", "p384", "p521", "rsa-2048", "rsa-4096", "ed25519"}

	const targetChainSize = 3500
	const targetLeafSize = 1700

	for _, caType := range caTypes {
		caCertPEM, caKeyPEM, _, _ := generateTestCAWithKey(t, caType)

		for _, leafType := range leafTypes {
			testName := fmt.Sprintf("CA_%s_x_Leaf_%s", caType, leafType)
			t.Run(testName, func(t *testing.T) {
				serverOpts := option.InboundTLSOptions{
					Enabled:    true,
					ServerName: "matrix.apple.com",
					PTLS: &option.InboundPTLSOptions{
						Enabled:          true,
						PSK:              badoption.Listable[string]{pskHex},
						CACertificate:    badoption.Listable[string]{string(caCertPEM)},
						CAKey:            badoption.Listable[string]{string(caKeyPEM)},
						LeafType:         leafType,
						LeafDERSize:      targetLeafSize,
						ChainDERSize:     targetChainSize,
						TargetEntropy:    7.40,
						HandshakeTimeout: badoption.Duration(2 * time.Second),
					},
				}

				server, err := ptls.NewServer(context.Background(), nil, serverOpts)
				if err != nil {
					t.Fatalf("创建 PTLS Server 失败: %v", err)
				}
				defer server.Close()

				clientOpts := option.OutboundTLSOptions{
					Enabled:     true,
					ServerName:  "matrix.apple.com",
					Certificate: badoption.Listable[string]{string(caCertPEM)},
					Insecure:    false,
					PTLS: &option.OutboundPTLSOptions{
						Enabled:          true,
						PSK:              pskHex,
						HandshakeTimeout: badoption.Duration(2 * time.Second),
					},
				}

				client, err := ptls.NewClient(context.Background(), "matrix.apple.com", clientOpts)
				if err != nil {
					t.Fatalf("创建 PTLS Client 失败: %v", err)
				}

				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("监听失败: %v", err)
				}
				defer l.Close()

				var sWg sync.WaitGroup
				var sConn net.Conn
				var sErr error
				sWg.Add(1)

				go func() {
					defer sWg.Done()
					conn, acceptErr := l.Accept()
					if acceptErr != nil {
						sErr = acceptErr
						return
					}
					sConn, sErr = server.ServerHandshake(context.Background(), conn)
					if sErr != nil {
						conn.Close()
					}
				}()

				cRaw, err := net.Dial("tcp", l.Addr().String())
				if err != nil {
					t.Fatalf("客户端拨号失败: %v", err)
				}
				defer cRaw.Close()

				cTLS, cErr := client.ClientHandshake(context.Background(), cRaw)
				if cErr != nil {
					t.Fatalf("客户端握手失败: %v", cErr)
				}
				defer cTLS.Close()

				sWg.Wait()
				if sErr != nil {
					t.Fatalf("服务端握手失败: %v", sErr)
				}
				defer sConn.Close()

				testMsg := "PTLS Matrix Verification Payload\n"
				go func() {
					_, _ = sConn.Write([]byte(testMsg))
				}()

				reader := bufio.NewReader(cTLS)
				line, err := reader.ReadString('\n')
				if err != nil || line != testMsg {
					t.Fatalf("应用层数据回显不匹配: line=%q, err=%v", line, err)
				}

				state := cTLS.ConnectionState()
				if state.Version != tls.VersionTLS13 {
					t.Fatalf("协商版本不是 TLS 1.3: 0x%04x", state.Version)
				}

				totalChainDER := 0
				for _, c := range state.PeerCertificates {
					totalChainDER += len(c.Raw)
				}
				if totalChainDER != targetChainSize {
					t.Fatalf("证书链总 DER 未达精确对齐: 期望 %d, 实际 %d 字节", targetChainSize, totalChainDER)
				}

				leaf := state.PeerCertificates[0]
				switch leafType {
				case "p256", "p384", "p521":
					pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
					if !ok || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || leaf.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
						t.Fatalf("%s 密钥或用法不合规: %T, usage=0x%x", leafType, pub, leaf.KeyUsage)
					}
				case "rsa-2048", "rsa-4096":
					pub, ok := leaf.PublicKey.(*rsa.PublicKey)
					if !ok || leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment) != (x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment) {
						t.Fatalf("%s 密钥或用法不合规: %T, usage=0x%x", leafType, pub, leaf.KeyUsage)
					}
				case "ed25519":
					_, ok := leaf.PublicKey.(ed25519.PublicKey)
					if !ok || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || leaf.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
						t.Fatalf("Ed25519 密钥或用法不合规: %T, usage=0x%x", leaf.PublicKey, leaf.KeyUsage)
					}
				}
			})
		}
	}
}

func TestPTLS_Server_AllLeafTypes_KeyUsage_Matrix(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	testCases := []struct {
		leafType       string
		expectRSA      bool
		expectBits     int
		expectCurve    elliptic.Curve
		expectEd25519  bool
		expectKeyUsage x509.KeyUsage
	}{
		{leafType: "rsa", expectRSA: true, expectBits: 2048, expectKeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
		{leafType: "rsa-2048", expectRSA: true, expectBits: 2048, expectKeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
		{leafType: "rsa-4096", expectRSA: true, expectBits: 4096, expectKeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
		{leafType: "p256", expectCurve: elliptic.P256(), expectKeyUsage: x509.KeyUsageDigitalSignature},
		{leafType: "secp256r1", expectCurve: elliptic.P256(), expectKeyUsage: x509.KeyUsageDigitalSignature},
		{leafType: "", expectCurve: elliptic.P256(), expectKeyUsage: x509.KeyUsageDigitalSignature},
		{leafType: "p384", expectCurve: elliptic.P384(), expectKeyUsage: x509.KeyUsageDigitalSignature},
		{leafType: "ecdsa-p384", expectCurve: elliptic.P384(), expectKeyUsage: x509.KeyUsageDigitalSignature},
		{leafType: "secp384r1", expectCurve: elliptic.P384(), expectKeyUsage: x509.KeyUsageDigitalSignature},
		{leafType: "p521", expectCurve: elliptic.P521(), expectKeyUsage: x509.KeyUsageDigitalSignature},
		{leafType: "ecdsa-p521", expectCurve: elliptic.P521(), expectKeyUsage: x509.KeyUsageDigitalSignature},
		{leafType: "secp521r1", expectCurve: elliptic.P521(), expectKeyUsage: x509.KeyUsageDigitalSignature},
		{leafType: "ed25519", expectEd25519: true, expectKeyUsage: x509.KeyUsageDigitalSignature},
	}

	for _, tc := range testCases {
		name := tc.leafType
		if name == "" {
			name = "default_empty"
		}
		t.Run("LeafType_"+name, func(t *testing.T) {
			serverOpts := option.InboundTLSOptions{
				Enabled:    true,
				ServerName: "image.apple.com",
				PTLS: &option.InboundPTLSOptions{
					Enabled:       true,
					PSK:           badoption.Listable[string]{pskHex},
					CACertificate: badoption.Listable[string]{string(caCertPEM)},
					CAKey:         badoption.Listable[string]{string(caKeyPEM)},
					LeafType:      tc.leafType,
					ChainDERSize:  3000,
				},
			}

			server, err := ptls.NewServer(context.Background(), nil, serverOpts)
			if err != nil {
				t.Fatalf("创建 Server 失败: %v", err)
			}
			defer server.Close()

			stdCfg, err := server.STDConfig()
			if err != nil {
				t.Fatalf("获取 STDConfig 失败: %v", err)
			}

			cert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "image.apple.com"})
			if err != nil {
				t.Fatalf("获取证书失败: %v", err)
			}

			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				t.Fatalf("解析叶子证书失败: %v", err)
			}

			if tc.expectRSA {
				rsaPub, ok := leaf.PublicKey.(*rsa.PublicKey)
				if !ok || rsaPub.Size()*8 != tc.expectBits {
					t.Fatalf("RSA 位宽不匹配: %T", leaf.PublicKey)
				}
			} else if tc.expectEd25519 {
				if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok {
					t.Fatalf("期望 Ed25519 公钥: %T", leaf.PublicKey)
				}
			} else {
				ecPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
				if !ok || ecPub.Curve != tc.expectCurve {
					t.Fatalf("曲线类型不匹配: %T", leaf.PublicKey)
				}
			}

			if leaf.KeyUsage != tc.expectKeyUsage {
				t.Fatalf("KeyUsage 违背预期: 0x%02x", leaf.KeyUsage)
			}
		})
	}
}