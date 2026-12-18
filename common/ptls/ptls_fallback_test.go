package ptls_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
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

func TestPTLS_ExpiredAndFutureDrift_Fallback(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var psk [32]byte
	copy(psk[:], []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef})

	fallbackAddr, closeFallback, _ := startDummyFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
			},
			TimeTolerance:    badoption.Duration(10 * time.Second),
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	testCases := []struct {
		name      string
		tokenTime time.Time
	}{
		{"过期请求（5分钟前）", time.Now().Add(-5 * time.Minute)},
		{"超前未来请求（5分钟后）", time.Now().Add(5 * time.Minute)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			l, _ := net.Listen("tcp", "127.0.0.1:0")
			defer l.Close()

			var serverErr error
			var sWg sync.WaitGroup
			sWg.Add(1)
			go func() {
				defer sWg.Done()
				conn, _ := l.Accept()
				if conn != nil {
					_, serverErr = server.ServerHandshake(context.Background(), conn)
				}
			}()

			clientConn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatalf("拨号失败: %v", err)
			}
			defer clientConn.Close()

			header := make([]byte, 76)
			header[0] = 0x16
			header[1], header[2] = 0x03, 0x01
			header[3], header[4] = 0x00, 0x47
			header[5] = 0x01
			randBytes := make([]byte, 32)
			_, _ = rand.Read(randBytes)
			copy(header[11:43], randBytes)
			header[43] = 32

			sessionID := ptls.PackSessionID(&psk, randBytes, tc.tokenTime)
			copy(header[44:76], sessionID[:])

			_, _ = clientConn.Write(header)

			reply := make([]byte, 256)
			_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _ := clientConn.Read(reply)
			sWg.Wait()

			if !errors.Is(serverErr, ptls.ErrFallbackCompleted) || !bytes.Contains(reply[:n], []byte("FALLBACK_SUCCESS")) {
				t.Fatalf("[%s] 未完成 Fallback: err=%v", tc.name, serverErr)
			}
		})
	}
}

func TestPTLS_ActiveProbe_Fallback(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	fallbackAddr, closeFallback, receivedBuf := startDummyFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
			},
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()

	var serverErr error
	var sWg sync.WaitGroup
	sWg.Add(1)
	go func() {
		defer sWg.Done()
		conn, _ := l.Accept()
		if conn != nil {
			_, serverErr = server.ServerHandshake(context.Background(), conn)
		}
	}()

	clientConn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("拨号失败: %v", err)
	}
	defer clientConn.Close()

	probePayload := []byte("GET /probe HTTP/1.1\r\nHost: image.apple.com\r\n\r\n")
	_, _ = clientConn.Write(probePayload)

	reply := make([]byte, 256)
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := clientConn.Read(reply)
	sWg.Wait()

	if !errors.Is(serverErr, ptls.ErrFallbackCompleted) || !bytes.Contains(receivedBuf.Bytes(), probePayload) || !bytes.Contains(reply[:n], []byte("FALLBACK_SUCCESS")) {
		t.Fatalf("探测流量未正确中继至 Fallback: %v", serverErr)
	}
}

func TestPTLS_Fallback_QPSLimit(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	fallbackAddr, closeFallback, _ := startDummyFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
				QPS:        1,
			},
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	defer listener.Close()

	var hitRateLimit bool
	var mu sync.Mutex

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				_, sErr := server.ServerHandshake(context.Background(), c)
				if errors.Is(sErr, ptls.ErrFallbackRateLimited) {
					mu.Lock()
					hitRateLimit = true
					mu.Unlock()
				}
			}(conn)
		}
	}()

	probe := []byte("INVALID_PROBE_TRAFFIC\r\n")
	for i := 0; i < 10; i++ {
		conn, dialErr := net.Dial("tcp", listener.Addr().String())
		if dialErr == nil {
			_, _ = conn.Write(probe)
			time.Sleep(10 * time.Millisecond)
			conn.Close()
		}
	}

	time.Sleep(150 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if !hitRateLimit {
		t.Fatal("高频探测未触发 ErrFallbackRateLimited 限频阻断")
	}
}

func TestPTLS_Fallback_BandwidthParse(t *testing.T) {
	cases := []struct {
		input    string
		expected int64
	}{
		{"50kb/s", 50 * 1024},
		{"100kb", 100 * 1024},
		{"1mb/s", 1024 * 1024},
		{"10mib", 10 * 1024 * 1024},
		{"100b", 100},
		{"", 0},
	}
	for _, tc := range cases {
		val, err := ptls.ParseBandwidth(tc.input)
		if err != nil || val != tc.expected {
			t.Fatalf("ParseBandwidth(%q) = %d, err=%v (期望 %d)", tc.input, val, err, tc.expected)
		}
	}
}

func TestPTLS_Fallback_Disabled(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	fallbackAddr, closeFallback, receivedBuf := startDummyFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	t.Run("禁用Fallback时阻断探测中继", func(t *testing.T) {
		falseVal := false
		serverOpts := option.InboundTLSOptions{
			Enabled:    true,
			ServerName: "image.apple.com",
			PTLS: &option.InboundPTLSOptions{
				Enabled:       true,
				PSK:           badoption.Listable[string]{pskHex},
				CACertificate: badoption.Listable[string]{string(caCertPEM)},
				CAKey:         badoption.Listable[string]{string(caKeyPEM)},
				Fallback: &option.InboundPTLSFallbackOptions{
					Enabled:    &falseVal,
					Server:     fbHost,
					ServerPort: fbPort,
				},
				HandshakeTimeout: badoption.Duration(2 * time.Second),
			},
		}

		server, err := ptls.NewServer(context.Background(), nil, serverOpts)
		if err != nil {
			t.Fatalf("创建 PTLS Server 失败: %v", err)
		}
		defer server.Close()

		listener, _ := net.Listen("tcp", "127.0.0.1:0")
		defer listener.Close()

		var serverErr error
		var sWg sync.WaitGroup
		sWg.Add(1)
		go func() {
			defer sWg.Done()
			conn, _ := listener.Accept()
			if conn != nil {
				_, serverErr = server.ServerHandshake(context.Background(), conn)
			}
		}()

		clientConn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("拨号失败: %v", err)
		}
		defer clientConn.Close()

		probePayload := []byte("INVALID_PROBE\r\n")
		_, _ = clientConn.Write(probePayload)

		reply := make([]byte, 256)
		_ = clientConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _ := clientConn.Read(reply)
		sWg.Wait()

		if serverErr == nil || !strings.Contains(serverErr.Error(), "fallback is disabled") {
			t.Fatalf("期望返回 fallback is disabled 错误，实际: %v", serverErr)
		}
		if receivedBuf.Len() > 0 {
			t.Fatalf("禁用 Fallback 时目标后端不应收到任何数据，实际收到: %d 字节", receivedBuf.Len())
		}
		if n > 0 {
			t.Fatalf("禁用 Fallback 时客户端不应收到来自中继的响应，实际收到: %d 字节", n)
		}
	})

	t.Run("Fallback禁用但AutoProbe可独立声明", func(t *testing.T) {
		falseVal := false
		serverOpts := option.InboundTLSOptions{
			Enabled:    true,
			ServerName: "image.apple.com",
			PTLS: &option.InboundPTLSOptions{
				Enabled:       true,
				PSK:           badoption.Listable[string]{pskHex},
				CACertificate: badoption.Listable[string]{string(caCertPEM)},
				CAKey:         badoption.Listable[string]{string(caKeyPEM)},
				Fallback: &option.InboundPTLSFallbackOptions{
					Enabled:    &falseVal,
					AutoProbe:  true,
					Server:     fbHost,
					ServerPort: fbPort,
				},
				HandshakeTimeout: badoption.Duration(2 * time.Second),
			},
		}

		server, err := ptls.NewServer(context.Background(), nil, serverOpts)
		if err != nil {
			t.Fatalf("创建配置解耦 Server 失败: %v", err)
		}
		defer server.Close()

		stdCfg, err := server.STDConfig()
		if err != nil {
			t.Fatalf("获取 STDConfig 失败: %v", err)
		}

		cert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "image.apple.com"})
		if err != nil || cert == nil {
			t.Fatalf("获取证书失败: %v", err)
		}
	})
}

func TestPTLS_Server_Fallback_AutoProbe_StartupAdaptation(t *testing.T) {
	if testing.Short() {
		t.Skip("跳过耗时约 31 秒的启动探测定时器全真测试 (-short)")
	}

	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成目标 RSA 私钥失败: %v", err)
	}

	targetSNI := "target-cdn.apple.com"
	fbTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(123456),
		Subject:      pkix.Name{CommonName: targetSNI},
		DNSNames:     []string{targetSNI},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	fbCertDER, err := x509.CreateCertificate(rand.Reader, fbTmpl, fbTmpl, &rsaPriv.PublicKey, rsaPriv)
	if err != nil {
		t.Fatalf("签发目标服务端证书失败: %v", err)
	}

	fbTLSListener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{fbCertDER}, PrivateKey: rsaPriv}},
	})
	if err != nil {
		t.Fatalf("启动 Fallback TLS 失败: %v", err)
	}
	defer fbTLSListener.Close()

	go func() {
		for {
			conn, acceptErr := fbTLSListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	fbHost, fbPort := parseHostPort(t, fbTLSListener.Addr().String())
	expectedTargetSize := len(fbCertDER)

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: targetSNI,
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			LeafType:      "ecdsa-p256",
			LeafDERSize:   800,
			ChainDERSize:  1800,
			TargetEntropy: 7.40,
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
				AutoProbe:  true,
				Timeout:    badoption.Duration(3 * time.Second),
			},
			HandshakeTimeout: badoption.Duration(3 * time.Second),
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建自适应 Server 失败: %v", err)
	}
	defer server.Close()

	stdCfg, err := server.STDConfig()
	if err != nil {
		t.Fatalf("获取 STDConfig 失败: %v", err)
	}

	initCert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: targetSNI})
	if err != nil {
		t.Fatalf("冷启动获取证书失败: %v", err)
	}
	if _, ok := initCert.Leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("冷启动公钥不是 ECDSA: %T", initCert.Leaf.PublicKey)
	}

	t.Log("等待后台启动探测定时器自然触发 (约 31.5 秒)...")
	time.Sleep(31500 * time.Millisecond)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动监听失败: %v", err)
	}
	defer l.Close()

	var sWg sync.WaitGroup
	sWg.Add(1)
	go func() {
		defer sWg.Done()
		conn, _ := l.Accept()
		if conn != nil {
			defer conn.Close()
			_, _ = server.ServerHandshake(context.Background(), conn)
		}
	}()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  targetSNI,
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              pskHex,
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}
	client, err := ptls.NewClient(context.Background(), targetSNI, clientOpts)
	if err != nil {
		t.Fatalf("创建客户端失败: %v", err)
	}

	cRaw, _ := net.Dial("tcp", l.Addr().String())
	defer cRaw.Close()

	cTLS, cErr := client.ClientHandshake(context.Background(), cRaw)
	if cErr != nil {
		t.Fatalf("握手失败: %v", cErr)
	}
	defer cTLS.Close()
	sWg.Wait()

	peerCert := cTLS.ConnectionState().PeerCertificates[0]
	rsaPub, isRSA := peerCert.PublicKey.(*rsa.PublicKey)
	if !isRSA || rsaPub.Size()*8 != 2048 {
		t.Fatalf("启动探测后未热更至 RSA-2048: %T", peerCert.PublicKey)
	}

	totalChainLen := 0
	for _, c := range cTLS.ConnectionState().PeerCertificates {
		totalChainLen += len(c.Raw)
	}
	if totalChainLen != expectedTargetSize {
		t.Fatalf("整链尺寸未达成精确同步: 期望 %d, 实际 %d", expectedTargetSize, totalChainLen)
	}
}

func TestPTLS_Server_Fallback_AutoProbe_Renewal_Adaptation(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	targetSNI := "renewal-probe.apple.com"
	fbTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(654321),
		Subject:      pkix.Name{CommonName: targetSNI},
		DNSNames:     []string{targetSNI},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	fbCertDER, _ := x509.CreateCertificate(rand.Reader, fbTmpl, fbTmpl, &rsaPriv.PublicKey, rsaPriv)

	fbListener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{fbCertDER}, PrivateKey: rsaPriv}},
	})
	if err != nil {
		t.Fatalf("启动 Fallback 失败: %v", err)
	}
	defer fbListener.Close()

	go func() {
		for {
			c, err := fbListener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	fbHost, fbPort := parseHostPort(t, fbListener.Addr().String())

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: targetSNI,
		PTLS: &option.InboundPTLSOptions{
			Enabled:             true,
			PSK:                 badoption.Listable[string]{pskHex},
			CACertificate:       badoption.Listable[string]{string(caCertPEM)},
			CAKey:               badoption.Listable[string]{string(caKeyPEM)},
			LeafType:            "ecdsa-p256",
			CertificateValidity: badoption.Duration(27 * time.Second),
			ChainDERSize:        2000,
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
				AutoProbe:  true,
				Timeout:    badoption.Duration(2 * time.Second),
			},
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 Server 失败: %v", err)
	}
	defer server.Close()

	stdCfg, _ := server.STDConfig()
	initCert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: targetSNI})
	if err != nil || initCert.Leaf == nil {
		t.Fatalf("初始获取证书失败: %v", err)
	}
	if _, ok := initCert.Leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("初始公钥不是 ECDSA: %T", initCert.Leaf.PublicKey)
	}

	t.Log("等待后台轮转定时器触发前置 Fallback 探知 (约 22 秒)...")
	time.Sleep(22 * time.Second)

	renewedCert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: targetSNI})
	if err != nil {
		t.Fatalf("轮转后获取证书失败: %v", err)
	}

	rsaPub, ok := renewedCert.Leaf.PublicKey.(*rsa.PublicKey)
	if !ok || rsaPub.Size()*8 != 2048 {
		t.Fatalf("证书到期轮转时未将参数同步为 RSA-2048: %T", renewedCert.Leaf.PublicKey)
	}
}

func TestPTLS_Server_Fallback_AutoProbe_EntropyRejection(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	zeroPad := make([]byte, 8000)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(5555),
		Subject:      pkix.Name{CommonName: "low-entropy.apple.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtraExtensions: []pkix.Extension{
			{
				Id:    []int{1, 2, 840, 113549, 1, 9, 999},
				Value: zeroPad,
			},
		},
	}
	lowEntropyDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaPriv.PublicKey, rsaPriv)
	if err != nil {
		t.Fatalf("创建低熵证书失败: %v", err)
	}

	fbListener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{lowEntropyDER}, PrivateKey: rsaPriv}},
	})
	if err != nil {
		t.Fatalf("启动低熵监听失败: %v", err)
	}
	defer fbListener.Close()

	go func() {
		for {
			c, err := fbListener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	fbHost, fbPort := parseHostPort(t, fbListener.Addr().String())

	const baselineEntropy = 7.40
	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "low-entropy.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:             true,
			PSK:                 badoption.Listable[string]{pskHex},
			CACertificate:       badoption.Listable[string]{string(caCertPEM)},
			CAKey:               badoption.Listable[string]{string(caKeyPEM)},
			LeafType:            "ecdsa-p256",
			TargetEntropy:       baselineEntropy,
			CertificateValidity: badoption.Duration(27 * time.Second),
			ChainDERSize:        3000,
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
				AutoProbe:  true,
			},
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 Server 失败: %v", err)
	}
	defer server.Close()

	t.Log("等待后台轮转定时器触发 (约 22 秒)...")
	time.Sleep(22 * time.Second)

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()

	go func() {
		conn, _ := l.Accept()
		if conn != nil {
			defer conn.Close()
			_, _ = server.ServerHandshake(context.Background(), conn)
		}
	}()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "low-entropy.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		PTLS: &option.OutboundPTLSOptions{
			Enabled: true,
			PSK:     pskHex,
		},
	}
	client, _ := ptls.NewClient(context.Background(), "low-entropy.apple.com", clientOpts)
	cRaw, _ := net.Dial("tcp", l.Addr().String())
	defer cRaw.Close()

	cTLS, cErr := client.ClientHandshake(context.Background(), cRaw)
	if cErr != nil {
		t.Fatalf("低熵防御后客户端握手失败: %v", cErr)
	}
	defer cTLS.Close()

	peerCert := cTLS.ConnectionState().PeerCertificates[0]
	if _, ok := peerCert.PublicKey.(*rsa.PublicKey); !ok {
		t.Fatalf("公钥算法类型未按预期更新为 RSA: %T", peerCert.PublicKey)
	}

	actualChainEntropy := calculateTestEntropy(peerCert.Raw)
	if actualChainEntropy < 7.00 {
		t.Fatalf("严重漏洞: 下行证书被远端异常低熵污染: 实测 %.4f", actualChainEntropy)
	}
}

func TestPTLS_Server_Fallback_AutoProbe_FailureFallbackToOld(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	lTemp, _ := net.Listen("tcp", "127.0.0.1:0")
	unreachableAddr := lTemp.Addr().String()
	lTemp.Close()

	fbHost, fbPort := parseHostPort(t, unreachableAddr)

	const originalChainSize = 2500
	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:             true,
			PSK:                 badoption.Listable[string]{pskHex},
			CACertificate:       badoption.Listable[string]{string(caCertPEM)},
			CAKey:               badoption.Listable[string]{string(caKeyPEM)},
			LeafType:            "ecdsa-p256",
			CertificateValidity: badoption.Duration(27 * time.Second),
			ChainDERSize:        originalChainSize,
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
				AutoProbe:  true,
				Timeout:    badoption.Duration(500 * time.Millisecond),
			},
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 Server 失败: %v", err)
	}
	defer server.Close()

	t.Log("等待轮转定时器触发宕机探测并降级 (约 22 秒)...")
	time.Sleep(22 * time.Second)

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()

	go func() {
		conn, _ := l.Accept()
		if conn != nil {
			defer conn.Close()
			_, _ = server.ServerHandshake(context.Background(), conn)
		}
	}()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		PTLS: &option.OutboundPTLSOptions{
			Enabled: true,
			PSK:     pskHex,
		},
	}
	client, err := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)
	if err != nil {
		t.Fatalf("创建客户端失败: %v", err)
	}

	cRaw, _ := net.Dial("tcp", l.Addr().String())
	defer cRaw.Close()

	cTLS, cErr := client.ClientHandshake(context.Background(), cRaw)
	if cErr != nil {
		t.Fatalf("探测失败降级后客户端握手失败: %v", cErr)
	}
	defer cTLS.Close()

	peerCert := cTLS.ConnectionState().PeerCertificates[0]
	if _, ok := peerCert.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("保底证书算法异常: %T", peerCert.PublicKey)
	}
}