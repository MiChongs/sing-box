//go:build with_quic

package ptls_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/common/ptls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

func startDummyUDPFallbackServer(t *testing.T) (addr string, closeFn func(), receivedData *bytes.Buffer) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动 Dummy UDP Fallback 监听失败: %v", err)
	}

	buf := new(bytes.Buffer)
	var mu sync.Mutex

	go func() {
		tmp := make([]byte, 65536)
		for {
			n, rAddr, err := conn.ReadFrom(tmp)
			if err != nil {
				return
			}
			if n > 0 {
				mu.Lock()
				buf.Write(tmp[:n])
				mu.Unlock()
				_, _ = conn.WriteTo([]byte("UDP_FALLBACK_SUCCESS"), rAddr)
			}
		}
	}()

	closeFn = func() {
		_ = conn.Close()
	}
	return conn.LocalAddr().String(), closeFn, buf
}

func TestPTLS_QUIC_E2E_Success(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		ALPN:       badoption.Listable[string]{"h3"},
		PTLS: &option.InboundPTLSOptions{
			Enabled:          true,
			PSK:              badoption.Listable[string]{pskHex},
			CACertificate:    badoption.Listable[string]{string(caCertPEM)},
			CAKey:            badoption.Listable[string]{string(caKeyPEM)},
			ChainDERSize:     3000,
			TimeTolerance:    badoption.Duration(30 * time.Second),
			HandshakeTimeout: badoption.Duration(3 * time.Second),
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	serverTLSConf, err := server.STDConfig()
	if err != nil {
		t.Fatalf("获取服务端 STDConfig 失败: %v", err)
	}

	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLSConf, &quic.Config{
		MaxIdleTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("QUIC 监听失败: %v", err)
	}
	defer listener.Close()

	testPayload := "Hello, QUIC PTLS Secure Tunnel!\n"
	var sErr error
	var sWg sync.WaitGroup
	sWg.Add(1)

	go func() {
		defer sWg.Done()
		conn, err := listener.Accept(context.Background())
		if err != nil {
			sErr = err
			return
		}
		defer conn.CloseWithError(0, "")

		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			sErr = err
			return
		}
		defer stream.Close()

		reader := bufio.NewReader(stream)
		line, err := reader.ReadString('\n')
		if err != nil {
			sErr = err
			return
		}
		_, _ = stream.Write([]byte(line))
		_, _ = reader.ReadByte()
	}()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		ALPN:        badoption.Listable[string]{"h3"},
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              pskHex,
			HandshakeTimeout: badoption.Duration(3 * time.Second),
		},
	}

	client, err := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)
	if err != nil {
		t.Fatalf("创建 PTLS Client 失败: %v", err)
	}

	clientTLSConf, err := client.STDConfig()
	if err != nil {
		t.Fatalf("获取客户端 STDConfig 失败: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLSConf, &quic.Config{
		MaxIdleTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("QUIC 客户端拨号失败: %v", err)
	}
	defer conn.CloseWithError(0, "")

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("QUIC 打开流失败: %v", err)
	}
	defer stream.Close()

	if _, err := stream.Write([]byte(testPayload)); err != nil {
		t.Fatalf("QUIC 流写入失败: %v", err)
	}

	reader := bufio.NewReader(stream)
	echoLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("QUIC 流读取回显失败: %v", err)
	}
	if echoLine != testPayload {
		t.Fatalf("QUIC 回显内容不匹配: 期望 %q, 得到 %q", testPayload, echoLine)
	}

	_ = stream.Close()
	sWg.Wait()
	if sErr != nil {
		t.Fatalf("QUIC 服务端错误: %v", sErr)
	}
}

func TestPTLS_QUIC_Concurrent_Connection_Isolation(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		ALPN:       badoption.Listable[string]{"h3"},
		PTLS: &option.InboundPTLSOptions{
			Enabled:          true,
			PSK:              badoption.Listable[string]{pskHex},
			CACertificate:    badoption.Listable[string]{string(caCertPEM)},
			CAKey:            badoption.Listable[string]{string(caKeyPEM)},
			ChainDERSize:     3000,
			TimeTolerance:    badoption.Duration(30 * time.Second),
			HandshakeTimeout: badoption.Duration(3 * time.Second),
		},
	}
	server, _ := ptls.NewServer(context.Background(), nil, serverOpts)
	defer server.Close()
	serverTLSConf, _ := server.STDConfig()

	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLSConf, &quic.Config{MaxIdleTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	defer listener.Close()

	const concurrency = 10
	var sWg sync.WaitGroup
	sWg.Add(concurrency)
	go func() {
		for i := 0; i < concurrency; i++ {
			go func() {
				defer sWg.Done()
				conn, err := listener.Accept(context.Background())
				if err != nil {
					return
				}
				defer conn.CloseWithError(0, "")
				str, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				defer str.Close()
				buf := make([]byte, 16)
				n, _ := str.Read(buf)
				_, _ = str.Write(buf[:n])
				b := make([]byte, 1)
				_, _ = str.Read(b)
			}()
		}
	}()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		ALPN:        badoption.Listable[string]{"h3"},
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              pskHex,
			HandshakeTimeout: badoption.Duration(3 * time.Second),
		},
	}
	client, _ := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)

	var cWg sync.WaitGroup
	cWg.Add(concurrency)

	for i := 0; i < concurrency; i++ {
		go func(id int) {
			defer cWg.Done()
			clientTLSConf, _ := client.STDConfig()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			conn, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLSConf, &quic.Config{MaxIdleTimeout: 5 * time.Second})
			if err != nil {
				t.Errorf("[连接 %d] 拨号失败: %v", id, err)
				return
			}
			defer conn.CloseWithError(0, "")

			str, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Errorf("[连接 %d] 打开流失败: %v", id, err)
				return
			}
			defer str.Close()

			msg := fmt.Sprintf("ping-%d", id)
			_, _ = str.Write([]byte(msg))
			reply := make([]byte, len(msg))
			_, rErr := io.ReadFull(str, reply)
			if rErr != nil {
				t.Errorf("[连接 %d] 读取流失败: %v", id, rErr)
				return
			}
			_ = str.Close()
			if string(reply) != msg {
				t.Errorf("[连接 %d] 数据不一致: 期望 %s, 得到 %s", id, msg, string(reply))
			}
		}(i)
	}

	cWg.Wait()
	sWg.Wait()
}

func TestPTLS_QUIC_InvalidPSK_SilentDrop(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	serverPSK := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	wrongPSK := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	falseVal := false
	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		ALPN:       badoption.Listable[string]{"h3"},
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{serverPSK},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			ChainDERSize:  3000,
			Fallback: &option.InboundPTLSFallbackOptions{
				Enabled: &falseVal,
			},
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}
	server, _ := ptls.NewServer(context.Background(), nil, serverOpts)
	defer server.Close()
	serverTLSConf, _ := server.STDConfig()

	listener, _ := quic.ListenAddr("127.0.0.1:0", serverTLSConf, &quic.Config{MaxIdleTimeout: 5 * time.Second})
	defer listener.Close()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		ALPN:        badoption.Listable[string]{"h3"},
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              wrongPSK,
			HandshakeTimeout: badoption.Duration(1 * time.Second),
		},
	}
	client, _ := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)
	clientTLSConf, _ := client.STDConfig()

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	_, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLSConf, &quic.Config{MaxIdleTimeout: 2 * time.Second})
	if err == nil {
		t.Fatal("错误 PSK 客户端拨号不应成功")
	}
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "deadline exceeded") {
		t.Fatalf("期望静默丢包导致超时 (deadline exceeded)，实际收到非预期错误: %v", err)
	}
}

func TestPTLS_QUIC_MultiPSK_Matching(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	psk1 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	psk2 := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	invalidPSK := "1111111111111111111111111111111111111111111111111111111111111111"

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		ALPN:       badoption.Listable[string]{"h3"},
		PTLS: &option.InboundPTLSOptions{
			Enabled:          true,
			PSK:              badoption.Listable[string]{psk1, psk2},
			CACertificate:    badoption.Listable[string]{string(caCertPEM)},
			CAKey:            badoption.Listable[string]{string(caKeyPEM)},
			ChainDERSize:     3000,
			TimeTolerance:    badoption.Duration(30 * time.Second),
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}
	server, _ := ptls.NewServer(context.Background(), nil, serverOpts)
	defer server.Close()
	serverTLSConf, _ := server.STDConfig()

	listener, _ := quic.ListenAddr("127.0.0.1:0", serverTLSConf, &quic.Config{MaxIdleTimeout: 5 * time.Second})
	defer listener.Close()

	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func(c *quic.Conn) {
				defer c.CloseWithError(0, "")
				str, err := c.AcceptStream(context.Background())
				if err == nil {
					_ = str.Close()
				}
			}(conn)
		}
	}()

	testDial := func(t *testing.T, psk string, expectSuccess bool) {
		clientOpts := option.OutboundTLSOptions{
			Enabled:     true,
			ServerName:  "image.apple.com",
			Certificate: badoption.Listable[string]{string(caCertPEM)},
			ALPN:        badoption.Listable[string]{"h3"},
			PTLS: &option.OutboundPTLSOptions{
				Enabled:          true,
				PSK:              psk,
				HandshakeTimeout: badoption.Duration(1 * time.Second),
			},
		}
		client, _ := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)
		clientTLSConf, _ := client.STDConfig()

		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()

		conn, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLSConf, &quic.Config{MaxIdleTimeout: 2 * time.Second})
		if expectSuccess {
			if err != nil {
				t.Fatalf("期望连接成功，实际失败: %v", err)
			}
			_ = conn.CloseWithError(0, "")
		} else {
			if err == nil {
				_ = conn.CloseWithError(0, "")
				t.Fatal("期望连接失败被丢弃，实际连接成功")
			}
		}
	}

	t.Run("匹配列表首个PSK", func(t *testing.T) {
		testDial(t, psk1, true)
	})

	t.Run("匹配列表中间PSK", func(t *testing.T) {
		testDial(t, psk2, true)
	})

	t.Run("未授权PSK被静默丢弃", func(t *testing.T) {
		testDial(t, invalidPSK, false)
	})
}

func TestPTLS_QUIC_ReplayAttack_Drop(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		ALPN:       badoption.Listable[string]{"h3"},
		PTLS: &option.InboundPTLSOptions{
			Enabled:          true,
			PSK:              badoption.Listable[string]{pskHex},
			CACertificate:    badoption.Listable[string]{string(caCertPEM)},
			CAKey:            badoption.Listable[string]{string(caKeyPEM)},
			ChainDERSize:     3000,
			TimeTolerance:    badoption.Duration(30 * time.Second),
			ReplayCacheSize:  1000,
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}
	server, _ := ptls.NewServer(context.Background(), nil, serverOpts)
	defer server.Close()
	serverTLSConf, _ := server.STDConfig()

	rawUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("监听本地 UDP 失败: %v", err)
	}
	defer rawUDP.Close()

	tr := &quic.Transport{Conn: rawUDP}
	defer tr.Close()

	listener, err := tr.Listen(serverTLSConf, &quic.Config{MaxIdleTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func(c *quic.Conn) {
				defer c.CloseWithError(0, "")
				str, err := c.AcceptStream(context.Background())
				if err == nil {
					_ = str.Close()
				}
			}(conn)
		}
	}()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		ALPN:        badoption.Listable[string]{"h3"},
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              pskHex,
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}
	client, _ := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)
	clientTLSConf, _ := client.STDConfig()

	clientSide, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("clientSide 监听失败: %v", err)
	}
	defer clientSide.Close()

	serverSide, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("serverSide 监听失败: %v", err)
	}
	defer serverSide.Close()

	clientPacketChan := make(chan []byte, 10)
	var clientAddr net.Addr
	var clientAddrMu sync.Mutex
	serverAddr := rawUDP.LocalAddr().(*net.UDPAddr)

	go func() {
		buf := make([]byte, 65536)
		for {
			n, cAddr, err := clientSide.ReadFrom(buf)
			if err != nil {
				return
			}
			clientAddrMu.Lock()
			clientAddr = cAddr
			clientAddrMu.Unlock()

			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			select {
			case clientPacketChan <- pkt:
			default:
			}
			_, _ = serverSide.WriteTo(pkt, serverAddr)
		}
	}()

	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := serverSide.ReadFrom(buf)
			if err != nil {
				return
			}
			clientAddrMu.Lock()
			cAddr := clientAddr
			clientAddrMu.Unlock()
			if cAddr != nil {
				_, _ = clientSide.WriteTo(buf[:n], cAddr)
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := quic.DialAddr(ctx, clientSide.LocalAddr().String(), clientTLSConf, &quic.Config{MaxIdleTimeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("首次合法握手失败: %v", err)
	}
	_ = conn.CloseWithError(0, "")

	var initialPacket []byte
	select {
	case initialPacket = <-clientPacketChan:
	case <-time.After(1 * time.Second):
		t.Fatal("未能截获合法的 Initial 首包")
	}

	replayAttacker, err := net.DialUDP("udp", nil, serverAddr)
	if err != nil {
		t.Fatalf("攻击端拨号失败: %v", err)
	}
	defer replayAttacker.Close()

	_, _ = replayAttacker.Write(initialPacket)

	_ = replayAttacker.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	replyBuf := make([]byte, 2048)
	n, err := replayAttacker.Read(replyBuf)
	if err == nil && n > 0 {
		t.Fatalf("严重漏洞: 重放攻击报文未被服务端门禁丢弃，收到了回包 (%d 字节)", n)
	}
}

func TestPTLS_QUIC_UDP_Fallback_Relay(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	fallbackAddr, closeFallback, receivedBuf := startDummyUDPFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		ALPN:       badoption.Listable[string]{"h3"},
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
	server, _ := ptls.NewServer(context.Background(), nil, serverOpts)
	defer server.Close()
	serverTLSConf, _ := server.STDConfig()

	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLSConf, &quic.Config{MaxIdleTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	defer listener.Close()

	unauthClientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		ALPN:        badoption.Listable[string]{"h3"},
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			HandshakeTimeout: badoption.Duration(1 * time.Second),
		},
	}
	client, err := ptls.NewClient(context.Background(), "image.apple.com", unauthClientOpts)
	if err != nil {
		t.Fatalf("创建客户端失败: %v", err)
	}
	clientTLSConf, _ := client.STDConfig()

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	_, _ = quic.DialAddr(ctx, listener.Addr().String(), clientTLSConf, &quic.Config{MaxIdleTimeout: 1 * time.Second})

	time.Sleep(200 * time.Millisecond)

	if receivedBuf.Len() < 1200 {
		t.Fatalf("Fallback 目标未收到未授权客户端的原始 QUIC Initial 首包，实际收到 %d 字节", receivedBuf.Len())
	}

	recvBytes := receivedBuf.Bytes()
	if (recvBytes[0] & 0x80) == 0 {
		t.Fatalf("Fallback 目标收到的首包不是 Long Header 报文: 0x%02x", recvBytes[0])
	}
}

func TestPTLS_QUIC_Retry_Across_Rotations(t *testing.T) {
	tolerance := 500 * time.Millisecond
	base := ptls.NewReplayCache(65536, tolerance)
	quicCache := ptls.NewQUICReplayCache(base, 65536, tolerance)

	tag := []byte("quic_cross_rot_tag_00000")
	tag[0] = 0x03
	addr := "192.168.1.1:54321"
	t0 := time.Now()

	if !quicCache.CheckAndAdd(tag, addr, t0) {
		t.Fatal("第 1 次 Initial 首包被拒绝")
	}

	t1 := t0.Add(tolerance + 50*time.Millisecond)
	dummy1 := []byte("dummy_trigger_tag_000001")
	dummy1[0] = 0x03
	_ = quicCache.CheckAndAdd(dummy1, "10.0.0.1:1111", t1)

	if !quicCache.CheckAndAdd(tag, addr, t1) {
		t.Fatal("在 previous 桶中的第 2 次重传被误杀")
	}

	t2 := t1.Add(tolerance + 50*time.Millisecond)
	dummy2 := []byte("dummy_trigger_tag_000002")
	dummy2[0] = 0x03
	_ = quicCache.CheckAndAdd(dummy2, "10.0.0.1:2222", t2)

	if !quicCache.CheckAndAdd(tag, addr, t2) {
		t.Fatal("在 older 桶中的第 3 次重传被误杀")
	}

	if quicCache.CheckAndAdd(tag, addr, t2.Add(10*time.Millisecond)) {
		t.Fatal("在 older 桶中超出 3 次重传上限未被拦截")
	}

	if quicCache.CheckAndAdd(tag, "192.168.1.99:9999", t2.Add(20*time.Millisecond)) {
		t.Fatal("在 older 桶中异地伪造 IP 未被拦截")
	}
}

func TestPTLS_QUIC_IP_Binding_Mitigation(t *testing.T) {
	base := ptls.NewReplayCache(65536, 30*time.Second)
	quicCache := ptls.NewQUICReplayCache(base, 65536, 30*time.Second)
	tag := []byte("quic_ip_bind_verify_0001")
	clientAddr := "198.51.100.10:5000"
	attackerIP := "203.0.113.88:5000"
	attackerPort := "198.51.100.10:5001"
	now := time.Now()

	if !quicCache.CheckAndAdd(tag, clientAddr, now) {
		t.Fatal("合法客户端首包放行失败")
	}
	if quicCache.CheckAndAdd(tag, attackerIP, now.Add(10*time.Millisecond)) {
		t.Fatal("异地 IP 攻击未被拦截")
	}
	if quicCache.CheckAndAdd(tag, attackerPort, now.Add(20*time.Millisecond)) {
		t.Fatal("同 IP 异端口重放未被拦截")
	}
	if !quicCache.CheckAndAdd(tag, clientAddr, now.Add(30*time.Millisecond)) {
		t.Fatal("攻击流量污染了合法客户端的重传状态")
	}
}

func TestPTLS_CrossProtocol_MutualExclusion(t *testing.T) {
	base := ptls.NewReplayCache(65536, 30*time.Second)
	quicCache := ptls.NewQUICReplayCache(base, 65536, 30*time.Second)
	now := time.Now()

	tlsTag := []byte("cross_proto_tag_tls_0001")
	if !base.CheckAndAdd(tlsTag, now) {
		t.Fatal("TLS 初次消费失败")
	}
	if quicCache.CheckAndAdd(tlsTag, "192.0.2.1:1234", now) {
		t.Fatal("已被 TLS 消费的凭据在 QUIC 未被互斥拦截")
	}

	quicTag := []byte("cross_proto_tag_quic_001")
	if !quicCache.CheckAndAdd(quicTag, "192.0.2.2:5678", now) {
		t.Fatal("QUIC 初次消费失败")
	}
	if base.CheckAndAdd(quicTag, now) {
		t.Fatal("已被 QUIC 消费的凭据在 TLS 未被互斥拦截")
	}
}

func TestPTLS_InspectCert_QUIC(t *testing.T) {
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		Subject:      pkix.Name{CommonName: "quic-probe.apple.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaPriv.PublicKey, rsaPriv)

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: rsaPriv}},
		NextProtos:   []string{"h3"},
	}

	listener, err := quic.ListenAddr("127.0.0.1:0", tlsCfg, &quic.Config{MaxIdleTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("启动 QUIC 监听失败: %v", err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func(c *quic.Conn) {
				defer c.CloseWithError(0, "")
				_, _ = c.AcceptStream(context.Background())
			}(conn)
		}
	}()

	res, err := ptls.InspectCert(context.Background(), ptls.InspectOptions{
		Target:  listener.Addr().String(),
		SNI:     "quic-probe.apple.com",
		Mode:    "quic",
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("InspectCert QUIC 握手失败: %v", err)
	}

	if res.NegotiatedVersion != "QUIC (TLS 1.3)" {
		t.Fatalf("QUIC 协商版本错误: %s", res.NegotiatedVersion)
	}
	if res.LeafTypeConfig != "rsa-2048" {
		t.Fatalf("QUIC 叶子证书类型识别错误: %s", res.LeafTypeConfig)
	}
	if res.LeafDERSize != len(certDER) {
		t.Fatalf("QUIC 叶子证书尺寸测量偏差: 期望 %d, 实际 %d", len(certDER), res.LeafDERSize)
	}
}