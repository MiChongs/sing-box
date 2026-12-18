package ptls_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/ptls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

func TestPTLS_E2E_Success(t *testing.T) {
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
			LeafDERSize:   1800,
			ChainDERSize:  3000,
			TargetEntropy: 7.40,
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
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		Insecure:    false,
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              pskHex,
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}

	client, err := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)
	if err != nil {
		t.Fatalf("创建 PTLS Client 失败: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	defer listener.Close()

	var serverTLS net.Conn
	var serverErr error
	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr = acceptErr
			return
		}
		serverTLS, serverErr = server.ServerHandshake(context.Background(), conn)
		if serverErr != nil {
			conn.Close()
		}
	}()

	clientRawConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("客户端拨号失败: %v", err)
	}
	defer clientRawConn.Close()

	clientTLS, clientErr := client.ClientHandshake(context.Background(), clientRawConn)
	if clientErr != nil {
		t.Fatalf("客户端握手失败: %v", clientErr)
	}
	defer clientTLS.Close()

	wg.Wait()
	if serverErr != nil {
		t.Fatalf("服务端握手失败: %v", serverErr)
	}
	defer serverTLS.Close()

	tlsState := clientTLS.ConnectionState()
	if tlsState.Version != tls.VersionTLS13 {
		t.Fatalf("协商版本不是 TLS 1.3: %x", tlsState.Version)
	}

	totalChainDER := 0
	for _, c := range tlsState.PeerCertificates {
		totalChainDER += len(c.Raw)
	}
	if totalChainDER != 3000 {
		t.Fatalf("证书链总 DER 大小未达精确对齐: 期望 3000, 实际 %d", totalChainDER)
	}
}

type PingRequest struct {
	Type            string `json:"type"`
	TraceID         string `json:"trace_id"`
	ClientTimestamp int64  `json:"client_timestamp"`
	Message         string `json:"message"`
}

type PongResponse struct {
	Type          string `json:"type"`
	TraceID       string `json:"trace_id"`
	StatusCode    int    `json:"status_code"`
	ServerTime    int64  `json:"server_time"`
	EchoMessage   string `json:"echo_message"`
	Authenticated bool   `json:"authenticated"`
}

func TestPTLS_E2E_DataTransmission_Inspection(t *testing.T) {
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
			LeafDERSize:   1800,
			ChainDERSize:  3000,
			TargetEntropy: 7.40,
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
			},
			TimeTolerance:    badoption.Duration(30 * time.Second),
			HandshakeTimeout: badoption.Duration(3 * time.Second),
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		Insecure:    false,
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

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动测试监听失败: %v", err)
	}
	defer listener.Close()

	var serverTLS net.Conn
	var serverErr error
	var sWg sync.WaitGroup
	sWg.Add(1)

	var reqRawJSON []byte
	var respRawJSON []byte

	go func() {
		defer sWg.Done()
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr = acceptErr
			return
		}

		serverTLS, serverErr = server.ServerHandshake(context.Background(), conn)
		if serverErr != nil {
			conn.Close()
			return
		}
		defer serverTLS.Close()

		reader := bufio.NewReader(serverTLS)
		line, readErr := reader.ReadBytes('\n')
		if readErr != nil {
			serverErr = fmt.Errorf("服务端读取请求失败: %w", readErr)
			return
		}

		var req PingRequest
		if err := json.Unmarshal(line, &req); err != nil {
			serverErr = fmt.Errorf("服务端 JSON 反序列化失败: %w", err)
			return
		}

		resp := PongResponse{
			Type:          "ptls_pong_response",
			TraceID:       req.TraceID,
			StatusCode:    200,
			ServerTime:    time.Now().Unix(),
			EchoMessage:   req.Message,
			Authenticated: true,
		}
		respBytes, _ := json.Marshal(resp)
		respBytes = append(respBytes, '\n')
		respRawJSON = respBytes

		if _, writeErr := serverTLS.Write(respBytes); writeErr != nil {
			serverErr = fmt.Errorf("服务端写响应失败: %w", writeErr)
			return
		}
		_, _ = reader.ReadByte()
	}()

	clientRawConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("客户端拨号失败: %v", err)
	}
	defer clientRawConn.Close()

	tappedConn := newWireTap(clientRawConn)

	clientTLS, clientErr := client.ClientHandshake(context.Background(), tappedConn)
	if clientErr != nil {
		t.Fatalf("客户端握手失败: %v", clientErr)
	}

	reqObj := PingRequest{
		Type:            "ptls_ping_request",
		TraceID:         "trace-ptls-987654321",
		ClientTimestamp: time.Now().Unix(),
		Message:         "PTLS Secure Tunnel Verification Payload",
	}
	reqBytes, _ := json.Marshal(reqObj)
	reqBytes = append(reqBytes, '\n')
	reqRawJSON = reqBytes

	if _, err := clientTLS.Write(reqBytes); err != nil {
		t.Fatalf("客户端发送 JSON 失败: %v", err)
	}

	clientReader := bufio.NewReader(clientTLS)
	respLine, err := clientReader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("客户端读取 JSON 响应失败: %v", err)
	}

	var respObj PongResponse
	if err := json.Unmarshal(respLine, &respObj); err != nil {
		t.Fatalf("客户端解析 JSON 响应失败: %v", err)
	}

	if respObj.StatusCode != 200 || !respObj.Authenticated || respObj.EchoMessage != reqObj.Message {
		t.Fatalf("业务交互验证不匹配: %+v", respObj)
	}

	_ = clientTLS.Close()
	sWg.Wait()
	if serverErr != nil {
		t.Fatalf("服务端链路错误: %v", serverErr)
	}

	tappedConn.PrintDissection(reqRawJSON, respRawJSON)
}

func TestPTLS_Wildcard_E2E_FullHandshake(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	fallbackAddr, closeFallback, _ := startDummyFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	serverOpts := option.InboundTLSOptions{
		Enabled:          true,
		ServerName:       "inbound-entry.apple.com",
		ServerNames:      badoption.Listable[string]{"*.apple.com"},
		RejectUnknownSNI: true,
		PTLS: &option.InboundPTLSOptions{
			Enabled:            true,
			PSK:                badoption.Listable[string]{pskHex},
			CACertificate:      badoption.Listable[string]{string(caCertPEM)},
			CAKey:              badoption.Listable[string]{string(caKeyPEM)},
			CertificateDomains: badoption.Listable[string]{"*.apple.com"},
			LeafDERSize:        1800,
			ChainDERSize:       3000,
			TargetEntropy:      7.40,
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
		t.Fatalf("创建泛域名端到端 Server 失败: %v", err)
	}
	defer server.Close()

	clientTargetSNI := "node-889.apple.com"
	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  clientTargetSNI,
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		Insecure:    false,
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              pskHex,
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}

	client, err := ptls.NewClient(context.Background(), clientTargetSNI, clientOpts)
	if err != nil {
		t.Fatalf("创建客户端失败: %v", err)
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
		t.Fatalf("拨号失败: %v", err)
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

	peerCert := cTLS.ConnectionState().PeerCertificates[0]
	if peerCert.Subject.CommonName != "*.apple.com" {
		t.Fatalf("对端证书 CommonName 错误: %s", peerCert.Subject.CommonName)
	}

	echoMsg := "PTLS Wildcard Decoupled Transmission Test"
	go func() {
		_, _ = sConn.Write([]byte(echoMsg + "\n"))
	}()

	reader := bufio.NewReader(cTLS)
	line, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != echoMsg {
		t.Fatalf("业务报文内容不匹配: line=%q, err=%v", line, err)
	}
}

func TestPTLS_SingleString_ConfigAndHandshake(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "single.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:            true,
			PSK:                badoption.Listable[string]{pskHex},
			CACertificate:      badoption.Listable[string]{string(caCertPEM)},
			CAKey:              badoption.Listable[string]{string(caKeyPEM)},
			CertificateDomains: badoption.Listable[string]{"single.apple.com"},
			ChainDERSize:       3000,
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建单字符串 Server 失败: %v", err)
	}
	defer server.Close()

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()

	var sWg sync.WaitGroup
	var sConn net.Conn
	var sErr error
	sWg.Add(1)
	go func() {
		defer sWg.Done()
		conn, _ := l.Accept()
		if conn != nil {
			sConn, sErr = server.ServerHandshake(context.Background(), conn)
		}
	}()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "single.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		PTLS: &option.OutboundPTLSOptions{
			Enabled: true,
			PSK:     pskHex,
		},
	}
	client, _ := ptls.NewClient(context.Background(), "single.apple.com", clientOpts)
	cRaw, _ := net.Dial("tcp", l.Addr().String())
	defer cRaw.Close()

	cTLS, cErr := client.ClientHandshake(context.Background(), cRaw)
	if cErr != nil || sErr != nil {
		t.Fatalf("握手失败: cErr=%v, sErr=%v", cErr, sErr)
	}
	defer cTLS.Close()
	sWg.Wait()
	defer sConn.Close()

	peerCert := cTLS.ConnectionState().PeerCertificates[0]
	if peerCert.Subject.CommonName != "single.apple.com" {
		t.Fatalf("证书解析不匹配: %s", peerCert.Subject.CommonName)
	}
}

func TestPTLS_ListConfig_MultiDomain_Handshake(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	serverOpts := option.InboundTLSOptions{
		Enabled:          true,
		ServerName:       "main.apple.com",
		ServerNames:      badoption.Listable[string]{"extra1.apple.com", "extra2.apple.com"},
		RejectUnknownSNI: true,
		PTLS: &option.InboundPTLSOptions{
			Enabled:            true,
			PSK:                badoption.Listable[string]{pskHex},
			CACertificate:      badoption.Listable[string]{string(caCertPEM)},
			CAKey:              badoption.Listable[string]{string(caKeyPEM)},
			CertificateDomains: badoption.Listable[string]{"main.apple.com", "extra1.apple.com", "extra2.apple.com"},
			ChainDERSize:       3000,
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建多值列表 Server 失败: %v", err)
	}
	defer server.Close()

	domainsToTest := []string{"main.apple.com", "extra1.apple.com", "extra2.apple.com"}
	for _, domain := range domainsToTest {
		t.Run("连接域名_"+domain, func(t *testing.T) {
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
					sConn, err := server.ServerHandshake(context.Background(), conn)
					sErr = err
					if sConn != nil {
						_ = sConn.Close()
					}
				}
			}()

			clientOpts := option.OutboundTLSOptions{
				Enabled:     true,
				ServerName:  domain,
				Certificate: badoption.Listable[string]{string(caCertPEM)},
				PTLS: &option.OutboundPTLSOptions{
					Enabled: true,
					PSK:     pskHex,
				},
			}
			client, _ := ptls.NewClient(context.Background(), domain, clientOpts)
			cRaw, _ := net.Dial("tcp", l.Addr().String())
			defer cRaw.Close()

			cTLS, cErr := client.ClientHandshake(context.Background(), cRaw)
			if cErr != nil || sErr != nil {
				t.Fatalf("[%s] 握手失败: cErr=%v, sErr=%v", domain, cErr, sErr)
			}
			_ = cTLS.Close()
			sWg.Wait()
		})
	}
}

func TestPTLS_RootAndWildcard_Simultaneous_Handshake(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	serverOpts := option.InboundTLSOptions{
		Enabled:          true,
		ServerName:       "example.com",
		ServerNames:      badoption.Listable[string]{"*.example.com"},
		RejectUnknownSNI: true,
		PTLS: &option.InboundPTLSOptions{
			Enabled:            true,
			PSK:                badoption.Listable[string]{pskHex},
			CACertificate:      badoption.Listable[string]{string(caCertPEM)},
			CAKey:              badoption.Listable[string]{string(caKeyPEM)},
			CertificateDomains: badoption.Listable[string]{"example.com", "*.example.com"},
			ChainDERSize:       3000,
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 Server 失败: %v", err)
	}
	defer server.Close()

	targetSNIs := []string{"example.com", "abc.example.com", "xyz.example.com"}
	for _, sni := range targetSNIs {
		t.Run("双模态测试_"+sni, func(t *testing.T) {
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
					sConn, err := server.ServerHandshake(context.Background(), conn)
					sErr = err
					if sConn != nil {
						_ = sConn.Close()
					}
				}
			}()

			clientOpts := option.OutboundTLSOptions{
				Enabled:     true,
				ServerName:  sni,
				Certificate: badoption.Listable[string]{string(caCertPEM)},
				PTLS: &option.OutboundPTLSOptions{
					Enabled: true,
					PSK:     pskHex,
				},
			}
			client, _ := ptls.NewClient(context.Background(), sni, clientOpts)
			cRaw, _ := net.Dial("tcp", l.Addr().String())
			defer cRaw.Close()

			cTLS, cErr := client.ClientHandshake(context.Background(), cRaw)
			if cErr != nil || sErr != nil {
				t.Fatalf("[%s] 握手失败: cErr=%v, sErr=%v", sni, cErr, sErr)
			}
			_ = cTLS.Close()
			sWg.Wait()
		})
	}
}

func TestPTLS_Client_UTLS_E2E_Success(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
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
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		Insecure:    false,
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              pskHex,
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: "chrome",
		},
	}

	client, err := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)
	if err != nil {
		t.Fatalf("创建带 uTLS 的 PTLS Client 失败: %v", err)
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
		t.Fatalf("uTLS 客户端握手失败: %v", cErr)
	}
	defer cTLS.Close()

	sWg.Wait()
	if sErr != nil {
		t.Fatalf("服务端握手失败: %v", sErr)
	}
	defer sConn.Close()

	state := cTLS.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("协商版本不是 TLS 1.3: %x", state.Version)
	}

	testMsg := "Hello, PTLS with uTLS (Chrome)!\n"
	go func() {
		_, _ = sConn.Write([]byte(testMsg))
	}()

	reader := bufio.NewReader(cTLS)
	line, err := reader.ReadString('\n')
	if err != nil || line != testMsg {
		t.Fatalf("回显数据不一致: line=%q, err=%v", line, err)
	}
}

func TestPTLS_Client_UTLS_MultiFingerprint_Matrix(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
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
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	fingerprints := []string{"chrome", "firefox", "edge", "safari", "ios", "android", "random"}

	for _, fp := range fingerprints {
		t.Run("指纹_"+fp, func(t *testing.T) {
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

			clientOpts := option.OutboundTLSOptions{
				Enabled:     true,
				ServerName:  "image.apple.com",
				Certificate: badoption.Listable[string]{string(caCertPEM)},
				PTLS: &option.OutboundPTLSOptions{
					Enabled:          true,
					PSK:              pskHex,
					HandshakeTimeout: badoption.Duration(2 * time.Second),
				},
				UTLS: &option.OutboundUTLSOptions{
					Enabled:     true,
					Fingerprint: fp,
				},
			}

			client, err := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)
			if err != nil {
				t.Fatalf("[%s] 创建客户端失败: %v", fp, err)
			}

			cRaw, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatalf("拨号失败: %v", err)
			}
			defer cRaw.Close()

			cTLS, cErr := client.ClientHandshake(context.Background(), cRaw)
			if cErr != nil || sErr != nil {
				t.Fatalf("[%s] 握手失败: cErr=%v, sErr=%v", fp, cErr, sErr)
			}
			defer cTLS.Close()
			sWg.Wait()
			defer sConn.Close()

			state := cTLS.ConnectionState()
			expectedVersion := uint16(tls.VersionTLS13)
			if fp == "android" || fp == "randomized" {
				expectedVersion = tls.VersionTLS12
			}
			if state.Version != expectedVersion {
				t.Fatalf("[%s] 协商版本异常: 期望 0x%04x, 实际 0x%04x", fp, expectedVersion, state.Version)
			}
		})
	}
}

func TestPTLS_Client_UTLS_InvalidPSK_Fallback(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	validPSK := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	wrongPSK := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	fallbackAddr, closeFallback, _ := startDummyFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{validPSK},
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
			sErr = acceptErr
			return
		}
		defer conn.Close()
		_, sErr = server.ServerHandshake(context.Background(), conn)
	}()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              wrongPSK,
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: "chrome",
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

	_, _ = client.ClientHandshake(context.Background(), cRaw)
	sWg.Wait()

	if !errors.Is(sErr, ptls.ErrFallbackCompleted) {
		t.Fatalf("错误 PSK 启用 uTLS 时服务端未执行 Fallback: %v", sErr)
	}
}

func TestPTLS_Client_UTLS_Wiretap_SessionID_Inspection(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var psk [32]byte
	_, _ = hex.Decode(psk[:], []byte(pskHex))

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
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
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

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

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              pskHex,
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: "chrome",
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

	tapped := newWireTap(cRaw)

	cTLS, cErr := client.ClientHandshake(context.Background(), tapped)
	if cErr != nil || sErr != nil {
		t.Fatalf("握手失败: cErr=%v, sErr=%v", cErr, sErr)
	}
	defer cTLS.Close()
	sWg.Wait()
	defer sConn.Close()

	tapped.mu.Lock()
	c2s := append([]byte(nil), tapped.c2sData...)
	tapped.mu.Unlock()

	if len(c2s) < 76 || c2s[0] != 0x16 || c2s[43] != 32 {
		t.Fatalf("截获 ClientHello 格式异常")
	}

	clientRandom := c2s[11:43]
	sessionID := c2s[44:76]

	tokenTime, authTag, valid := ptls.UnpackSessionID(&psk, clientRandom, sessionID)
	if !valid || len(authTag) != 24 || time.Since(tokenTime) > 5*time.Second {
		t.Fatal("截获的 uTLS ClientHello SessionID 未通过 PTLS 密码学验签")
	}
}

func TestPTLS_Client_DisabledUTLS_PureStdlib_ZeroUTLS_Inspection(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var psk [32]byte
	_, _ = hex.Decode(psk[:], []byte(pskHex))

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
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
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	clientOpts := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "image.apple.com",
		Certificate: badoption.Listable[string]{string(caCertPEM)},
		Insecure:    false,
		PTLS: &option.OutboundPTLSOptions{
			Enabled:          true,
			PSK:              pskHex,
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}

	client, err := ptls.NewClient(context.Background(), "image.apple.com", clientOpts)
	if err != nil {
		t.Fatalf("创建客户端失败: %v", err)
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

	tapped := newWireTap(cRaw)

	cTLS, cErr := client.ClientHandshake(context.Background(), tapped)
	if cErr != nil || sErr != nil {
		t.Fatalf("握手失败: cErr=%v, sErr=%v", cErr, sErr)
	}
	defer cTLS.Close()

	stdConn, isStd := cTLS.(*tls.Conn)
	if !isStd || stdConn == nil {
		t.Fatalf("未开启 uTLS 时返回连接异常: %T", cTLS)
	}

	type upstreamGetter interface {
		Upstream() any
	}
	if ug, ok := cTLS.(upstreamGetter); ok {
		t.Fatalf("隔离性穿透泄漏: 实现了 Upstream 接口 (%T)", ug.Upstream())
	}

	sWg.Wait()
	defer sConn.Close()

	tapped.mu.Lock()
	c2s := append([]byte(nil), tapped.c2sData...)
	tapped.mu.Unlock()

	clientRandom := c2s[11:43]
	sessionID := c2s[44:76]

	_, _, valid := ptls.UnpackSessionID(&psk, clientRandom, sessionID)
	if !valid {
		t.Fatal("标准库注入的 SessionID 验签失败")
	}

	isGREASE := func(v uint16) bool {
		return (v&0x0f0f == 0x0a0a) && ((v>>8) == (v&0xff))
	}

	curr := 76
	if curr+2 <= len(c2s) {
		cipherLen := int(binary.BigEndian.Uint16(c2s[curr : curr+2]))
		curr += 2
		cipherEnd := curr + cipherLen
		if cipherEnd <= len(c2s) {
			for curr+2 <= cipherEnd {
				suite := binary.BigEndian.Uint16(c2s[curr : curr+2])
				if isGREASE(suite) {
					t.Fatalf("密码套件包含 GREASE 0x%04x！", suite)
				}
				curr += 2
			}
		}
	}
}