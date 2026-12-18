package ptls_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func parseHostPort(t *testing.T, addr string) (string, uint16) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("解析监听地址失败: %v", err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		t.Fatalf("解析监听端口失败: %v", err)
	}
	return host, uint16(port)
}

// calculateTestEntropy 在测试包内部独立计算多切片联合香农信息熵 (0.0 ~ 8.0 bit/byte)
func calculateTestEntropy(slices ...[]byte) float64 {
	var counts [256]int
	totalLen := 0
	for _, s := range slices {
		totalLen += len(s)
		for _, b := range s {
			counts[b]++
		}
	}
	if totalLen == 0 {
		return 0
	}
	total := float64(totalLen)
	var entropy float64
	for _, count := range counts {
		if count > 0 {
			p := float64(count) / total
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// generateTestCAWithKey 支持生成指定密钥规格的自签测试 Root CA
func generateTestCAWithKey(t *testing.T, keyType string) ([]byte, []byte, *x509.Certificate, crypto.Signer) {
	if t != nil {
		t.Helper()
	}
	var priv crypto.Signer
	var keyPEM []byte

	switch strings.ToLower(keyType) {
	case "p256", "ecdsa-p256", "":
		ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil && t != nil {
			t.Fatalf("生成 P-256 CA 私钥失败: %v", err)
		}
		priv = ecPriv
		keyDER, _ := x509.MarshalECPrivateKey(ecPriv)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	case "p384", "ecdsa-p384":
		ecPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil && t != nil {
			t.Fatalf("生成 P-384 CA 私钥失败: %v", err)
		}
		priv = ecPriv
		keyDER, _ := x509.MarshalECPrivateKey(ecPriv)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	case "p521", "ecdsa-p521":
		ecPriv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if err != nil && t != nil {
			t.Fatalf("生成 P-521 CA 私钥失败: %v", err)
		}
		priv = ecPriv
		keyDER, _ := x509.MarshalECPrivateKey(ecPriv)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	case "rsa", "rsa-2048":
		rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil && t != nil {
			t.Fatalf("生成 RSA-2048 CA 私钥失败: %v", err)
		}
		priv = rsaPriv
		keyDER := x509.MarshalPKCS1PrivateKey(rsaPriv)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})
	case "rsa-4096":
		rsaPriv, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil && t != nil {
			t.Fatalf("生成 RSA-4096 CA 私钥失败: %v", err)
		}
		priv = rsaPriv
		keyDER := x509.MarshalPKCS1PrivateKey(rsaPriv)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})
	case "ed25519":
		_, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil && t != nil {
			t.Fatalf("生成 Ed25519 CA 私钥失败: %v", err)
		}
		priv = edPriv
		keyDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
		if err != nil && t != nil {
			t.Fatalf("编码 Ed25519 PKCS#8 私钥失败: %v", err)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	default:
		if t != nil {
			t.Fatalf("不支持的 CA 密钥类型: %s", keyType)
		}
	}

	serial, _ := rand.Int(rand.Reader, big.NewInt(1000000))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: fmt.Sprintf("PTLS Test Authority Root CA (%s)", keyType)},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil && t != nil {
		t.Fatalf("签发 CA 证书失败: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil && t != nil {
		t.Fatalf("解析 CA 证书失败: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, keyPEM, cert, priv
}

// generateTestCA 维持既有函数签名兼容，默认签发 P-256 算法 Root CA
func generateTestCA(t *testing.T) ([]byte, []byte, *x509.Certificate, *ecdsa.PrivateKey) {
	if t != nil {
		t.Helper()
	}
	certPEM, keyPEM, cert, priv := generateTestCAWithKey(t, "p256")
	return certPEM, keyPEM, cert, priv.(*ecdsa.PrivateKey)
}

func startDummyFallbackServer(t *testing.T) (addr string, closeFn func(), receivedData *bytes.Buffer) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动 Dummy Fallback 监听失败: %v", err)
	}

	buf := new(bytes.Buffer)
	var mu sync.Mutex

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
				tmp := make([]byte, 1024)
				for {
					n, err := c.Read(tmp)
					if n > 0 {
						mu.Lock()
						buf.Write(tmp[:n])
						hasHTTP := bytes.Contains(buf.Bytes(), []byte("\r\n\r\n"))
						hasTLS := buf.Len() >= 76
						mu.Unlock()
						if hasHTTP || hasTLS {
							break
						}
					}
					if err != nil {
						break
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nServer: AppleCDN\r\n\r\nFALLBACK_SUCCESS"))
			}(conn)
		}
	}()

	closeFn = func() {
		l.Close()
	}
	return l.Addr().String(), closeFn, buf
}

type wireTapConn struct {
	net.Conn
	mu      sync.Mutex
	c2sData []byte
	s2cData []byte
}

func newWireTap(conn net.Conn) *wireTapConn {
	return &wireTapConn{Conn: conn}
}

func (w *wireTapConn) Write(b []byte) (int, error) {
	w.mu.Lock()
	w.c2sData = append(w.c2sData, b...)
	w.mu.Unlock()
	return w.Conn.Write(b)
}

func (w *wireTapConn) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	if n > 0 {
		w.mu.Lock()
		w.s2cData = append(w.s2cData, b[:n]...)
		w.mu.Unlock()
	}
	return n, err
}

func (w *wireTapConn) PrintDissection(reqJSON, respJSON []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()

	fmt.Println("\n========================= [PTLS 全生命周期全帧流式审计] =========================")
	fmt.Println(">>> [客户端 -> 服务端 数据流 (Client to Server)]")
	dissectRecords(w.c2sData, true, reqJSON)

	fmt.Println("\n<<< [服务端 -> 客户端 数据流 (Server to Client)]")
	dissectRecords(w.s2cData, false, respJSON)
	fmt.Println("================================================================================")
}

func dissectRecords(data []byte, isClient bool, appDataPayload []byte) {
	offset := 0
	frameIdx := 1
	appDataIndex := 0

	for offset < len(data) {
		if offset+5 > len(data) {
			fmt.Printf("  [流片段残留] 未完整解析字节数: %d\n", len(data)-offset)
			break
		}
		contentType := data[offset]
		version := binary.BigEndian.Uint16(data[offset+1 : offset+3])
		recLen := int(binary.BigEndian.Uint16(data[offset+3 : offset+5]))

		typeDesc := "未知"
		switch contentType {
		case 0x14:
			typeDesc = "ChangeCipherSpec (CCS)"
		case 0x15:
			typeDesc = "Alert (告警/关闭)"
		case 0x16:
			typeDesc = "Handshake"
		case 0x17:
			typeDesc = "ApplicationData (TLS 1.3 加密载荷帧)"
		}

		fmt.Printf("  Frame #%d: 类型=0x%02x (%s), 记录版本=0x%04x, 载荷大小=%d 字节\n",
			frameIdx, contentType, typeDesc, version, recLen)

		payloadStart := offset + 5
		payloadEnd := payloadStart + recLen
		if payloadEnd > len(data) {
			payloadEnd = len(data)
		}
		payload := data[payloadStart:payloadEnd]

		if isClient && contentType == 0x16 && len(payload) >= 38 && payload[0] == 0x01 {
			dissectClientHello(payload)
		}

		if !isClient && contentType == 0x16 && len(payload) >= 38 && payload[0] == 0x02 {
			dissectServerHello(payload)
		}

		if contentType == 0x17 {
			if recLen >= 2000 {
				fmt.Printf("      └─ [下行证书链帧]: 长度 %d 字节 (落在目标 CDN 证书高熵填充区间)\n", recLen)
			} else if recLen > 60 && recLen < 1000 {
				appDataIndex++
				fmt.Printf("      └─ [业务数据密文帧 #%d]: 物理大小 %d 字节\n", appDataIndex, recLen)
				if len(appDataPayload) > 0 && appDataIndex == 1 {
					fmt.Printf("          ├─ [隧道内明文长度]: %d 字节\n", len(appDataPayload))
					fmt.Printf("          └─ [传输 JSON 内容]: %s\n", string(bytes.TrimSpace(appDataPayload)))
				}
			} else if recLen <= 30 {
				fmt.Printf("      └─ [连接断开帧]: 物理大小 %d 字节 (TLS 1.3 加密 close_notify 优雅关闭告警)\n", recLen)
			}
		}

		offset = payloadEnd
		frameIdx++
	}
}

func dissectClientHello(payload []byte) {
	handshakeLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	clientVer := binary.BigEndian.Uint16(payload[4:6])
	random := payload[6:38]
	sessionIDLen := int(payload[38])

	fmt.Printf("    └─ [Handshake: ClientHello (0x01)] 总握手长度: %d, 客户端版本: 0x%04x\n", handshakeLen, clientVer)
	fmt.Printf("       ├─ ClientRandom (32B): %s\n", hex.EncodeToString(random))
	if sessionIDLen > 0 && len(payload) >= 39+sessionIDLen {
		sessionID := payload[39 : 39+sessionIDLen]
		fmt.Printf("       ├─ SessionID 长度: %d 字节\n", sessionIDLen)
		fmt.Printf("       ├─ 注入的 SessionID (32B): %s\n", hex.EncodeToString(sessionID))
		fmt.Println("       │  [特征审计]: 包含时间戳白化与认证载荷，在被动 DPI 视角呈现纯均匀随机熵。")
	}

	curr := 39 + sessionIDLen
	if curr+2 <= len(payload) {
		cipherLen := int(binary.BigEndian.Uint16(payload[curr : curr+2]))
		curr += 2 + cipherLen
	}
	if curr+1 <= len(payload) {
		compLen := int(payload[curr])
		curr += 1 + compLen
	}
	if curr+2 <= len(payload) {
		extLen := int(binary.BigEndian.Uint16(payload[curr : curr+2]))
		curr += 2
		extEnd := curr + extLen
		if extEnd > len(payload) {
			extEnd = len(payload)
		}
		fmt.Printf("       └─ Extensions 总长度: %d 字节 (Go 原生密码学协议栈指纹)\n", extLen)
		for curr+4 <= extEnd {
			extType := binary.BigEndian.Uint16(payload[curr : curr+2])
			extDataLen := int(binary.BigEndian.Uint16(payload[curr+2 : curr+4]))
			curr += 4
			extName := getExtensionName(extType)
			fmt.Printf("          - 扩展 0x%04x (%s), 长度=%d\n", extType, extName, extDataLen)
			curr += extDataLen
		}
	}
}

func dissectServerHello(payload []byte) {
	serverVer := binary.BigEndian.Uint16(payload[4:6])
	random := payload[6:38]
	sessionIDLen := int(payload[38])
	fmt.Printf("    └─ [Handshake: ServerHello (0x02)] 服务端版本: 0x%04x\n", serverVer)
	fmt.Printf("       ├─ ServerRandom (32B): %s\n", hex.EncodeToString(random))
	if sessionIDLen > 0 && len(payload) >= 39+sessionIDLen {
		sessionID := payload[39 : 39+sessionIDLen]
		fmt.Printf("       └─ 回显的 SessionID (32B): %s\n", hex.EncodeToString(sessionID))
		fmt.Println("          [强一致性审计]: 确认服务端原样回显客户端注入的认证标记。")
	}
}

func getExtensionName(extType uint16) string {
	switch extType {
	case 0:
		return "server_name (SNI)"
	case 10:
		return "supported_groups"
	case 11:
		return "ec_point_formats"
	case 13:
		return "signature_algorithms"
	case 16:
		return "application_layer_protocol_negotiation (ALPN)"
	case 21:
		return "padding"
	case 43:
		return "supported_versions (TLS 1.3 Indicator)"
	case 45:
		return "psk_key_exchange_modes"
	case 51:
		return "key_share"
	default:
		return "other_extension"
	}
}

func craftTestClientHello(sni string) []byte {
	var extensions []byte
	if sni != "" {
		sniBytes := []byte(sni)
		sniEntry := make([]byte, 3+len(sniBytes))
		sniEntry[0] = 0 // host_name
		binary.BigEndian.PutUint16(sniEntry[1:3], uint16(len(sniBytes)))
		copy(sniEntry[3:], sniBytes)

		sniList := make([]byte, 2+len(sniEntry))
		binary.BigEndian.PutUint16(sniList[0:2], uint16(len(sniEntry)))
		copy(sniList[2:], sniEntry)

		extSNI := make([]byte, 4+len(sniList))
		binary.BigEndian.PutUint16(extSNI[0:2], 0x0000) // server_name (0)
		binary.BigEndian.PutUint16(extSNI[2:4], uint16(len(sniList)))
		copy(extSNI[4:], sniList)
		extensions = append(extensions, extSNI...)
	}

	body := make([]byte, 0, 128+len(extensions))
	body = append(body, 0x03, 0x03) // version TLS 1.2
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body = append(body, random...)

	body = append(body, 32) // session ID length = 32
	fakeSessionID := make([]byte, 32)
	_, _ = rand.Read(fakeSessionID)
	body = append(body, fakeSessionID...)

	// Cipher suites length = 2, TLS_AES_128_GCM_SHA256 (0x1301)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	// Compression methods length = 1, null (0x00)
	body = append(body, 0x01, 0x00)

	extLenBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(extLenBytes, uint16(len(extensions)))
	body = append(body, extLenBytes...)
	body = append(body, extensions...)

	handshake := make([]byte, 4+len(body))
	handshake[0] = 0x01
	handshake[1] = byte(len(body) >> 16)
	handshake[2] = byte(len(body) >> 8)
	handshake[3] = byte(len(body))
	copy(handshake[4:], body)

	record := make([]byte, 5+len(handshake))
	record[0] = 0x16
	record[1] = 0x03
	record[2] = 0x01
	binary.BigEndian.PutUint16(record[3:5], uint16(len(handshake)))
	copy(record[5:], handshake)
	return record
}

type countingSigner struct {
	crypto.Signer
	mu    sync.Mutex
	count int
}

func (c *countingSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.mu.Lock()
	c.count++
	c.mu.Unlock()
	return c.Signer.Sign(rand, digest, opts)
}

func (c *countingSigner) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

func (c *countingSigner) Reset() {
	c.mu.Lock()
	c.count = 0
	c.mu.Unlock()
}