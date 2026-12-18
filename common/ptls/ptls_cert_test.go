package ptls_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/ptls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

func TestPTLS_Certificate_DynamicChainVerification(t *testing.T) {
	caPEM, _, caCert, caPriv := generateTestCA(t)

	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成叶子私钥失败: %v", err)
	}

	targetSNI := "image.apple.com"
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9999),
		Subject:      pkix.Name{CommonName: targetSNI},
		DNSNames:     []string{targetSNI},
		NotBefore:    time.Now().Add(-10 * time.Minute),
		NotAfter:     time.Now().Add(1 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	targetSize := 1800
	targetEntropy := 7.40

	leafDER, err := ptls.PadCertificateDER(leafTmpl, caCert, &leafPriv.PublicKey, caPriv, targetSize, targetEntropy)
	if err != nil {
		t.Fatalf("PadCertificateDER 签发失败: %v", err)
	}

	if len(leafDER) != targetSize {
		t.Fatalf("叶子证书尺寸未实现 0 字节精确对齐: 期望 %d, 实际: %d 字节", targetSize, len(leafDER))
	}

	actualEntropy := calculateTestEntropy(leafDER)
	if actualEntropy < 7.20 || actualEntropy > 7.60 {
		t.Fatalf("叶子证书香农信息熵偏离预期: 期望约为 %.2f, 实际 %.4f", targetEntropy, actualEntropy)
	}

	parsedLeaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("标准库解析叶子证书失败: %v", err)
	}

	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(caPEM) {
		t.Fatal("Root CA 加载到证书池失败")
	}

	opts := x509.VerifyOptions{
		DNSName: targetSNI,
		Roots:   rootPool,
	}

	if _, err := parsedLeaf.Verify(opts); err != nil {
		t.Fatalf("Root CA 链式校验动态签发的叶子证书失败: %v", err)
	}
}

func TestPTLS_Padding_ExactSize_Stability(t *testing.T) {
	_, _, caCert, caPriv := generateTestCA(t)
	leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	heavyDNSNames := []string{
		"apple.com",
		"*.apple.com",
		"*.cdn-apple.com",
		"*.itunes.apple.com",
		"*.mzstatic.com",
		"long-prefix-load-balancer-entry-01.apple.com",
		"long-prefix-load-balancer-entry-02.apple.com",
	}

	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "apple.com"},
		DNSNames:     heavyDNSNames,
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	targetSize := 2345
	targetEntropy := 7.42

	for i := 0; i < 20; i++ {
		der, err := ptls.PadCertificateDER(leafTemplate, caCert, &leafPriv.PublicKey, caPriv, targetSize, targetEntropy)
		if err != nil {
			t.Fatalf("第 %d 次精确填充签发失败: %v", i+1, err)
		}

		if len(der) != targetSize {
			t.Fatalf("第 %d 次填充未实现 0 字节精确对齐: 期望 %d, 实际大小 %d 字节", i+1, targetSize, len(der))
		}
	}
}

func TestPTLS_Certificate_NoRootCALeakage(t *testing.T) {
	_, caKeyPEM, caCert, _ := generateTestCA(t)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			LeafDERSize:   1758,
			ChainDERSize:  2986,
			TargetEntropy: 7.40,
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

	if len(cert.Certificate) != 2 {
		t.Fatalf("下行证书链数量不为 2: 实际为 %d", len(cert.Certificate))
	}

	for idx, certBytes := range cert.Certificate {
		if bytes.Equal(certBytes, caCert.Raw) {
			t.Fatalf("严重安全漏洞: Certificate[%d] 直接包含了私有 Root CA 证书实体！", idx)
		}

		parsed, err := x509.ParseCertificate(certBytes)
		if err != nil {
			t.Fatalf("解析 Certificate[%d] 失败: %v", idx, err)
		}

		if parsed.Subject.String() == parsed.Issuer.String() {
			t.Fatalf("严重安全漏洞: Certificate[%d] 为自签名证书 (Subject == Issuer: %s)", idx, parsed.Subject.String())
		}
	}
}

func TestPTLS_Boundary_SizeAdjustment(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	t.Run("空间不足以容纳附加证书时自适应降级为单证书且整链尺寸精确对齐", func(t *testing.T) {
		serverOpts := option.InboundTLSOptions{
			Enabled:    true,
			ServerName: "image.apple.com",
			PTLS: &option.InboundPTLSOptions{
				Enabled:       true,
				PSK:           badoption.Listable[string]{pskHex},
				CACertificate: badoption.Listable[string]{string(caCertPEM)},
				CAKey:         badoption.Listable[string]{string(caKeyPEM)},
				LeafDERSize:   940,
				ChainDERSize:  960,
			},
		}

		server, err := ptls.NewServer(context.Background(), nil, serverOpts)
		if err != nil {
			t.Fatalf("创建自适应单证书 Server 失败: %v", err)
		}
		defer server.Close()

		stdCfg, _ := server.STDConfig()
		cert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "image.apple.com"})
		if err != nil {
			t.Fatalf("获取证书失败: %v", err)
		}

		if len(cert.Certificate) != 1 {
			t.Fatalf("空间不足时未裁撤附加证书: 下行证书数期望 1, 实际 %d", len(cert.Certificate))
		}

		totalChain := len(cert.Certificate[0])
		if totalChain != 960 {
			t.Fatalf("单证书顶格对齐失败: 期望 960 字节, 实际 %d 字节", totalChain)
		}
	})

	t.Run("大体积RSA-4096叶子证书空间不足以容纳附加证书时自适应降级为单证书且整链尺寸精确对齐", func(t *testing.T) {
		serverOpts := option.InboundTLSOptions{
			Enabled:    true,
			ServerName: "image.apple.com",
			PTLS: &option.InboundPTLSOptions{
				Enabled:       true,
				PSK:           badoption.Listable[string]{pskHex},
				CACertificate: badoption.Listable[string]{string(caCertPEM)},
				CAKey:         badoption.Listable[string]{string(caKeyPEM)},
				LeafType:      "rsa-4096",
				LeafDERSize:   1400,
				ChainDERSize:  1600,
			},
		}

		server, err := ptls.NewServer(context.Background(), nil, serverOpts)
		if err != nil {
			t.Fatalf("创建 RSA-4096 自适应单证书 Server 失败: %v", err)
		}
		defer server.Close()

		stdCfg, _ := server.STDConfig()
		cert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "image.apple.com"})
		if err != nil {
			t.Fatalf("获取证书失败: %v", err)
		}

		if len(cert.Certificate) != 1 {
			t.Fatalf("RSA-4096 空间不足时未裁撤附加证书: 期望 1 张, 实际 %d 张", len(cert.Certificate))
		}

		totalChain := len(cert.Certificate[0])
		if totalChain != 1600 {
			t.Fatalf("RSA-4096 单证书顶格对齐失败: 期望 1600 字节, 实际 %d 字节", totalChain)
		}
	})

	t.Run("空间充足时正常采用双证书且整链尺寸精确对齐", func(t *testing.T) {
		serverOpts := option.InboundTLSOptions{
			Enabled:    true,
			ServerName: "image.apple.com",
			PTLS: &option.InboundPTLSOptions{
				Enabled:       true,
				PSK:           badoption.Listable[string]{pskHex},
				CACertificate: badoption.Listable[string]{string(caCertPEM)},
				CAKey:         badoption.Listable[string]{string(caKeyPEM)},
				LeafDERSize:   940,
				ChainDERSize:  3418,
				TargetEntropy: 7.16,
			},
		}

		server, err := ptls.NewServer(context.Background(), nil, serverOpts)
		if err != nil {
			t.Fatalf("创建双证书 Server 失败: %v", err)
		}
		defer server.Close()

		stdCfg, _ := server.STDConfig()
		cert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "image.apple.com"})
		if err != nil {
			t.Fatalf("获取证书失败: %v", err)
		}

		if len(cert.Certificate) != 2 {
			t.Fatalf("空间充裕时应采用双证书模式: 下行证书数期望 2, 实际 %d", len(cert.Certificate))
		}

		if len(cert.Certificate[0]) != 940 {
			t.Fatalf("叶子证书尺寸未命中 940 字节: 实际 %d 字节", len(cert.Certificate[0]))
		}

		totalChain := len(cert.Certificate[0]) + len(cert.Certificate[1])
		if totalChain != 3418 {
			t.Fatalf("双证书整链尺寸未命中 3418 字节: 实际 %d 字节", totalChain)
		}
	})

	t.Run("附加证书接口输入小于MinAttachedCertSize时自动强制保底", func(t *testing.T) {
		_, _, caCert, caPriv := generateTestCA(t)
		attachedDER, err := ptls.GenerateAttachedCertificate(caCert, caPriv, 100, 7.40)
		if err != nil {
			t.Fatalf("生成过小附加证书失败: %v", err)
		}

		if len(attachedDER) < ptls.MinAttachedCertSize {
			t.Fatalf("附加证书生成体积未达到最小合法保底尺寸 %d: 实际 %d", ptls.MinAttachedCertSize, len(attachedDER))
		}

		if _, err := x509.ParseCertificate(attachedDER); err != nil {
			t.Fatalf("生成的附加证书语法解析失败: %v", err)
		}
	})
}

func TestPTLS_Entropy_Clamping(t *testing.T) {
	_, _, caCert, caPriv := generateTestCA(t)
	leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "image.apple.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}

	targetSize := 1800

	derLow, err := ptls.PadCertificateDER(leafTemplate, caCert, &leafPriv.PublicKey, caPriv, targetSize, 1.0)
	if err != nil {
		t.Fatalf("极低目标熵签发失败: %v", err)
	}
	entLow := calculateTestEntropy(derLow)
	if entLow < 5.0 || entLow > 7.0 {
		t.Fatalf("极低目标熵输出异常: %.4f", entLow)
	}

	derHigh, err := ptls.PadCertificateDER(leafTemplate, caCert, &leafPriv.PublicKey, caPriv, targetSize, 9.5)
	if err != nil {
		t.Fatalf("极高目标熵签发失败: %v", err)
	}
	entHigh := calculateTestEntropy(derHigh)
	if entHigh < 7.5 || entHigh > 7.95 {
		t.Fatalf("极高目标熵输出异常: %.4f", entHigh)
	}
}

func TestPTLS_Server_LeafUnderflow_CliffRecovery(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	domains := badoption.Listable[string]{
		"image.apple.com", "cdn1.apple.com", "cdn2.apple.com", "cdn3.apple.com",
		"cdn4.apple.com", "static.apple.com", "assets.apple.com", "media.apple.com",
		"download.apple.com", "app-store.apple.com", "icloud.apple.com", "store.apple.com",
		"support.apple.com", "developer.apple.com", "news.apple.com", "music.apple.com",
	}

	getCertChain := func(chainSize int) ([][]byte, error) {
		serverOpts := option.InboundTLSOptions{
			Enabled:    true,
			ServerName: "image.apple.com",
			PTLS: &option.InboundPTLSOptions{
				Enabled:            true,
				PSK:                badoption.Listable[string]{pskHex},
				CACertificate:      badoption.Listable[string]{string(caCertPEM)},
				CAKey:              badoption.Listable[string]{string(caKeyPEM)},
				CertificateDomains: domains,
				LeafDERSize:        650,
				ChainDERSize:       chainSize,
			},
		}

		server, err := ptls.NewServer(context.Background(), nil, serverOpts)
		if err != nil {
			return nil, err
		}
		defer server.Close()

		stdCfg, err := server.STDConfig()
		if err != nil {
			return nil, err
		}

		cert, err := stdCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "image.apple.com"})
		if err != nil {
			return nil, err
		}
		return cert.Certificate, nil
	}

	low, high := 800, 1600
	for low+1 < high {
		mid := (low + high) / 2
		chain, err := getCertChain(mid)
		if err != nil {
			t.Fatalf("二分探测失败 (chainSize=%d): %v", mid, err)
		}
		if len(chain) == 1 {
			low = mid
		} else {
			high = mid
		}
	}
	threshold := high

	const sweepRadius = 15
	for sz := threshold - sweepRadius; sz <= threshold+sweepRadius; sz++ {
		chain, err := getCertChain(sz)
		if err != nil {
			t.Fatalf("[临界扫描 sz=%d] 获取证书失败: %v", sz, err)
		}

		totalLen := 0
		for _, c := range chain {
			totalLen += len(c)
		}

		if totalLen != sz {
			t.Fatalf("[临界扫描 sz=%d] 证书链总尺寸未达成 0 误差精确对齐: 期望 %d, 实际 %d 字节", sz, sz, totalLen)
		}
	}
}

func TestPTLS_Padding_ASN1_BoundaryConvergence(t *testing.T) {
	_, _, caCert, caPriv := generateTestCA(t)
	leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: "image.apple.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}

	baseDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("基准签发失败: %v", err)
	}
	baseLen := len(baseDER)

	for pad := 125; pad <= 130; pad++ {
		targetSize := baseLen + 21 + pad
		done := make(chan error, 1)
		go func(sz int) {
			der, pErr := ptls.PadCertificateDER(tmpl, caCert, &leafPriv.PublicKey, caPriv, sz, 7.40)
			if pErr != nil {
				done <- pErr
				return
			}
			if len(der) == 0 {
				done <- errors.New("生成的证书为空")
				return
			}
			if len(der) != sz {
				done <- fmt.Errorf("目标尺寸 %d 在 ASN.1 临界区未实现精确对齐: 实际 %d 字节", sz, len(der))
				return
			}
			done <- nil
		}(targetSize)

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("目标尺寸 %d 签发失败: %v", targetSize, err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("目标尺寸 %d 在 ASN.1 临界区发生死循环或严重震荡超时", targetSize)
		}
	}
}

func TestPTLS_DualCertificate_JointEntropyConvergence(t *testing.T) {
	_, _, caCert, caPriv := generateTestCA(t)
	leafPriv, _ := rsa.GenerateKey(rand.Reader, 2048)

	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(8888),
		Subject:      pkix.Name{CommonName: "fastcdn.hoyoverse.com"},
		DNSNames:     []string{"*.hoyoverse.com", "hoyoverse.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	targetLeafSize := 1758
	targetChainSize := 2986
	targetEntropy := 7.40
	attachedSize := targetChainSize - targetLeafSize

	leafDER, err := ptls.PadCertificateDER(leafTemplate, caCert, &leafPriv.PublicKey, caPriv, targetLeafSize, targetEntropy)
	if err != nil {
		t.Fatalf("生成叶子证书失败: %v", err)
	}
	if len(leafDER) != targetLeafSize {
		t.Fatalf("叶子证书尺寸偏差: 期望 %d, 实际 %d", targetLeafSize, len(leafDER))
	}

	attachedDER, err := ptls.GenerateAttachedCertificate(caCert, caPriv, attachedSize, targetEntropy, leafDER)
	if err != nil {
		t.Fatalf("生成附加证书失败: %v", err)
	}
	if len(attachedDER) != attachedSize {
		t.Fatalf("附加证书尺寸偏差: 期望 %d, 实际 %d", attachedSize, len(attachedDER))
	}

	jointEntropy := calculateTestEntropy(leafDER, attachedDER)
	diff := jointEntropy - targetEntropy
	if diff < 0 {
		diff = -diff
	}

	if diff > 0.03 {
		t.Fatalf("整链联合信息熵未收敛至目标值: 目标 %.2f, 实际 %.4f, 偏差超出容差 (%.4f > 0.03)", targetEntropy, jointEntropy, diff)
	}
}

func TestPTLS_Padding_WrapFixedLenSigner_AllCurves(t *testing.T) {
	leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	targetSize := 2300

	testCurves := []struct {
		name        string
		keyType     string
		expectedSig int
		iterations  int
	}{
		{name: "ECDSA_P256", keyType: "p256", expectedSig: 71, iterations: 50},
		{name: "ECDSA_P384", keyType: "p384", expectedSig: 103, iterations: 50},
		{name: "ECDSA_P521", keyType: "p521", expectedSig: 139, iterations: 50},
		{name: "RSA_2048", keyType: "rsa-2048", expectedSig: 256, iterations: 5},
		{name: "RSA_4096", keyType: "rsa-4096", expectedSig: 512, iterations: 5},
		{name: "Ed25519", keyType: "ed25519", expectedSig: 64, iterations: 10},
	}

	for _, tc := range testCurves {
		t.Run("Curve_"+tc.name, func(t *testing.T) {
			var caPriv crypto.Signer

			switch tc.keyType {
			case "p256":
				priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				caPriv = priv
			case "p384":
				priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				caPriv = priv
			case "p521":
				priv, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
				caPriv = priv
			case "rsa-2048":
				priv, _ := rsa.GenerateKey(rand.Reader, 2048)
				caPriv = priv
			case "rsa-4096":
				priv, _ := rsa.GenerateKey(rand.Reader, 4096)
				caPriv = priv
			case "ed25519":
				_, priv, _ := ed25519.GenerateKey(rand.Reader)
				caPriv = priv
			}

			caTmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "Test CA " + tc.name},
				NotBefore:             time.Now().Add(-1 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
			}
			caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPriv.Public(), caPriv)
			if err != nil {
				t.Fatalf("签发测试 CA 失败: %v", err)
			}
			caCert, _ := x509.ParseCertificate(caDER)

			leafTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(100),
				Subject:      pkix.Name{CommonName: "test.apple.com"},
				NotBefore:    time.Now().Add(-1 * time.Hour),
				NotAfter:     time.Now().Add(24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}

			for i := 0; i < tc.iterations; i++ {
				der, err := ptls.PadCertificateDER(leafTmpl, caCert, leafPriv.Public(), caPriv, targetSize, 7.40)
				if err != nil {
					t.Fatalf("[%s #%d] PadCertificateDER 失败: %v", tc.name, i+1, err)
				}

				if len(der) != targetSize {
					t.Fatalf("[%s #%d] 证书尺寸偏差: 期望 %d, 实际 %d", tc.name, i+1, targetSize, len(der))
				}

				parsed, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatalf("[%s #%d] 解析证书失败: %v", tc.name, i+1, err)
				}

				if len(parsed.Signature) != tc.expectedSig {
					t.Fatalf("[%s #%d] 签名未锁定在中位数长度: 期望 %d 字节, 实际得到 %d 字节",
						tc.name, i+1, tc.expectedSig, len(parsed.Signature))
				}
			}
		})
	}
}

func TestPTLS_Padding_MinAttachedCertSizeForCA_Specs(t *testing.T) {
	if sz := ptls.MinAttachedCertSizeForCA(nil); sz != ptls.MinAttachedCertSize {
		t.Fatalf("nil 私钥预期保底 %d, 实际得到 %d", ptls.MinAttachedCertSize, sz)
	}

	p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521Key, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	rsa2048Key, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa3072Key, _ := rsa.GenerateKey(rand.Reader, 3072)
	rsa4096Key, _ := rsa.GenerateKey(rand.Reader, 4096)
	_, ed25519Key, _ := ed25519.GenerateKey(rand.Reader)

	specs := []struct {
		name     string
		key      any
		expected int
	}{
		{"P-256", p256Key, 465},
		{"P-384", p384Key, 515},
		{"P-521", p521Key, 555},
		{"RSA-2048", rsa2048Key, 675},
		{"RSA-3072", rsa3072Key, 805},
		{"RSA-4096", rsa4096Key, 955},
		{"Ed25519", ed25519Key, 460},
		{"Ed25519_Pointer", &ed25519Key, 460},
		{"Unknown_Type", "invalid_key", 460},
	}

	for _, sp := range specs {
		t.Run("Spec_"+sp.name, func(t *testing.T) {
			actual := ptls.MinAttachedCertSizeForCA(sp.key)
			if actual != sp.expected {
				t.Fatalf("[%s] 阶梯下限不匹配: 期望 %d, 实际得到 %d", sp.name, sp.expected, actual)
			}
		})
	}

	t.Run("GenerateAttachedCertificate_DynamicBottom_Enforcement", func(t *testing.T) {
		caTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "Test CA"},
			NotBefore:    time.Now().Add(-1 * time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			IsCA:         true,
		}

		p256DER, err := ptls.GenerateAttachedCertificate(caTmpl, p256Key, 100, 7.40)
		if err != nil || len(p256DER) < 465 {
			t.Fatalf("P-256 附加证书未强制保底到 465: len=%d, err=%v", len(p256DER), err)
		}

		p384DER, err := ptls.GenerateAttachedCertificate(caTmpl, p384Key, 100, 7.40)
		if err != nil || len(p384DER) < 515 {
			t.Fatalf("P-384 附加证书未强制保底到 515: len=%d, err=%v", len(p384DER), err)
		}

		p521DER, err := ptls.GenerateAttachedCertificate(caTmpl, p521Key, 100, 7.40)
		if err != nil || len(p521DER) < 555 {
			t.Fatalf("P-521 附加证书未强制保底到 555: len=%d, err=%v", len(p521DER), err)
		}

		rsa2048DER, err := ptls.GenerateAttachedCertificate(caTmpl, rsa2048Key, 100, 7.40)
		if err != nil || len(rsa2048DER) < 675 {
			t.Fatalf("RSA-2048 附加证书未强制保底到 675: len=%d, err=%v", len(rsa2048DER), err)
		}

		rsa4096DER, err := ptls.GenerateAttachedCertificate(caTmpl, rsa4096Key, 100, 7.40)
		if err != nil || len(rsa4096DER) < 955 {
			t.Fatalf("RSA-4096 附加证书未强制保底到 955: len=%d, err=%v", len(rsa4096DER), err)
		}

		edDER, err := ptls.GenerateAttachedCertificate(caTmpl, ed25519Key, 100, 7.40)
		if err != nil || len(edDER) < 460 {
			t.Fatalf("Ed25519 附加证书未强制保底到 460: len=%d, err=%v", len(edDER), err)
		}
	})
}

func TestPTLS_Padding_SolvePaddingParams_PropertyBased(t *testing.T) {
	_, _, caCert, caPriv := generateTestCA(t)
	leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2026),
		Subject:      pkix.Name{CommonName: "property.apple.com"},
		DNSNames:     []string{"property.apple.com", "cdn.property.apple.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	baseDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("基准签发失败: %v", err)
	}
	baseLen := len(baseDER)

	var diffSamples []int
	for d := 20; d <= 40; d++ {
		diffSamples = append(diffSamples, d)
	}
	for d := 120; d <= 140; d++ {
		diffSamples = append(diffSamples, d)
	}
	for d := 250; d <= 270; d++ {
		diffSamples = append(diffSamples, d)
	}
	for d := 300; d <= 2048; d += 37 {
		diffSamples = append(diffSamples, d)
	}

	for _, diff := range diffSamples {
		targetSize := baseLen + diff
		der, err := ptls.PadCertificateDER(tmpl, caCert, &leafPriv.PublicKey, caPriv, targetSize, 7.40)
		if err != nil {
			t.Fatalf("[差额 %d -> 目标 %d] PadCertificateDER 失败: %v", diff, targetSize, err)
		}
		if len(der) != targetSize {
			t.Fatalf("[差额 %d -> 目标 %d] ASN.1 闭式反推尺寸未达成 0 误差: 实际 %d", diff, targetSize, len(der))
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			t.Fatalf("[差额 %d -> 目标 %d] 生成的 DER 语法解析失败: %v", diff, targetSize, err)
		}
	}
}

func BenchmarkPTLS_DynamicIssueCertificate(b *testing.B) {
	leafPrivP256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafPrivRSA4096, _ := rsa.GenerateKey(rand.Reader, 4096)

	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2026),
		Subject:      pkix.Name{CommonName: "bench.apple.com"},
		DNSNames:     []string{"bench.apple.com", "cdn.bench.apple.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	const targetSize = 2400
	const targetEntropy = 7.40

	b.Run("Verify_SignatureCallCount_Constant", func(b *testing.B) {
		rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			b.Fatalf("生成 RSA CA 密钥失败: %v", err)
		}
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Bench CA RSA"},
			NotBefore:             time.Now().Add(-1 * time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &rsaPriv.PublicKey, rsaPriv)
		if err != nil {
			b.Fatalf("签发 CA 证书失败: %v", err)
		}
		caCert, _ := x509.ParseCertificate(caDER)

		counter := &countingSigner{Signer: rsaPriv}
		der, err := ptls.PadCertificateDER(leafTmpl, caCert, &leafPrivP256.PublicKey, counter, targetSize, targetEntropy)
		if err != nil || len(der) != targetSize {
			b.Fatalf("PadCertificateDER 失败: len=%d, err=%v", len(der), err)
		}

		calls := counter.Count()
		if calls < 2 || calls > 3 {
			b.Fatalf("单次签发触发了 %d 次签名 (必须恒定 <= 3 次)", calls)
		}
	})

	makeCA := func(keyType string) (crypto.Signer, *x509.Certificate) {
		_, _, cert, priv := generateTestCAWithKey(nil, keyType)
		return priv, cert
	}

	cases := []struct {
		name    string
		caKeyFn func() (crypto.Signer, *x509.Certificate)
		pub     any
	}{
		{name: "CA_P256_Leaf_P256", caKeyFn: func() (crypto.Signer, *x509.Certificate) { return makeCA("p256") }, pub: &leafPrivP256.PublicKey},
		{name: "CA_P384_Leaf_P256", caKeyFn: func() (crypto.Signer, *x509.Certificate) { return makeCA("p384") }, pub: &leafPrivP256.PublicKey},
		{name: "CA_P521_Leaf_P256", caKeyFn: func() (crypto.Signer, *x509.Certificate) { return makeCA("p521") }, pub: &leafPrivP256.PublicKey},
		{name: "CA_RSA2048_Leaf_P256", caKeyFn: func() (crypto.Signer, *x509.Certificate) { return makeCA("rsa-2048") }, pub: &leafPrivP256.PublicKey},
		{name: "CA_RSA4096_Leaf_P256", caKeyFn: func() (crypto.Signer, *x509.Certificate) { return makeCA("rsa-4096") }, pub: &leafPrivP256.PublicKey},
		{name: "CA_Ed25519_Leaf_P256", caKeyFn: func() (crypto.Signer, *x509.Certificate) { return makeCA("ed25519") }, pub: &leafPrivP256.PublicKey},
		{name: "CA_P256_Leaf_RSA4096", caKeyFn: func() (crypto.Signer, *x509.Certificate) { return makeCA("p256") }, pub: &leafPrivRSA4096.PublicKey},
	}

	for _, tc := range cases {
		caPriv, caCert := tc.caKeyFn()
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				der, err := ptls.PadCertificateDER(leafTmpl, caCert, tc.pub, caPriv, targetSize, targetEntropy)
				if err != nil || len(der) != targetSize {
					b.Fatalf("动态签发失败: len=%d, err=%v", len(der), err)
				}
			}
		})
	}
}

func TestPTLS_AttachedCertificate_Ed25519_Structure(t *testing.T) {
	caTypes := []string{"p256", "p384", "rsa-2048", "ed25519"}

	for _, caType := range caTypes {
		t.Run("CA_"+caType, func(t *testing.T) {
			_, _, caCert, caPriv := generateTestCAWithKey(t, caType)

			attachedDER, err := ptls.GenerateAttachedCertificate(caCert, caPriv, 800, 7.40)
			if err != nil {
				t.Fatalf("GenerateAttachedCertificate 失败: %v", err)
			}
			if len(attachedDER) != 800 {
				t.Fatalf("Attached 证书尺寸未对齐: 期望 800, 实际 %d", len(attachedDER))
			}

			parsed, err := x509.ParseCertificate(attachedDER)
			if err != nil {
				t.Fatalf("解析 Attached 证书 DER 失败: %v", err)
			}

			pub, ok := parsed.PublicKey.(ed25519.PublicKey)
			if !ok || len(pub) != 32 {
				t.Fatalf("Attached 证书公钥类型或长度异常: %T, len=%d", parsed.PublicKey, len(pub))
			}

			expectedUsage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
			if parsed.KeyUsage != expectedUsage || (parsed.KeyUsage&x509.KeyUsageKeyEncipherment != 0) {
				t.Fatalf("Attached 证书 KeyUsage 异常: 0x%02x", parsed.KeyUsage)
			}

			if !parsed.IsCA {
				t.Fatalf("Attached 证书未声明 IsCA=true")
			}
		})
	}
}