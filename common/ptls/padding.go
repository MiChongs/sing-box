package ptls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math"
	"math/big"
	"time"
)

var paddingOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}

// MinAttachedCertSize 声明一张合法合规的 X.509 Ed25519 证书的物理 DER 字节下限
const MinAttachedCertSize = 460

// lowEntropyCorpus 包含标准 X.509 拓展与权威机构策略的低熵语料，自身香农信息熵约为 4.4~4.6 bit/byte
var lowEntropyCorpus = []byte(
	"http://crl3.digicert.com/DigiCertGlobalG2TLSRSASHA2562020CA1.crl" +
		"http://crl4.digicert.com/DigiCertGlobalG2TLSRSASHA2562020CA1.crl" +
		"http://ocsp.digicert.com" +
		"http://www.digicert.com/CPS" +
		"DigiCert Assured ID Root CA" +
		"2.16.840.1.114412.1.1" +
		"http://cacerts.digicert.com/DigiCertGlobalG2TLSRSASHA2562020CA1.crt" +
		"Copyright (c) 2026 Certificate Authority Inc. All Rights Reserved." +
		"Organizational Certificate Policy and Compliance Verification Statement.",
)

type fixedLenECDSASigner struct {
	priv      *ecdsa.PrivateKey
	targetLen int
}

func (s *fixedLenECDSASigner) Public() crypto.PublicKey {
	return s.priv.Public()
}

func (s *fixedLenECDSASigner) Sign(randReader io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	for i := 0; i < 64; i++ {
		sig, err := ecdsa.SignASN1(randReader, s.priv, digest)
		if err != nil {
			return nil, err
		}
		if len(sig) == s.targetLen {
			return sig, nil
		}
	}
	return s.priv.Sign(randReader, digest, opts)
}

func wrapFixedLenSigner(priv any) any {
	if ecKey, ok := priv.(*ecdsa.PrivateKey); ok {
		var targetLen int
		switch ecKey.Curve {
		case elliptic.P256():
			targetLen = 71
		case elliptic.P384():
			targetLen = 103
		case elliptic.P521():
			targetLen = 139
		default:
			return priv
		}
		return &fixedLenECDSASigner{priv: ecKey, targetLen: targetLen}
	}
	return priv
}

func generateMixedPayload(padLen int, ratio float64) []byte {
	if padLen <= 0 {
		return nil
	}
	payload := make([]byte, padLen)
	if ratio <= 0 {
		for i := 0; i < padLen; i++ {
			payload[i] = lowEntropyCorpus[i%len(lowEntropyCorpus)]
		}
		return payload
	}
	if ratio >= 1.0 {
		_, _ = rand.Read(payload)
		return payload
	}

	randCount := int(float64(padLen) * ratio)
	if randCount > padLen {
		randCount = padLen
	}
	corpusCount := padLen - randCount

	if randCount > 0 {
		_, _ = rand.Read(payload[:randCount])
	}
	for i := 0; i < corpusCount; i++ {
		payload[randCount+i] = lowEntropyCorpus[i%len(lowEntropyCorpus)]
	}
	return payload
}

// CalculateEntropy 计算单份或多份连续字节流合并后的香农信息熵 (0.0 ~ 8.0 bit/byte)
func CalculateEntropy(data ...[]byte) float64 {
	var hist [256]int
	totalLen := 0
	for _, d := range data {
		totalLen += len(d)
		for _, b := range d {
			hist[b]++
		}
	}
	return calculateEntropyFromHistogram(hist, totalLen)
}

// TuneEntropyPayload 根据基础数据分布与目标熵值，纯内存二分搜索最优混合比率并生成目标长度的有效载荷
func TuneEntropyPayload(padLen int, targetEntropy float64, baseData ...[]byte) ([]byte, float64) {
	if padLen <= 0 {
		return nil, 0
	}

	if targetEntropy <= 0 {
		targetEntropy = 7.40
	} else if targetEntropy < 5.50 {
		targetEntropy = 5.50
	} else if targetEntropy > 7.85 {
		targetEntropy = 7.85
	}

	var baseHist [256]int
	totalBaseLen := 0
	for _, d := range baseData {
		totalBaseLen += len(d)
		for _, b := range d {
			baseHist[b]++
		}
	}

	low := 0.0
	high := 1.0
	bestRatio := 0.5
	bestEntropyDiff := math.MaxFloat64

	for i := 0; i < 8; i++ {
		mid := (low + high) / 2
		payload := generateMixedPayload(padLen, mid)

		hist := baseHist
		for _, b := range payload {
			hist[b]++
		}
		ent := calculateEntropyFromHistogram(hist, totalBaseLen+len(payload))
		entDiff := math.Abs(ent - targetEntropy)

		if entDiff < bestEntropyDiff {
			bestEntropyDiff = entDiff
			bestRatio = mid
		}

		if ent < targetEntropy {
			low = mid
		} else {
			high = mid
		}
	}

	return generateMixedPayload(padLen, bestRatio), bestRatio
}

// derLenOfBigInt 计算正整数在 ASN.1 DER 编码下的实际字节总长 (Tag + Len + Value)
func derLenOfBigInt(n *big.Int) int {
	if n == nil || n.Sign() <= 0 {
		return 3
	}
	b := n.Bytes()
	if b[0]&0x80 != 0 {
		return len(b) + 3 // 02 [len+1] 00 [b...]
	}
	return len(b) + 2 // 02 [len] [b...]
}

// mutateSerialNumberForDERDelta 生成一个 DER 编码总长严格增加/减少 delta 字节的合法正整数 (RFC 5280 上限 20 字节)
func mutateSerialNumberForDERDelta(sn *big.Int, delta int) *big.Int {
	origLen := derLenOfBigInt(sn)
	targetLen := origLen + delta
	if targetLen < 3 {
		targetLen = 3
	} else if targetLen > 22 {
		targetLen = 22
	}

	valLen := targetLen - 2
	if valLen <= 0 {
		valLen = 1
	}

	b := make([]byte, valLen)
	origBytes := sn.Bytes()
	copy(b, origBytes)

	// 强制最高位为 0 并确保非零，杜绝前导 0x00 补零导致的长度非受控跳变
	b[0] &= 0x7F
	if b[0] == 0 {
		b[0] = 0x01
	}
	return new(big.Int).SetBytes(b)
}

// PadCertificateDER 采用高低熵双源混合算法对证书进行精确尺寸微调与信息熵调节
func PadCertificateDER(template, parent *x509.Certificate, pub, priv any, targetSize int, targetEntropy float64) ([]byte, error) {
	return padCertificateDERInternal(template, parent, pub, priv, targetSize, targetEntropy, nil)
}

func padCertificateDERInternal(template, parent *x509.Certificate, pub, priv any, targetSize int, targetEntropy float64, prefixDER []byte) ([]byte, error) {
	if template == nil {
		return x509.CreateCertificate(rand.Reader, template, parent, pub, priv)
	}

	// 锁定 ECDSA 签名中位数长度，消除非对称加密大整数抖动 (RSA / Ed25519 等天然定长原样透传)
	signingPriv := wrapFixedLenSigner(priv)

	// 深度拷贝模板，防止原地修改污染入参指针或引起并发数据竞态
	tpl := *template
	if len(template.ExtraExtensions) > 0 {
		tpl.ExtraExtensions = make([]pkix.Extension, len(template.ExtraExtensions))
		copy(tpl.ExtraExtensions, template.ExtraExtensions)
	} else {
		tpl.ExtraExtensions = nil
	}

	// 1. 测量基准证书精确长度 (第 1 次签名)
	baseDER, err := x509.CreateCertificate(rand.Reader, &tpl, parent, pub, signingPriv)
	if err != nil {
		return nil, err
	}

	currentLen := len(baseDER)
	if targetSize <= 0 || currentLen >= targetSize {
		return baseDER, nil
	}

	// 最小扩展开销为 15 字节，若差额小于该值则物理上无法容纳合规扩展，直接返回基准证书
	if targetSize-currentLen < 15 {
		return baseDER, nil
	}

	// 2. 基于 baseDER 内部容器上下文，纯内存解析出最优载荷长度
	exactPadLen, err := solvePaddingParams(baseDER, targetSize-currentLen)
	if err != nil {
		return baseDER, nil
	}

	baseExtCount := len(template.ExtraExtensions)

	// 3. 纯内存二分搜索最优混合比率并生成调熵载荷 (0 密码学签名开销)
	finalPayload, bestRatio := TuneEntropyPayload(exactPadLen, targetEntropy, baseDER, prefixDER)

	// 4. 装配单一私有扩展并执行初签 (第 2 次签名，Critical 严格保持 false)
	ext := pkix.Extension{
		Id:       paddingOID,
		Critical: false,
		Value:    finalPayload,
	}
	tpl.ExtraExtensions = append(tpl.ExtraExtensions[:baseExtCount], ext)
	finalDER, err := x509.CreateCertificate(rand.Reader, &tpl, parent, pub, signingPriv)
	if err != nil {
		return baseDER, nil
	}

	// 5. 确定性绝对收敛流水线 (最多 2 次迭代闭合任何 ASN.1 跨界空洞)
	for attempt := 0; attempt < 2; attempt++ {
		remDiff := targetSize - len(finalDER)
		if remDiff == 0 {
			return finalDER, nil
		}

		// 优先：若差额在 [-1, 4] 范围且序列号允许调整，通过 SerialNumber 进行精确正交位移
		snLen := derLenOfBigInt(tpl.SerialNumber)
		if snLen+remDiff >= 3 && remDiff >= -1 && remDiff <= 4 {
			tpl.SerialNumber = mutateSerialNumberForDERDelta(tpl.SerialNumber, remDiff)
			if perfectDER, err := x509.CreateCertificate(rand.Reader, &tpl, parent, pub, signingPriv); err == nil {
				finalDER = perfectDER
				if len(finalDER) == targetSize {
					return finalDER, nil
				}
			}
		}

		// 兜底：若超调过大 (如 remDiff < -1) 或阶跃未中，微调载荷强制退回目标尺寸下方
		remDiff = targetSize - len(finalDER)
		if remDiff == 0 {
			return finalDER, nil
		}
		adjPadLen := exactPadLen + remDiff
		if adjPadLen < 0 {
			adjPadLen = 0
		}
		exactPadLen = adjPadLen
		tpl.ExtraExtensions[baseExtCount].Value = generateMixedPayload(exactPadLen, bestRatio)
		if trialDER, err := x509.CreateCertificate(rand.Reader, &tpl, parent, pub, signingPriv); err == nil {
			finalDER = trialDER
			if len(finalDER) == targetSize {
				return finalDER, nil
			}
		}
	}

	return finalDER, nil
}

// GenerateAttachedCertificate 生成作为尺寸与信息熵补偿垫片的独立附加证书
func GenerateAttachedCertificate(parent *x509.Certificate, parentPriv any, targetSize int, targetEntropy float64, prefixDER ...[]byte) ([]byte, error) {
	minSize := MinAttachedCertSizeForCA(parentPriv)
	if targetSize < minSize {
		targetSize = minSize
	}

	pub, attachedPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}

	commonName := "Internal Authority Intermediate CA"
	if parent != nil && parent.Subject.CommonName != "" {
		commonName = parent.Subject.CommonName + " G2"
	}
	var org []string
	if parent != nil && len(parent.Subject.Organization) > 0 {
		org = parent.Subject.Organization
	} else {
		org = []string{"Private Trust Infrastructure"}
	}

	notAfter := time.Now().Add(365 * 24 * time.Hour)
	if parent != nil && !parent.NotAfter.IsZero() {
		notAfter = parent.NotAfter
	}

	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: org,
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	signingParent := parent
	signingPriv := parentPriv
	if signingParent == nil || signingPriv == nil {
		signingParent = tmpl
		signingPriv = attachedPriv
	}

	var prefix []byte
	if len(prefixDER) == 1 {
		prefix = prefixDER[0]
	} else if len(prefixDER) > 1 {
		for _, p := range prefixDER {
			prefix = append(prefix, p...)
		}
	}

	return padCertificateDERInternal(tmpl, signingParent, pub, signingPriv, targetSize, targetEntropy, prefix)
}

func parseDERHeader(data []byte) (tag byte, hdrLen int, contentLen int, err error) {
	if len(data) < 2 {
		return 0, 0, 0, errors.New("ptls: der too short")
	}
	tag = data[0]
	if data[1] < 128 {
		return tag, 2, int(data[1]), nil
	}
	numBytes := int(data[1] & 0x7f)
	if numBytes == 0 || numBytes > 4 || len(data) < 2+numBytes {
		return 0, 0, 0, errors.New("ptls: invalid der length")
	}
	contentLen = 0
	for i := 0; i < numBytes; i++ {
		contentLen = (contentLen << 8) | int(data[2+i])
	}
	return tag, 2 + numBytes, contentLen, nil
}

func asn1LenLen(l int) int {
	if l < 128 {
		return 1
	} else if l < 256 {
		return 2
	} else if l < 65536 {
		return 3
	}
	return 4
}

func simulateASN1Delta(p int, extsContentLen, a3ContentLen, tbsContentLen, certContentLen int, foundA3 bool) int {
	octetStrLen := 1 + asn1LenLen(p) + p
	cExt := 11 + octetStrLen // OID 11 字节
	extLen := 1 + asn1LenLen(cExt) + cExt

	var deltaExts int
	var newExtsTotalLen int
	if foundA3 {
		newExtsContentLen := extsContentLen + extLen
		newExtsTotalLen = 1 + asn1LenLen(newExtsContentLen) + newExtsContentLen
		oldExtsTotalLen := 1 + asn1LenLen(extsContentLen) + extsContentLen
		deltaExts = newExtsTotalLen - oldExtsTotalLen
	} else {
		newExtsTotalLen = 1 + asn1LenLen(extLen) + extLen
		deltaExts = newExtsTotalLen
	}

	var deltaA3 int
	if foundA3 {
		newA3ContentLen := a3ContentLen + deltaExts
		newA3TotalLen := 1 + asn1LenLen(newA3ContentLen) + newA3ContentLen
		oldA3TotalLen := 1 + asn1LenLen(a3ContentLen) + a3ContentLen
		deltaA3 = newA3TotalLen - oldA3TotalLen
	} else {
		newA3ContentLen := newExtsTotalLen
		deltaA3 = 1 + asn1LenLen(newA3ContentLen) + newA3ContentLen
	}

	newTbsContentLen := tbsContentLen + deltaA3
	newTbsTotalLen := 1 + asn1LenLen(newTbsContentLen) + newTbsContentLen
	oldTbsTotalLen := 1 + asn1LenLen(tbsContentLen) + tbsContentLen
	deltaTbs := newTbsTotalLen - oldTbsTotalLen

	newCertContentLen := certContentLen + deltaTbs
	newCertTotalLen := 1 + asn1LenLen(newCertContentLen) + newCertContentLen
	oldCertTotalLen := 1 + asn1LenLen(certContentLen) + certContentLen
	deltaCert := newCertTotalLen - oldCertTotalLen

	return deltaCert
}

// solvePaddingParams 纯内存反推满足目标差额的最优有效载荷大小
func solvePaddingParams(baseDER []byte, diff int) (int, error) {
	if diff <= 0 {
		return 0, errors.New("ptls: diff must be positive")
	}

	_, certHdrLen, certContentLen, err := parseDERHeader(baseDER)
	if err != nil {
		return 0, err
	}
	tbsBytes := baseDER[certHdrLen : certHdrLen+certContentLen]
	_, tbsHdrLen, tbsContentLen, err := parseDERHeader(tbsBytes)
	if err != nil {
		return 0, err
	}

	var a3ContentLen, extsContentLen int
	var foundA3 bool
	offset := tbsHdrLen
	tbsEnd := tbsHdrLen + tbsContentLen
	if tbsEnd > len(tbsBytes) {
		tbsEnd = len(tbsBytes)
	}

	for offset < tbsEnd {
		elemTag, elemHdrLen, elemContentLen, elemErr := parseDERHeader(tbsBytes[offset:])
		if elemErr != nil {
			break
		}
		if elemTag == 0xA3 { // [3] EXPLICIT extensions
			foundA3 = true
			a3ContentLen = elemContentLen
			extsBytes := tbsBytes[offset+elemHdrLen : offset+elemHdrLen+elemContentLen]
			_, _, extsContentLen, _ = parseDERHeader(extsBytes)
			break
		}
		offset += elemHdrLen + elemContentLen
	}

	low := 0
	high := diff
	bestP := 0
	bestDiffDelta := math.MaxInt

	for low <= high {
		mid := (low + high) / 2
		delta := simulateASN1Delta(mid, extsContentLen, a3ContentLen, tbsContentLen, certContentLen, foundA3)
		if delta == diff {
			return mid, nil
		}
		currDelta := int(math.Abs(float64(delta - diff)))
		if currDelta < bestDiffDelta {
			bestDiffDelta = currDelta
			bestP = mid
		}
		if delta < diff {
			low = mid + 1
		} else {
			high = mid - 1
		}
	}

	return bestP, nil
}

// buildFrequencyHistogram 统计字节切片在 256 个槽位上的出现频次直方图
func buildFrequencyHistogram(data []byte) [256]int {
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	return counts
}

// calculateEntropyFromHistogram 基于预聚合的直方图计算香农信息熵 (0.0 ~ 8.0 bit/byte)
func calculateEntropyFromHistogram(hist [256]int, totalLen int) float64 {
	if totalLen <= 0 {
		return 0
	}
	total := float64(totalLen)
	var entropy float64
	for _, count := range hist {
		if count > 0 {
			p := float64(count) / total
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// MinAttachedCertSizeForCA 根据签发 CA 的私钥规格动态评估合规附加证书的物理 DER 字节下限
func MinAttachedCertSizeForCA(caPriv any) int {
	if caPriv == nil {
		return MinAttachedCertSize
	}
	if fixedSigner, ok := caPriv.(*fixedLenECDSASigner); ok {
		caPriv = fixedSigner.priv
	}
	switch k := caPriv.(type) {
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return 465
		case elliptic.P384():
			return 515
		case elliptic.P521():
			return 555
		default:
			return 465
		}
	case *rsa.PrivateKey:
		keyBits := k.N.BitLen()
		if keyBits > 3072 {
			return 955
		} else if keyBits > 2048 {
			return 805
		}
		return 675
	case ed25519.PrivateKey, *ed25519.PrivateKey:
		return MinAttachedCertSize
	default:
		return MinAttachedCertSize
	}
}