package ptls_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/ptls"
)

func TestPTLS_Crypto_PackUnpack(t *testing.T) {
	psk := [32]byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
		0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
	}
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	now := time.Unix(time.Now().Unix(), 0)

	sessionID := ptls.PackSessionID(&psk, random, now)

	extractedTime, authTag, valid := ptls.UnpackSessionID(&psk, random, sessionID[:])
	if !valid {
		t.Fatal("合法 SessionID 无法通过校验")
	}
	if !extractedTime.Equal(now) {
		t.Fatalf("时间戳解构不匹配: 期望 %v, 得到 %v", now, extractedTime)
	}
	if len(authTag) != 24 {
		t.Fatalf("AuthTag 长度错误: 期望 24, 得到 %d", len(authTag))
	}
}

var (
	legacyMaskDomain = []byte("ptls-v1-whitening-mask")
	legacyAuthDomain = []byte("ptls-v1-session-auth")
)

func legacyPackSessionID(psk *[32]byte, clientRandom []byte, now time.Time) [32]byte {
	var sessionId [32]byte
	var timestampBytes [8]byte
	binary.BigEndian.PutUint64(timestampBytes[:], uint64(now.Unix()))

	hMask := hmac.New(sha256.New, psk[:])
	hMask.Write(clientRandom)
	hMask.Write(legacyMaskDomain)
	mask := hMask.Sum(nil)[:8]

	var maskedTimestamp [8]byte
	for i := 0; i < 8; i++ {
		maskedTimestamp[i] = timestampBytes[i] ^ mask[i]
	}

	hAuth := hmac.New(sha256.New, psk[:])
	hAuth.Write(timestampBytes[:])
	hAuth.Write(clientRandom)
	hAuth.Write(legacyAuthDomain)
	authTag := hAuth.Sum(nil)[:24]

	for i := 0; i < 8; i++ {
		sessionId[i*4] = maskedTimestamp[i]
		sessionId[i*4+1] = authTag[i*3]
		sessionId[i*4+2] = authTag[i*3+1]
		sessionId[i*4+3] = authTag[i*3+2]
	}

	return sessionId
}

func legacyUnpackSessionID(psk *[32]byte, clientRandom []byte, sessionId []byte) (time.Time, []byte, bool) {
	if len(sessionId) != 32 {
		return time.Time{}, nil, false
	}

	var maskedTimestamp [8]byte
	var authTag [24]byte

	for i := 0; i < 8; i++ {
		maskedTimestamp[i] = sessionId[i*4]
		authTag[i*3] = sessionId[i*4+1]
		authTag[i*3+1] = sessionId[i*4+2]
		authTag[i*3+2] = sessionId[i*4+3]
	}

	hMask := hmac.New(sha256.New, psk[:])
	hMask.Write(clientRandom)
	hMask.Write(legacyMaskDomain)
	mask := hMask.Sum(nil)[:8]

	var timestampBytes [8]byte
	for i := 0; i < 8; i++ {
		timestampBytes[i] = maskedTimestamp[i] ^ mask[i]
	}
	ts := int64(binary.BigEndian.Uint64(timestampBytes[:]))
	clientTime := time.Unix(ts, 0)

	hAuth := hmac.New(sha256.New, psk[:])
	hAuth.Write(timestampBytes[:])
	hAuth.Write(clientRandom)
	hAuth.Write(legacyAuthDomain)
	expectedTag := hAuth.Sum(nil)[:24]

	if subtle.ConstantTimeCompare(authTag[:], expectedTag) != 1 {
		return time.Time{}, nil, false
	}

	return clientTime, authTag[:], true
}

func TestPTLS_Crypto_LegacyCompatibility_FullMatrix(t *testing.T) {
	pskA := [32]byte{
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0x55, 0xaa, 0x55, 0xaa, 0x12, 0x34, 0x56, 0x78,
		0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44,
	}
	pskB := [32]byte{
		0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
		0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa,
		0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11,
		0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
	}

	testTimes := []time.Time{
		time.Unix(time.Now().Unix(), 0),
		time.Unix(1700000000, 0),
		time.Unix(1890000000, 0),
	}

	testRandoms := [][]byte{
		make([]byte, 32),
		make([]byte, 27),
		make([]byte, 20),
		make([]byte, 16),
		make([]byte, 13),
		make([]byte, 8),
		make([]byte, 4),
		make([]byte, 1),
		nil,
	}
	for i, r := range testRandoms {
		for j := range r {
			r[j] = byte((i*37 + j*19 + 7) & 0xff)
		}
	}

	for _, randBytes := range testRandoms {
		rLen := len(randBytes)
		for tIdx, targetTime := range testTimes {
			caseName := fmt.Sprintf("Len_%d_TimeIdx_%d", rLen, tIdx)
			t.Run("Equivalence_"+caseName, func(t *testing.T) {
				legacyPacked := legacyPackSessionID(&pskA, randBytes, targetTime)
				newPacked := ptls.PackSessionID(&pskA, randBytes, targetTime)

				if !bytes.Equal(legacyPacked[:], newPacked[:]) {
					t.Fatalf("[%s] 严重兼容断裂: SessionID 不一致!\n老版: %x\n新版: %x", caseName, legacyPacked, newPacked)
				}

				newTime, newAuthTag, newOK := ptls.UnpackSessionID(&pskA, randBytes, legacyPacked[:])
				if !newOK || !newTime.Equal(targetTime) {
					t.Fatalf("[%s] 新版无法兼容解析老版 SessionID", caseName)
				}

				legacyTime, legacyAuthTag, legacyOK := legacyUnpackSessionID(&pskA, randBytes, newPacked[:])
				if !legacyOK || !legacyTime.Equal(targetTime) {
					t.Fatalf("[%s] 老版无法兼容解析新版 SessionID", caseName)
				}

				if !bytes.Equal(newAuthTag[:], legacyAuthTag) {
					t.Fatalf("[%s] AuthTag 逐字节不一致", caseName)
				}
			})
		}
	}

	t.Run("Exhaustive_32Bytes_Tamper_Detection", func(t *testing.T) {
		r := make([]byte, 32)
		r[0] = 0x5a
		now := time.Unix(time.Now().Unix(), 0)
		goldenSessionID := ptls.PackSessionID(&pskA, r, now)

		for byteIdx := 0; byteIdx < 32; byteIdx++ {
			tampered := goldenSessionID
			tampered[byteIdx] ^= 0x80

			_, _, newValid := ptls.UnpackSessionID(&pskA, r, tampered[:])
			_, _, legacyValid := legacyUnpackSessionID(&pskA, r, tampered[:])

			if newValid {
				t.Fatalf("严重漏洞: 篡改 SessionID 第 %d 字节后依然通过验签！", byteIdx)
			}
			if legacyValid {
				t.Fatalf("基准异常: 老版本未能拦截第 %d 字节篡改", byteIdx)
			}
		}
	})

	t.Run("Key_Isolation_CrossRejection", func(t *testing.T) {
		r := make([]byte, 32)
		now := time.Unix(time.Now().Unix(), 0)
		sessA := ptls.PackSessionID(&pskA, r, now)

		if _, _, ok := ptls.UnpackSessionID(&pskB, r, sessA[:]); ok {
			t.Fatal("严重漏洞: 用错误的 PSK B 成功解包了 PSK A 的数据！")
		}
		if _, _, ok := legacyUnpackSessionID(&pskB, r, sessA[:]); ok {
			t.Fatal("基准异常: 老版本用错误的 PSK B 解包成功！")
		}
	})

	t.Run("Defensive_Boundaries", func(t *testing.T) {
		now := time.Now()
		oversizedRand := make([]byte, 33)
		sessOver := ptls.PackSessionID(&pskA, oversizedRand, now)
		if sessOver != [32]byte{} {
			t.Fatal("PackSessionID 未对 >32B 的超长 Random 执行防呆清零拦截")
		}
		if _, _, ok := ptls.UnpackSessionID(&pskA, oversizedRand, sessOver[:]); ok {
			t.Fatal("UnpackSessionID 未能拒绝 >32B 的超长 Random")
		}

		validRand := make([]byte, 32)
		if _, _, ok := ptls.UnpackSessionID(&pskA, validRand, make([]byte, 31)); ok {
			t.Fatal("未能拦截 31 字节短 SessionID")
		}
		if _, _, ok := ptls.UnpackSessionID(&pskA, validRand, make([]byte, 33)); ok {
			t.Fatal("未能拦截 33 字节长 SessionID")
		}
		if _, _, ok := ptls.UnpackSessionID(&pskA, validRand, nil); ok {
			t.Fatal("未能拦截 nil SessionID")
		}
	})
}

func TestPTLS_Crypto_ZeroAlloc_Strict(t *testing.T) {
	psk := [32]byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
	}
	now := time.Unix(1700000000, 0)
	lengthsToTest := []int{32, 20, 16, 8, 4, 0}

	for _, length := range lengthsToTest {
		t.Run(fmt.Sprintf("Len_%d", length), func(t *testing.T) {
			clientRand := make([]byte, length)
			sessionID := ptls.PackSessionID(&psk, clientRand, now)

			packAllocs := testing.AllocsPerRun(500, func() {
				_ = ptls.PackSessionID(&psk, clientRand, now)
			})
			if packAllocs != 0 {
				t.Fatalf("性能退化: PackSessionID(长度=%d) 产生了 %.2f 次堆分配", length, packAllocs)
			}

			unpackAllocs := testing.AllocsPerRun(500, func() {
				_, _, valid := ptls.UnpackSessionID(&psk, clientRand, sessionID[:])
				if !valid {
					t.Fatal("解包验证失败")
				}
			})
			if unpackAllocs != 0 {
				t.Fatalf("性能退化: UnpackSessionID(长度=%d) 产生了 %.2f 次堆分配", length, unpackAllocs)
			}
		})
	}
}

func BenchmarkPTLS_Crypto_PackSessionID(b *testing.B) {
	psk := [32]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a}
	clientRand := make([]byte, 32)
	now := time.Now()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ptls.PackSessionID(&psk, clientRand, now)
	}
}

func BenchmarkPTLS_Crypto_UnpackSessionID(b *testing.B) {
	psk := [32]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a}
	clientRand := make([]byte, 32)
	now := time.Now()
	sessionID := ptls.PackSessionID(&psk, clientRand, now)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = ptls.UnpackSessionID(&psk, clientRand, sessionID[:])
	}
}