package ptls

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"time"
)

var (
	maskDomain = []byte("ptls-v1-whitening-mask")
	authDomain = []byte("ptls-v1-session-auth")
)

func PackSessionID(psk *[32]byte, clientRandom []byte, now time.Time) [32]byte {
	var sessionId [32]byte
	if len(clientRandom) > 32 {
		return sessionId
	}

	var timestampBytes [8]byte
	binary.BigEndian.PutUint64(timestampBytes[:], uint64(now.Unix()))

	// 1. 展开 64 字节密钥填充块 (栈上纯值分配)
	var keyIpad, keyOpad [64]byte
	copy(keyIpad[:32], psk[:])
	copy(keyOpad[:32], psk[:])
	for i := 0; i < 64; i++ {
		keyIpad[i] ^= 0x36
		keyOpad[i] ^= 0x5c
	}

	// 2. 紧凑流式计算 hMask (消除固定偏移补零漏洞，完全复现 hmac.Write 行为)
	var maskInnerBuf [64 + 32 + 22]byte
	copy(maskInnerBuf[0:64], keyIpad[:])
	nMask := 64 + copy(maskInnerBuf[64:], clientRandom)
	nMask += copy(maskInnerBuf[nMask:], maskDomain)
	maskInnerDigest := sha256.Sum256(maskInnerBuf[:nMask])

	var maskOuterBuf [64 + 32]byte
	copy(maskOuterBuf[0:64], keyOpad[:])
	copy(maskOuterBuf[64:96], maskInnerDigest[:])
	maskOuterDigest := sha256.Sum256(maskOuterBuf[:])
	mask := maskOuterDigest[:8]

	var maskedTimestamp [8]byte
	for i := 0; i < 8; i++ {
		maskedTimestamp[i] = timestampBytes[i] ^ mask[i]
	}

	// 3. 紧凑流式计算 hAuth
	var authInnerBuf [64 + 8 + 32 + 20]byte
	copy(authInnerBuf[0:64], keyIpad[:])
	copy(authInnerBuf[64:72], timestampBytes[:])
	nAuth := 72 + copy(authInnerBuf[72:], clientRandom)
	nAuth += copy(authInnerBuf[nAuth:], authDomain)
	authInnerDigest := sha256.Sum256(authInnerBuf[:nAuth])

	var authOuterBuf [64 + 32]byte
	copy(authOuterBuf[0:64], keyOpad[:])
	copy(authOuterBuf[64:96], authInnerDigest[:])
	authOuterDigest := sha256.Sum256(authOuterBuf[:])
	authTag := authOuterDigest[:24]

	// 4. 1:3 跨步交织
	for i := 0; i < 8; i++ {
		sessionId[i*4] = maskedTimestamp[i]
		sessionId[i*4+1] = authTag[i*3]
		sessionId[i*4+2] = authTag[i*3+1]
		sessionId[i*4+3] = authTag[i*3+2]
	}

	return sessionId
}

func UnpackSessionID(psk *[32]byte, clientRandom []byte, sessionId []byte) (time.Time, [24]byte, bool) {
	// 强化输入防御边界：阻断畸形长度与超长随机数
	if len(sessionId) != 32 || len(clientRandom) > 32 {
		return time.Time{}, [24]byte{}, false
	}

	var maskedTimestamp [8]byte
	var authTag [24]byte

	for i := 0; i < 8; i++ {
		maskedTimestamp[i] = sessionId[i*4]
		authTag[i*3] = sessionId[i*4+1]
		authTag[i*3+1] = sessionId[i*4+2]
		authTag[i*3+2] = sessionId[i*4+3]
	}

	// 1. 展开 64 字节密钥填充块 (栈上纯值分配)
	var keyIpad, keyOpad [64]byte
	copy(keyIpad[:32], psk[:])
	copy(keyOpad[:32], psk[:])
	for i := 0; i < 64; i++ {
		keyIpad[i] ^= 0x36
		keyOpad[i] ^= 0x5c
	}

	// 2. 紧凑流式计算 hMask
	var maskInnerBuf [64 + 32 + 22]byte
	copy(maskInnerBuf[0:64], keyIpad[:])
	nMask := 64 + copy(maskInnerBuf[64:], clientRandom)
	nMask += copy(maskInnerBuf[nMask:], maskDomain)
	maskInnerDigest := sha256.Sum256(maskInnerBuf[:nMask])

	var maskOuterBuf [64 + 32]byte
	copy(maskOuterBuf[0:64], keyOpad[:])
	copy(maskOuterBuf[64:96], maskInnerDigest[:])
	maskOuterDigest := sha256.Sum256(maskOuterBuf[:])
	mask := maskOuterDigest[:8]

	var timestampBytes [8]byte
	for i := 0; i < 8; i++ {
		timestampBytes[i] = maskedTimestamp[i] ^ mask[i]
	}
	ts := int64(binary.BigEndian.Uint64(timestampBytes[:]))
	clientTime := time.Unix(ts, 0)

	// 3. 紧凑流式计算 hAuth
	var authInnerBuf [64 + 8 + 32 + 20]byte
	copy(authInnerBuf[0:64], keyIpad[:])
	copy(authInnerBuf[64:72], timestampBytes[:])
	nAuth := 72 + copy(authInnerBuf[72:], clientRandom)
	nAuth += copy(authInnerBuf[nAuth:], authDomain)
	authInnerDigest := sha256.Sum256(authInnerBuf[:nAuth])

	var authOuterBuf [64 + 32]byte
	copy(authOuterBuf[0:64], keyOpad[:])
	copy(authOuterBuf[64:96], authInnerDigest[:])
	authOuterDigest := sha256.Sum256(authOuterBuf[:])
	expectedTag := authOuterDigest[:24]

	if subtle.ConstantTimeCompare(authTag[:], expectedTag) != 1 {
		return time.Time{}, [24]byte{}, false
	}

	return clientTime, authTag, true
}