//go:build with_quic

package ptls

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"sync"
	"time"

	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/option"
	qtls "github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	aTLS "github.com/sagernet/sing/common/tls"
)

var _ quic.PTLSInitialGatekeeper = (*ServerConfig)(nil)

type serverQUICState struct {
	fallbackConfig  quic.PTLSFallbackConfig
	quicReplayCache *QUICReplayCache
}

func (s *ServerConfig) initQUIC(opts *option.InboundPTLSOptions, targetDomain string, baseReplayCache *ReplayCache, cacheSize int, timeTolerance time.Duration) {
	if opts.Fallback.IsEnabled() {
		fbServer := ""
		var fbPort uint16
		var fbQPS int
		var fbQoS string
		var fbTimeout time.Duration

		if opts.Fallback != nil {
			fbServer = opts.Fallback.Server
			fbPort = opts.Fallback.ServerPort
			fbQPS = opts.Fallback.QPS
			fbQoS = opts.Fallback.QoS
			fbTimeout = opts.Fallback.Timeout.Build()
		}
		if fbServer == "" {
			fbServer = targetDomain
		}
		if fbPort == 0 && !strings.HasPrefix(fbServer, "unix:") && !strings.HasPrefix(fbServer, "/") {
			fbPort = 443
		}
		if fbTimeout <= 0 {
			fbTimeout = 10 * time.Second
		}
		s.fallbackConfig = quic.PTLSFallbackConfig{
			Enabled: true,
			Server:  fbServer,
			Port:    fbPort,
			QPS:     fbQPS,
			QoS:     fbQoS,
			Timeout: fbTimeout,
		}
	}
	s.quicReplayCache = NewQUICReplayCache(baseReplayCache, cacheSize, timeTolerance)
}

// GetFallbackConfig 暴露声明式回落配置给 quic-go 传输层
func (s *ServerConfig) GetFallbackConfig() quic.PTLSFallbackConfig {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.fallbackConfig
}

// VerifyInitial 执行纯计算型无状态首包验签
func (s *ServerConfig) VerifyInitial(dcid []byte, clientHelloRandom []byte, rawPacket []byte, remoteAddr net.Addr) (bool, error) {
	if len(clientHelloRandom) != 32 || remoteAddr == nil {
		return false, nil
	}

	s.access.RLock()
	pskList := s.pskList
	tolerance := s.timeTolerance
	quicReplay := s.quicReplayCache
	s.access.RUnlock()

	var (
		matchedTime time.Time
		matchedTag  [24]byte
		matched     bool
	)
	for i := range pskList {
		clientTime, authTag, valid := UnpackSessionID(&pskList[i], dcid, clientHelloRandom)
		if valid {
			matchedTime = clientTime
			matchedTag = authTag
			matched = true
			break
		}
	}
	if !matched {
		return false, nil
	}

	now := time.Now()
	diff := now.Sub(matchedTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > tolerance {
		return false, nil
	}

	if quicReplay != nil && !quicReplay.CheckAndAdd(matchedTag[:], remoteAddr.String(), now) {
		return false, nil
	}

	return true, nil
}

type quicTagRecord struct {
	remoteAddr string
	count      uint8
}

type QUICReplayCache struct {
	shards     [16]sync.Mutex
	current    [16]map[[24]byte]quicTagRecord
	previous   [16]map[[24]byte]quicTagRecord
	older      [16]map[[24]byte]quicTagRecord
	lastRotate [16]time.Time
	maxSize    int
	tolerance  time.Duration
	baseCache  *ReplayCache
}

func NewQUICReplayCache(baseCache *ReplayCache, maxSize int, tolerance time.Duration) *QUICReplayCache {
	var shardMax int
	if maxSize > 0 {
		shardMax = maxSize / 16
		if shardMax < 1 {
			shardMax = 1
		}
	} else {
		toleranceSec := int(tolerance.Seconds())
		if toleranceSec < 1 {
			toleranceSec = 1
		}
		baseCapacity := toleranceSec * 2048
		if baseCapacity < 65536 {
			baseCapacity = 65536
		}
		shardMax = baseCapacity / 16
		if shardMax < 1 {
			shardMax = 1
		}
	}
	c := &QUICReplayCache{
		maxSize:   shardMax,
		tolerance: tolerance,
		baseCache: baseCache,
	}
	now := time.Now()
	for i := 0; i < 16; i++ {
		c.current[i] = make(map[[24]byte]quicTagRecord)
		c.previous[i] = make(map[[24]byte]quicTagRecord)
		c.older[i] = make(map[[24]byte]quicTagRecord)
		c.lastRotate[i] = now
	}
	return c
}

func (c *QUICReplayCache) CheckAndAdd(tag []byte, remoteAddr string, now time.Time) bool {
	if len(tag) != 24 || remoteAddr == "" {
		return false
	}
	var key [24]byte
	copy(key[:], tag)

	shard := key[0] & 0x0F
	c.shards[shard].Lock()
	defer c.shards[shard].Unlock()

	if now.Before(c.lastRotate[shard]) {
		c.lastRotate[shard] = now
	} else {
		elapsed := now.Sub(c.lastRotate[shard])
		if elapsed >= c.tolerance*3 {
			c.older[shard] = make(map[[24]byte]quicTagRecord)
			c.previous[shard] = make(map[[24]byte]quicTagRecord)
			c.current[shard] = make(map[[24]byte]quicTagRecord)
			c.lastRotate[shard] = now
		} else if elapsed >= c.tolerance*2 {
			c.older[shard] = c.current[shard]
			c.previous[shard] = make(map[[24]byte]quicTagRecord)
			c.current[shard] = make(map[[24]byte]quicTagRecord)
			c.lastRotate[shard] = now
		} else if elapsed >= c.tolerance {
			c.older[shard] = c.previous[shard]
			c.previous[shard] = c.current[shard]
			c.current[shard] = make(map[[24]byte]quicTagRecord)
			c.lastRotate[shard] = now
		}
	}

	// 查验 3 桶：优先处理同 IP 的合法重传
	if rec, exists := c.current[shard][key]; exists {
		if rec.remoteAddr == remoteAddr && rec.count < 3 {
			rec.count++
			c.current[shard][key] = rec
			return true
		}
		return false
	}
	if rec, exists := c.previous[shard][key]; exists {
		if rec.remoteAddr == remoteAddr && rec.count < 3 {
			rec.count++
			c.previous[shard][key] = rec
			return true
		}
		return false
	}
	if rec, exists := c.older[shard][key]; exists {
		if rec.remoteAddr == remoteAddr && rec.count < 3 {
			rec.count++
			c.older[shard][key] = rec
			return true
		}
		return false
	}

	// 未命中：首次到达
	// 校验 TLS 基础缓存，确保未被 TLS 路径消费
	if c.baseCache != nil && !c.baseCache.CheckAndAdd(tag, now) {
		return false
	}

	if len(c.current[shard]) >= c.maxSize {
		return false
	}

	c.current[shard][key] = quicTagRecord{
		remoteAddr: remoteAddr,
		count:      1,
	}
	return true
}

type quicDCIDEntry struct {
	dcid      []byte
	createdAt time.Time
}

// quicClientRand 专为 QUIC 客户端设计的确定性随机数注入器
type quicClientRand struct {
	psk     [32]byte
	mu      sync.Mutex
	entries []quicDCIDEntry
}

func (r *quicClientRand) SetDestinationConnectionID(dcid []byte) {
	if len(dcid) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	valid := r.entries[:0]
	for _, entry := range r.entries {
		if now.Sub(entry.createdAt) <= 10*time.Second {
			valid = append(valid, entry)
		}
	}
	r.entries = append(valid, quicDCIDEntry{
		dcid:      append([]byte(nil), dcid...),
		createdAt: now,
	})
}

func (r *quicClientRand) Read(p []byte) (int, error) {
	if len(p) == 32 {
		r.mu.Lock()
		now := time.Now()
		for len(r.entries) > 0 {
			entry := r.entries[0]
			r.entries = r.entries[1:]
			if now.Sub(entry.createdAt) <= 10*time.Second {
				r.mu.Unlock()
				sessID := PackSessionID(&r.psk, entry.dcid, now)
				copy(p, sessID[:])
				return 32, nil
			}
		}
		r.mu.Unlock()
	}
	return crand.Reader.Read(p)
}

var _ aTLS.Config = (*quicTLSConfig)(nil)

type quicTLSConfig struct {
	*tls.Config
	timeout time.Duration
}

func (c *quicTLSConfig) Client(conn net.Conn) (aTLS.Conn, error) {
	return tls.Client(conn, c.Config), nil
}

func (c *quicTLSConfig) ClientHandshake(ctx context.Context, conn net.Conn) (aTLS.Conn, error) {
	tlsConn := tls.Client(conn, c.Config)
	return tlsConn, tlsConn.HandshakeContext(ctx)
}

func (c *quicTLSConfig) STDConfig() (*tls.Config, error) {
	return c.Config.Clone(), nil
}

func (c *quicTLSConfig) Clone() aTLS.Config {
	return &quicTLSConfig{
		Config:  c.Config.Clone(),
		timeout: c.timeout,
	}
}

func (c *quicTLSConfig) ServerName() string {
	return c.Config.ServerName
}

func (c *quicTLSConfig) SetServerName(serverName string) {
	c.Config.ServerName = serverName
}

func (c *quicTLSConfig) NextProtos() []string {
	return c.Config.NextProtos
}

func (c *quicTLSConfig) SetNextProtos(nextProto []string) {
	c.Config.NextProtos = nextProto
}

func (c *quicTLSConfig) HandshakeTimeout() time.Duration {
	return c.timeout
}

func (c *quicTLSConfig) SetHandshakeTimeout(timeout time.Duration) {
	c.timeout = timeout
}

func inspectCertQUIC(ctx context.Context, host, portStr string, port uint16, sni string, timeout time.Duration, dialFn DialContextFunc) ([]*x509.Certificate, string, error) {
	var (
		udpConn net.Conn
		err     error
	)
	targetAddr := net.JoinHostPort(host, portStr)
	if dialFn != nil {
		udpConn, err = dialFn(ctx, "udp", targetAddr)
		if err != nil {
			return nil, "", E.Cause(err, "dial udp")
		}
	} else {
		dialer := &net.Dialer{Timeout: timeout}
		udpConn, err = dialer.DialContext(ctx, "udp", targetAddr)
		if err != nil {
			return nil, "", E.Cause(err, "dial udp")
		}
	}
	defer udpConn.Close()

	qtls.SetDesiredBufferSizes(udpConn)

	tlsConfig := &quicTLSConfig{
		Config: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			NextProtos:         []string{"h3"},
		},
		timeout: timeout,
	}

	quicConfig := &quic.Config{
		HandshakeIdleTimeout: timeout,
	}

	qConn, err := qtls.Dial(ctx, udpConn, tlsConfig, quicConfig, nil)
	if err != nil {
		return nil, "", E.Cause(err, "quic dial")
	}
	defer qConn.CloseWithError(quic.ApplicationErrorCode(0), "")

	state := qConn.ConnectionState()
	versionStr := "QUIC (TLS 1.3)"
	return state.TLS.PeerCertificates, versionStr, nil
}