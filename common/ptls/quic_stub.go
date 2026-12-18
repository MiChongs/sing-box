//go:build !with_quic

package ptls

import (
	"context"
	crand "crypto/rand"
	"crypto/x509"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

type serverQUICState struct{}

func (s *ServerConfig) initQUIC(opts *option.InboundPTLSOptions, targetDomain string, baseReplayCache *ReplayCache, cacheSize int, timeTolerance time.Duration) {
}

type quicDCIDEntry struct {
	dcid      []byte
	createdAt time.Time
}

type quicClientRand struct {
	psk [32]byte
}

func (r *quicClientRand) SetDestinationConnectionID(dcid []byte) {}

func (r *quicClientRand) Read(p []byte) (int, error) {
	return crand.Reader.Read(p)
}

type QUICReplayCache struct{}

func NewQUICReplayCache(baseCache *ReplayCache, maxSize int, tolerance time.Duration) *QUICReplayCache {
	return nil
}

func inspectCertQUIC(ctx context.Context, host, portStr string, port uint16, sni string, timeout time.Duration, dialFn DialContextFunc) ([]*x509.Certificate, string, error) {
	return nil, "", C.ErrQUICNotIncluded
}