package hysteria

import (
	"crypto/sha256"
	"crypto/subtle"
	"math/rand"
	"net"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
)

const xplusSaltLen = 16

var _ quic.PacketCodec = (*XPlusCodec)(nil)

type XPlusCodec struct {
	key        []byte
	randAccess sync.Mutex
	rand       *rand.Rand
}

func NewXPlusCodec(key []byte) *XPlusCodec {
	return &XPlusCodec{
		key:  key[:len(key):len(key)],
		rand: rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (c *XPlusCodec) Encode(b []byte, write func(datagram []byte) error) error {
	buffer := buf.NewSize(xplusSaltLen + len(b))
	defer buffer.Release()
	salt := buffer.Extend(xplusSaltLen)
	c.randAccess.Lock()
	_, _ = c.rand.Read(salt)
	c.randAccess.Unlock()
	key := sha256.Sum256(append(c.key, salt...))
	xplusXOR(buffer.Extend(len(b)), b, &key)
	return write(buffer.Bytes())
}

func (c *XPlusCodec) Decode(b []byte, _ net.Addr) ([]byte, bool) {
	if len(b) <= xplusSaltLen {
		return nil, false
	}
	key := sha256.Sum256(append(c.key, b[:xplusSaltLen]...))
	data := b[xplusSaltLen:]
	xplusXOR(data, data, &key)
	return data, true
}

func (c *XPlusCodec) Overhead() int {
	return xplusSaltLen
}

func (c *XPlusCodec) MaxDatagramSize() int {
	return 0
}

func (c *XPlusCodec) OneToOne() bool {
	return true
}

func xplusXOR(dst, src []byte, key *[sha256.Size]byte) {
	for len(src) > 0 {
		n := subtle.XORBytes(dst, src, key[:])
		dst, src = dst[n:], src[n:]
	}
}
