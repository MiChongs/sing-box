package hysteria2

import (
	"crypto/subtle"
	"net"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"

	"golang.org/x/crypto/blake2b"
)

const salamanderSaltLen = 8

const ObfsTypeSalamander = "salamander"

var _ quic.PacketCodec = (*SalamanderCodec)(nil)

type SalamanderCodec struct {
	password []byte
}

func NewSalamanderCodec(password []byte) *SalamanderCodec {
	return &SalamanderCodec{password: password[:len(password):len(password)]}
}

func (c *SalamanderCodec) Encode(b []byte, write func(datagram []byte) error) error {
	buffer := buf.NewSize(salamanderSaltLen + len(b))
	defer buffer.Release()
	salt := buffer.WriteRandom(salamanderSaltLen)
	key := blake2b.Sum256(append(c.password, salt...))
	salamanderXOR(buffer.Extend(len(b)), b, &key)
	return write(buffer.Bytes())
}

func (c *SalamanderCodec) Decode(b []byte, _ net.Addr) ([]byte, bool) {
	if len(b) <= salamanderSaltLen {
		return nil, false
	}
	key := blake2b.Sum256(append(c.password, b[:salamanderSaltLen]...))
	data := b[salamanderSaltLen:]
	salamanderXOR(data, data, &key)
	return data, true
}

func (c *SalamanderCodec) Overhead() int {
	return salamanderSaltLen
}

func (c *SalamanderCodec) MaxDatagramSize() int {
	return 0
}

func (c *SalamanderCodec) OneToOne() bool {
	return true
}

func salamanderXOR(dst, src []byte, key *[blake2b.Size256]byte) {
	for len(src) > 0 {
		n := subtle.XORBytes(dst, src, key[:])
		dst, src = dst[n:], src[n:]
	}
}
