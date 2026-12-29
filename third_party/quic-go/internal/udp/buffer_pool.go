package udp

import (
	"sync"

	"github.com/sagernet/quic-go/internal/protocol"
)

type packetBufferPool struct {
	pool sync.Pool
	size int
}

func (p *packetBufferPool) Get() *PacketBuffer {
	buf := p.pool.Get().(*PacketBuffer)
	buf.refCount = 1
	buf.Data = buf.Data[:0]
	return buf
}

type PacketBuffer struct {
	Data []byte

	// refCount counts how many packets Data is used in.
	// It doesn't support concurrent use.
	// It is > 1 when used for coalesced packet.
	refCount int
	pool     *packetBufferPool
}

// Split increases the refCount.
// It must be called when a packet buffer is used for more than one packet,
// e.g. when splitting coalesced packets.
func (b *PacketBuffer) Split() {
	b.refCount++
}

// Decrement decrements the reference counter.
// It doesn't put the buffer back into the pool.
func (b *PacketBuffer) Decrement() {
	b.refCount--
	if b.refCount < 0 {
		panic("negative packetBuffer refCount")
	}
}

// MaybeRelease puts the packet buffer back into the pool,
// if the reference counter already reached 0.
func (b *PacketBuffer) MaybeRelease() {
	// only put the packetBuffer back if it's not used any more
	if b.refCount == 0 {
		b.putBack()
	}
}

// Release puts back the packet buffer into the pool.
// It should be called when processing is definitely finished.
func (b *PacketBuffer) Release() {
	b.Decrement()
	if b.refCount != 0 {
		panic("packetBuffer refCount not zero")
	}
	b.putBack()
}

// Len returns the length of Data
func (b *PacketBuffer) Len() protocol.ByteCount { return protocol.ByteCount(len(b.Data)) }
func (b *PacketBuffer) Cap() protocol.ByteCount { return protocol.ByteCount(cap(b.Data)) }

func (b *PacketBuffer) putBack() {
	if b.pool == nil || cap(b.Data) != b.pool.size {
		panic("putPacketBuffer called with packet of wrong size!")
	}
	b.pool.pool.Put(b)
}

var (
	bufferPool       packetBufferPool
	largeBufferPool  packetBufferPool
	sizedBufferPools sync.Map
)

func GetPacketBuffer() *PacketBuffer {
	return bufferPool.Get()
}

func GetLargePacketBuffer() *PacketBuffer {
	return largeBufferPool.Get()
}

func getPacketBufferPool(size int) *packetBufferPool {
	if size <= protocol.MaxReceivePacketSize {
		return &bufferPool
	}
	if size == protocol.MaxLargePacketBufferSize {
		return &largeBufferPool
	}
	if p, ok := sizedBufferPools.Load(size); ok {
		return p.(*packetBufferPool)
	}
	p := &packetBufferPool{size: size}
	p.pool.New = func() any {
		return &PacketBuffer{
			Data: make([]byte, 0, size),
			pool: p,
		}
	}
	actual, _ := sizedBufferPools.LoadOrStore(size, p)
	return actual.(*packetBufferPool)
}

func init() {
	bufferPool.size = protocol.MaxReceivePacketSize
	bufferPool.pool.New = func() any {
		return &PacketBuffer{
			Data: make([]byte, 0, protocol.MaxReceivePacketSize),
			pool: &bufferPool,
		}
	}
	largeBufferPool.size = protocol.MaxLargePacketBufferSize
	largeBufferPool.pool.New = func() any {
		return &PacketBuffer{
			Data: make([]byte, 0, protocol.MaxLargePacketBufferSize),
			pool: &largeBufferPool,
		}
	}
}
