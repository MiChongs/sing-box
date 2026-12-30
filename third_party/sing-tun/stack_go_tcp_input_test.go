package tun

import (
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

func TestGoTCPHeaderBounds(t *testing.T) {
	segment := make(header.TCP, 32, 2048)
	for length := 0; length <= len(segment); length++ {
		for offset := 0; offset <= 60; offset += 4 {
			segment.SetDataOffset(uint8(offset))
			h := goTCPHeader(segment[:length])
			if offset < header.TCPMinimumSize || offset > length {
				if h != nil {
					t.Fatalf("accepted offset %d for segment of length %d", offset, length)
				}
				continue
			}
			if len(h) != offset || cap(h) != offset {
				t.Fatalf("offset %d: got header len=%d cap=%d", offset, len(h), cap(h))
			}
		}
	}
}

func TestGoSackUsesValidatedOptions(t *testing.T) {
	segment := make(header.TCP, 44, 2048)
	segment.SetDataOffset(32)
	block := []byte{header.TCPOptionNOP, header.TCPOptionNOP, header.TCPOptionSACK, 10, 0, 0, 0, 12, 0, 0, 0, 24}
	copy(segment[20:], block)
	copy(segment[32:], block) // SACK-like payload must not become another option.
	h := goTCPHeader(segment)
	segment.SetDataOffset(12)
	var conn GoConn
	var blocks [goMaxSackBlocks]goRawSackBlock
	options := h[header.TCPMinimumSize:]
	for length := 0; length < len(options); length++ {
		if n := goParseSackBlocks(options[:length], &conn, &blocks); n != 0 {
			t.Fatalf("parsed a truncated option of length %d", length)
		}
	}
	if n := goParseSackBlocks(options, &conn, &blocks); n != 1 || blocks[0] != (goRawSackBlock{start: 12, end: 24}) {
		t.Fatalf("got %d SACK blocks: %v", n, blocks)
	}
}
