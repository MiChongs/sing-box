//go:build !darwin && !linux && !freebsd

package udp

import "net/netip"

type PacketInfo struct {
	Addr    netip.Addr
	IfIndex uint32
}

func (i *PacketInfo) OOB() []byte { return nil }
