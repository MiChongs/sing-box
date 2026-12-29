package ackhandler

import (
	"iter"
	"slices"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/qlog"
)

const maxTrackedLostPackets = 64

type lostPacket struct {
	PacketNumber              protocol.PacketNumber
	SendTime                  monotime.Time
	Length                    protocol.ByteCount
	CongestionControlBypassed bool
	// Trigger is the loss detection which declared this packet lost. It is
	// kept with the packet so a spurious loss can be attributed to the
	// detector which produced it, not just counted.
	Trigger qlog.PacketLossReason
}

type lostPacketTracker struct {
	lostPackets []lostPacket
}

func newLostPacketTracker() *lostPacketTracker {
	return &lostPacketTracker{
		// Preallocate a small slice only.
		// Hopefully we won't lose many packets.
		lostPackets: make([]lostPacket, 0, 4),
	}
}

func (t *lostPacketTracker) Add(p protocol.PacketNumber, sendTime monotime.Time, length protocol.ByteCount, congestionControlBypassed bool, trigger qlog.PacketLossReason) {
	if len(t.lostPackets) == maxTrackedLostPackets {
		t.lostPackets = t.lostPackets[1:]
	}
	t.lostPackets = append(t.lostPackets, lostPacket{
		PacketNumber:              p,
		SendTime:                  sendTime,
		Length:                    length,
		CongestionControlBypassed: congestionControlBypassed,
		Trigger:                   trigger,
	})
}

// Delete deletes a packet from the lost packet tracker and returns its length
// and whether it bypassed congestion control.
// This function is not optimized for performance if many packets are lost,
// but it is only used when a spurious loss is detected, which is rare.
func (t *lostPacketTracker) Delete(pn protocol.PacketNumber) (protocol.ByteCount, bool) {
	var length protocol.ByteCount
	var bypassed bool
	t.lostPackets = slices.DeleteFunc(t.lostPackets, func(p lostPacket) bool {
		if p.PacketNumber != pn {
			return false
		}
		length = p.Length
		bypassed = p.CongestionControlBypassed
		return true
	})
	return length, bypassed
}

func (t *lostPacketTracker) All() iter.Seq2[protocol.PacketNumber, lostPacket] {
	return func(yield func(protocol.PacketNumber, lostPacket) bool) {
		for _, p := range t.lostPackets {
			if !yield(p.PacketNumber, p) {
				return
			}
		}
	}
}

func (t *lostPacketTracker) DeleteBefore(ti monotime.Time) {
	if len(t.lostPackets) == 0 {
		return
	}
	if !t.lostPackets[0].SendTime.Before(ti) {
		return
	}
	var idx int
	for ; idx < len(t.lostPackets); idx++ {
		if !t.lostPackets[idx].SendTime.Before(ti) {
			break
		}
	}
	t.lostPackets = slices.Delete(t.lostPackets, 0, idx)
}

func (t *lostPacketTracker) Reset() {
	t.lostPackets = t.lostPackets[:0]
}
