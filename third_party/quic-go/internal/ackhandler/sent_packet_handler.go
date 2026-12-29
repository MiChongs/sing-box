package ackhandler

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	congestionExt "github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/internal/congestion"
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/qerr"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
	"github.com/sagernet/quic-go/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
)

const (
	// Extra RTT allowance for time-threshold loss detection, in eighths of an RTT.
	defaultTimeThresholdEighths = 1
	maxTimeThresholdEighths     = 8
	// Maximum reordering in packets before packet threshold loss detection considers a packet lost.
	packetThreshold = 3
	// Before validating the client's address, the server won't send more than 3x bytes than it received.
	amplificationFactor = 3
	// We use Retry packets to derive an RTT estimate. Make sure we don't set the RTT to a super low value yet.
	minRTTAfterRetry = 5 * time.Millisecond
	// The PTO duration uses exponential backoff, but is truncated to a maximum value, as allowed by RFC 8961, section 4.4.
	maxPTODuration = 60 * time.Second
)

// Path probe packets are declared lost after this time.
const pathProbePacketLossTimeout = time.Second

// minDatagramRoomForSizing is the least room left in a datagram that is still
// used to size the next packet number. The imitated client needs the room to
// fit a header before it caps a packet to it; below that it keeps the full
// datagram size. A header size is not a constant, so this approximates it.
const minDatagramRoomForSizing protocol.ByteCount = 40

type packetNumberSpace struct {
	numOutstanding int

	lossTime                   monotime.Time
	lastAckElicitingPacketTime monotime.Time

	largestAcked protocol.PacketNumber
	largestSent  protocol.PacketNumber
}

func newPacketNumberSpace() *packetNumberSpace {
	return &packetNumberSpace{
		largestSent:  protocol.InvalidPacketNumber,
		largestAcked: protocol.InvalidPacketNumber,
	}
}

type alarmTimer struct {
	Time            monotime.Time
	TimerType       qlog.TimerType
	EncryptionLevel protocol.EncryptionLevel
}

type handshakePacketNumbers struct {
	Initial   []protocol.PacketNumber
	Handshake []protocol.PacketNumber
}

func (p *handshakePacketNumbers) Highest() protocol.PacketNumber {
	switch {
	case len(p.Initial) == 0 && len(p.Handshake) == 0:
		return protocol.InvalidPacketNumber
	case len(p.Initial) == 0:
		return p.Handshake[len(p.Handshake)-1]
	case len(p.Handshake) == 0:
		return p.Initial[len(p.Initial)-1]
	default:
		return max(p.Initial[len(p.Initial)-1], p.Handshake[len(p.Handshake)-1])
	}
}

type sentPacketHandler struct {
	// Packet numbers and their history are shared across encryption levels.
	// ACK processing and loss detection still use the state for each space.
	pns  *packetNumberGenerator
	hist sentPacketHistory

	handshakePNs *handshakePacketNumbers

	initialPackets             *packetNumberSpace
	handshakePackets           *packetNumberSpace
	appDataPackets             *packetNumberSpace
	lostPackets                lostPacketTracker // only for application-data packet number space
	probedControlledECNPackets lostPacketTracker // 1-RTT controlled packets retired by PTO, for ECN CE attribution
	// send time of the largest acknowledged packet, across all packet number spaces
	largestAckedTime monotime.Time

	// In the application-data packet number space, packet threshold loss detection is
	// disabled when spurious losses are detected.
	packetThresholdDisabled bool
	timeThresholdEighths    uint8
	// Only packets sent after a time-threshold increase can trigger another one.
	minPNToRelaxReordering protocol.PacketNumber

	// Do we know that the peer completed address validation yet?
	// Always true for the server.
	peerCompletedAddressValidation bool
	bytesReceived                  protocol.ByteCount
	bytesSent                      protocol.ByteCount
	// Have we validated the peer's address yet?
	// Always true for the client.
	peerAddressValidated bool

	handshakeConfirmed bool

	ignorePacketsBelow func(protocol.PacketNumber)

	ackedPackets     []packetWithPacketNumber // to avoid allocations in detectAndRemoveAckedPackets
	ackedPacketsInfo []congestionExt.AckedPacketInfo
	lostPacketsInfo  []congestionExt.LostPacketInfo

	bytesInFlight protocol.ByteCount

	congestion              congestion.SendAlgorithm
	injectedCongestion      *injectedCongestionControl
	injectedCongestionMutex sync.RWMutex
	largestSentPacketNumber protocol.PacketNumber
	largestMaxDatagramSize  protocol.ByteCount
	appLimitedSince         monotime.Time
	rttStats                *utils.RTTStats
	connStats               *utils.ConnectionStats

	// The number of times a PTO has been sent without receiving an ack.
	ptoCount uint32
	ptoMode  SendMode
	// The number of PTO probe packets that should be sent.
	// Only applies to the application-data packet number space.
	numProbesToSend int

	// The alarm timeout
	alarm alarmTimer

	enableECN              bool
	ecnTracker             ecnHandler
	pendingControlledECNPN protocol.PacketNumber

	perspective protocol.Perspective

	// shortPacketNumbers allows single-byte packet numbers, as Chrome uses.
	shortPacketNumbers bool
	// maxDatagramSize converts the congestion window into a packet count, which
	// is what the packet number length depends on when shortPacketNumbers is set.
	maxDatagramSize protocol.ByteCount
	// lastDatagramPadding is the room left in the datagram that was packed last,
	// which is what the imitated client measures the window against instead.
	lastDatagramPadding protocol.ByteCount

	qlogger     qlogwriter.Recorder
	lastMetrics qlog.MetricsUpdated
	logger      utils.Logger
}

var _ SentPacketHandler = &sentPacketHandler{}

const appLimitedThreshold = congestion.MinPacingDelay + protocol.TimerGranularity

// clientAddressValidated indicates whether the address was validated beforehand by an address validation token.
// If the address was validated, the amplification limit doesn't apply. It has no effect for a client.
func NewSentPacketHandler(
	initialPN protocol.PacketNumber,
	initialMaxDatagramSize protocol.ByteCount,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	clientAddressValidated bool,
	enableECN bool,
	ignorePacketsBelow func(protocol.PacketNumber),
	pers protocol.Perspective,
	shortPacketNumbers bool,
	qlogger qlogwriter.Recorder,
	logger utils.Logger,
) SentPacketHandler {
	congestion := congestion.NewRenoSender(rttStats, initialMaxDatagramSize, qlogger)

	h := &sentPacketHandler{
		shortPacketNumbers:             shortPacketNumbers,
		maxDatagramSize:                initialMaxDatagramSize,
		largestMaxDatagramSize:         initialMaxDatagramSize,
		largestSentPacketNumber:        protocol.InvalidPacketNumber,
		pendingControlledECNPN:         protocol.InvalidPacketNumber,
		peerCompletedAddressValidation: pers == protocol.PerspectiveServer,
		peerAddressValidated:           pers == protocol.PerspectiveClient || clientAddressValidated,
		pns:                            newPacketNumberGenerator(initialPN, skipPacketInitialPeriod, skipPacketMaxPeriod),
		hist:                           *newSentPacketHistory(),
		timeThresholdEighths:           defaultTimeThresholdEighths,
		minPNToRelaxReordering:         protocol.InvalidPacketNumber,
		handshakePNs: &handshakePacketNumbers{
			Initial:   make([]protocol.PacketNumber, 0, 4),
			Handshake: make([]protocol.PacketNumber, 0, 8),
		},
		initialPackets:             newPacketNumberSpace(),
		handshakePackets:           newPacketNumberSpace(),
		appDataPackets:             newPacketNumberSpace(),
		lostPackets:                *newLostPacketTracker(),
		probedControlledECNPackets: *newLostPacketTracker(),
		rttStats:                   rttStats,
		connStats:                  connStats,
		congestion:                 congestion,
		ignorePacketsBelow:         ignorePacketsBelow,
		perspective:                pers,
		qlogger:                    qlogger,
		logger:                     logger,
	}
	if enableECN {
		h.enableECN = true
		h.ecnTracker = newECNTracker(logger, qlogger)
	}
	h.connStats.CongestionWindow.Store(uint64(h.congestion.GetCongestionWindow()))
	h.qlogRecoveryParametersSet(true)
	return h
}

type injectedCongestionControl struct {
	congestionExt.CongestionControl
	extended congestionExt.CongestionControlEx
	// firstPacketNumber is the packet number of the first packet sent after the
	// controller was installed; earlier packets are not reported to it.
	firstPacketNumber protocol.PacketNumber
}

func (cc *injectedCongestionControl) reports(pn protocol.PacketNumber, p *packet) bool {
	return cc != nil && !p.congestionControlBypassed && pn >= cc.firstPacketNumber && !p.isPathProbePacket
}

// notifyLeastUnacked ends a congestion event the way quiche does, with
// sampler_.RemoveObsoletePackets(unacked_packets_->GetLeastUnacked()), which is the
// number after the largest sent packet once nothing is outstanding.
func (h *sentPacketHandler) notifyLeastUnacked(cc *injectedCongestionControl) {
	leastUnacked := h.largestSentPacketNumber + 1
	for pn, p := range h.hist.Packets() {
		if cc.reports(pn, p) {
			leastUnacked = pn
			break
		}
	}
	cc.extended.OnPacketsLost(congestionExt.PacketNumber(leastUnacked))
}

// neuterPacket reports a packet that leaves the connection without being either
// acknowledged or lost, matching quiche's SendAlgorithmInterface::OnPacketNeutered.
func (h *sentPacketHandler) neuterPacket(cc *injectedCongestionControl, pn protocol.PacketNumber, p *packet) {
	if cc == nil || cc.extended == nil || !cc.reports(pn, p) || !p.IsAckEliciting() {
		return
	}
	cc.extended.OnPacketNeutered(congestionExt.PacketNumber(pn))
}

func (h *sentPacketHandler) getInjectedCongestionControl() *injectedCongestionControl {
	h.injectedCongestionMutex.RLock()
	defer h.injectedCongestionMutex.RUnlock()
	return h.injectedCongestion
}

func (h *sentPacketHandler) congestionWindow(cc *injectedCongestionControl) protocol.ByteCount {
	if cc != nil {
		return protocol.ByteCount(cc.GetCongestionWindow())
	}
	return h.congestion.GetCongestionWindow()
}

func (h *sentPacketHandler) qlogRecoveryParametersSet(initial bool) {
	if h.qlogger == nil {
		return
	}
	ev := qlog.RecoveryParametersSet{
		ReorderingThreshold:     packetThreshold,
		PacketThresholdDisabled: h.packetThresholdDisabled,
		TimeThreshold:           float64(8+h.timeThresholdEighths) / 8,
		TimerGranularity:        protocol.TimerGranularity,
	}
	if initial {
		ev.InitialCongestionWindow = h.congestion.GetCongestionWindow()
		ev.InitialRTT = h.rttStats.SmoothedRTT()
	}
	h.qlogger.RecordEvent(ev)
}

func (h *sentPacketHandler) removeFromBytesInFlight(p *packet) {
	if p.includedInBytesInFlight {
		if p.Length > h.bytesInFlight {
			panic("negative bytes_in_flight")
		}
		h.bytesInFlight -= p.Length
		p.includedInBytesInFlight = false
	}
	if p.countedInOutstanding {
		pnSpace := h.getPacketNumberSpace(p.EncryptionLevel.PacketNumberSpace())
		pnSpace.numOutstanding--
		if pnSpace.numOutstanding < 0 {
			panic("negative num_outstanding")
		}
		p.countedInOutstanding = false
	}
}

func (h *sentPacketHandler) DropPackets(encLevel protocol.EncryptionLevel, now monotime.Time) {
	if encLevel == protocol.Encryption1RTT {
		panic(fmt.Sprintf("Cannot drop keys for encryption level %s", encLevel))
	}
	// The server won't await address validation after the handshake is confirmed.
	// This applies even if we didn't receive an ACK for a Handshake packet.
	if h.perspective == protocol.PerspectiveClient && encLevel == protocol.EncryptionHandshake {
		h.peerCompletedAddressValidation = true
	}
	// remove packets from the history and bytes_in_flight
	pnSpace := h.getPacketNumberSpace(encLevel.PacketNumberSpace())
	// We might already have dropped this packet number space.
	if pnSpace == nil {
		return
	}
	cc := h.getInjectedCongestionControl()
	for pn, p := range h.hist.Packets() {
		if pn > pnSpace.largestSent {
			break
		}
		// no 0-RTT packets are sent after the first 1-RTT packet
		if encLevel == protocol.Encryption0RTT && p.EncryptionLevel == protocol.Encryption1RTT {
			break
		}
		if p.EncryptionLevel != encLevel {
			continue
		}
		h.removeFromBytesInFlight(p)
		h.neuterPacket(cc, pn, p)
		h.hist.Remove(pn)
	}
	// drop the packet number space
	//nolint:exhaustive // Not every packet number space can be dropped.
	switch encLevel {
	case protocol.EncryptionInitial:
		h.initialPackets = nil
	case protocol.EncryptionHandshake:
		// Dropping the handshake packet number space means that the handshake is confirmed,
		// see section 4.9.2 of RFC 9001.
		h.handshakeConfirmed = true
		h.handshakePackets = nil
	case protocol.Encryption0RTT:
		// This function is only called when 0-RTT is rejected,
		// and not when the client drops 0-RTT keys when the handshake completes.
	}
	if h.qlogger != nil && h.ptoCount != 0 {
		h.qlogger.RecordEvent(qlog.PTOCountUpdated{PTOCount: 0})
	}
	h.ptoCount = 0
	h.numProbesToSend = 0
	h.ptoMode = SendNone
	h.setLossDetectionTimer(now)
}

func (h *sentPacketHandler) ReceivedBytes(n protocol.ByteCount, t monotime.Time) {
	h.connStats.BytesReceived.Add(uint64(n))
	wasAmplificationLimit := h.isAmplificationLimited()
	h.bytesReceived += n
	if wasAmplificationLimit && !h.isAmplificationLimited() {
		h.setLossDetectionTimer(t)
	}
}

func (h *sentPacketHandler) ReceivedPacket(l protocol.EncryptionLevel, t monotime.Time) {
	h.connStats.PacketsReceived.Add(1)
	if h.perspective == protocol.PerspectiveServer && l == protocol.EncryptionHandshake && !h.peerAddressValidated {
		h.peerAddressValidated = true
		h.setLossDetectionTimer(t)
	}
}

func (h *sentPacketHandler) SentPacket(
	t monotime.Time,
	pn, largestAcked protocol.PacketNumber,
	streamFrames []StreamFrame,
	frames []Frame,
	encLevel protocol.EncryptionLevel,
	ecn protocol.ECN,
	size protocol.ByteCount,
	isPathMTUProbePacket bool,
	isPathProbePacket bool,
	bypassCongestionControl bool,
) {
	h.bytesSent += size
	h.connStats.BytesSent.Add(uint64(size))
	h.connStats.PacketsSent.Add(1)

	h.injectedCongestionMutex.RLock()
	h.largestSentPacketNumber = pn
	cc := h.injectedCongestion
	h.injectedCongestionMutex.RUnlock()

	pnSpace := h.getPacketNumberSpace(encLevel.PacketNumberSpace())
	pnSpace.largestSent = pn
	if encLevel.PacketNumberSpace() == protocol.PacketNumberSpaceAppData &&
		h.minPNToRelaxReordering == protocol.InvalidPacketNumber {
		h.minPNToRelaxReordering = pn
	}
	//nolint:exhaustive // Only Initial and Handshake packet numbers are stored separately.
	switch encLevel {
	case protocol.EncryptionInitial:
		h.handshakePNs.Initial = append(h.handshakePNs.Initial, pn)
	case protocol.EncryptionHandshake:
		h.handshakePNs.Handshake = append(h.handshakePNs.Handshake, pn)
	}

	p := getPacket()
	p.SendTime = t
	p.EncryptionLevel = encLevel
	p.Length = size
	p.Frames = frames
	p.LargestAcked = largestAcked
	p.StreamFrames = streamFrames
	p.IsPathMTUProbePacket = isPathMTUProbePacket
	p.isPathProbePacket = isPathProbePacket
	p.congestionControlBypassed = bypassCongestionControl
	isAckEliciting := p.IsAckEliciting()

	if isPathProbePacket {
		h.hist.SentPathProbePacket(pn, p)
		h.setLossDetectionTimer(t)
		return
	}
	priorInFlight := h.bytesInFlight
	if isAckEliciting {
		pnSpace.lastAckElicitingPacketTime = t
		if !bypassCongestionControl {
			h.bytesInFlight += size
			p.includedInBytesInFlight = true
			if h.numProbesToSend > 0 {
				h.numProbesToSend--
			}
		}
	}
	// Retain ACK/loss tracking for exempt packets without feeding the sender.
	if !bypassCongestionControl {
		if cc != nil {
			if cc.extended != nil && !h.appLimitedSince.IsZero() && t.Sub(h.appLimitedSince) >= appLimitedThreshold && cc.CanSend(congestionExt.ByteCount(priorInFlight)) {
				cc.extended.OnAppLimited(congestionExt.ByteCount(priorInFlight))
				h.appLimitedSince = 0
			}
			cc.OnPacketSent(t, congestionExt.ByteCount(priorInFlight), congestionExt.PacketNumber(pn), congestionExt.ByteCount(size), isAckEliciting)
		} else {
			h.congestion.OnPacketSent(t, pn, size, isAckEliciting)
		}
	}

	if encLevel == protocol.Encryption1RTT && h.ecnTracker != nil {
		h.ecnTracker.SentPacket(t, pn, ecn)
	}

	if p.Outstanding() {
		pnSpace.numOutstanding++
		p.countedInOutstanding = true
	}
	h.hist.SentPacket(pn, p)
	if !isAckEliciting {
		if !h.peerCompletedAddressValidation {
			h.setLossDetectionTimer(t)
		}
		return
	}
	if h.qlogger != nil {
		h.qlogMetricsUpdated()
	}
	h.setLossDetectionTimer(t)
}

func (h *sentPacketHandler) qlogMetricsUpdated() {
	metricsUpdatedEvent := h.lastMetrics
	var updated bool
	if h.rttStats.HasMeasurement() {
		if h.lastMetrics.MinRTT != h.rttStats.MinRTT() {
			metricsUpdatedEvent.MinRTT = h.rttStats.MinRTT()
			h.lastMetrics.MinRTT = metricsUpdatedEvent.MinRTT
			updated = true
		}
		if h.lastMetrics.SmoothedRTT != h.rttStats.SmoothedRTT() {
			metricsUpdatedEvent.SmoothedRTT = h.rttStats.SmoothedRTT()
			h.lastMetrics.SmoothedRTT = metricsUpdatedEvent.SmoothedRTT
			updated = true
		}
		if h.lastMetrics.LatestRTT != h.rttStats.LatestRTT() {
			metricsUpdatedEvent.LatestRTT = h.rttStats.LatestRTT()
			h.lastMetrics.LatestRTT = metricsUpdatedEvent.LatestRTT
			updated = true
		}
		if h.lastMetrics.RTTVariance != h.rttStats.MeanDeviation() {
			metricsUpdatedEvent.RTTVariance = h.rttStats.MeanDeviation()
			h.lastMetrics.RTTVariance = metricsUpdatedEvent.RTTVariance
			updated = true
		}
	}
	if cwnd := h.congestionWindow(h.getInjectedCongestionControl()); h.lastMetrics.CongestionWindow != int(cwnd) {
		metricsUpdatedEvent.CongestionWindow = int(cwnd)
		h.lastMetrics.CongestionWindow = metricsUpdatedEvent.CongestionWindow
		updated = true
	}
	if h.lastMetrics.BytesInFlight != int(h.bytesInFlight) {
		metricsUpdatedEvent.BytesInFlight = int(h.bytesInFlight)
		h.lastMetrics.BytesInFlight = metricsUpdatedEvent.BytesInFlight
		updated = true
	}
	packetsInFlight := h.hist.NumOutstanding()
	if h.lastMetrics.PacketsInFlight != packetsInFlight {
		metricsUpdatedEvent.PacketsInFlight = packetsInFlight
		h.lastMetrics.PacketsInFlight = metricsUpdatedEvent.PacketsInFlight
		updated = true
	}
	if updated {
		h.qlogger.RecordEvent(metricsUpdatedEvent)
	}
}

func (h *sentPacketHandler) getPacketNumberSpace(space protocol.PacketNumberSpace) *packetNumberSpace {
	switch space {
	case protocol.PacketNumberSpaceInitial:
		return h.initialPackets
	case protocol.PacketNumberSpaceHandshake:
		return h.handshakePackets
	case protocol.PacketNumberSpaceAppData:
		return h.appDataPackets
	default:
		panic("invalid packet number space")
	}
}

func (h *sentPacketHandler) ReceivedAck(ack *wire.AckFrame, encLevel protocol.EncryptionLevel, rcvTime monotime.Time) (bool /* contained 1-RTT packet */, error) {
	cc := h.getInjectedCongestionControl()
	acked1RTTPacket, err := h.receivedAck(ack, encLevel, rcvTime, cc)
	h.connStats.CongestionWindow.Store(uint64(h.congestionWindow(cc)))
	return acked1RTTPacket, err
}

func (h *sentPacketHandler) receivedAck(ack *wire.AckFrame, encLevel protocol.EncryptionLevel, rcvTime monotime.Time, cc *injectedCongestionControl) (bool, error) {
	pnSpace := h.getPacketNumberSpace(encLevel.PacketNumberSpace())

	largestAcked := ack.LargestAcked()
	if largestAcked > pnSpace.largestSent {
		return false, &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "received ACK for an unsent packet",
		}
	}

	// Servers complete address validation when a protected packet is received.
	if h.perspective == protocol.PerspectiveClient && !h.peerCompletedAddressValidation &&
		(encLevel == protocol.EncryptionHandshake || encLevel == protocol.Encryption1RTT) {
		h.peerCompletedAddressValidation = true
		h.logger.Debugf("Peer doesn't await address validation any longer.")
		// Make sure that the timer is reset, even if this ACK doesn't acknowledge any (ack-eliciting) packets.
		h.setLossDetectionTimer(rcvTime)
	}

	priorInFlight := h.bytesInFlight
	ackedPackets, hasAckEliciting, err := h.detectAndRemoveAckedPackets(ack, encLevel)
	if err != nil {
		return false, err
	}
	// update the RTT, if:
	// * the largest acked is newly acknowledged, AND
	// * at least one new ack-eliciting packet was acknowledged
	if len(ackedPackets) > 0 {
		if p := ackedPackets[len(ackedPackets)-1]; p.PacketNumber == ack.LargestAcked() && !p.isPathProbePacket && hasAckEliciting {
			// don't use the ack delay for Initial and Handshake packets
			var ackDelay time.Duration
			if encLevel == protocol.Encryption1RTT {
				ackDelay = min(ack.DelayTime, h.rttStats.MaxAckDelay())
			}
			if h.largestAckedTime.IsZero() || !p.SendTime.Before(h.largestAckedTime) {
				h.rttStats.UpdateRTT(rcvTime.Sub(p.SendTime), ackDelay)
				if h.logger.Debug() {
					h.logger.Debugf("\tupdated RTT: %s (σ: %s)", h.rttStats.SmoothedRTT(), h.rttStats.MeanDeviation())
				}
				h.largestAckedTime = p.SendTime
			}
			if !p.congestionControlBypassed {
				if cc != nil {
					cc.MaybeExitSlowStart()
				} else {
					h.congestion.MaybeExitSlowStart()
				}
			}
		}
	}

	// Detect spurious losses even if no outstanding packets were newly acknowledged.
	var spuriousLosses []protocol.PacketNumber
	var timeThresholdIncreased bool
	if encLevel == protocol.Encryption1RTT {
		spuriousLosses, timeThresholdIncreased = h.detectSpuriousLosses(
			ack,
			rcvTime.Add(-min(ack.DelayTime, h.rttStats.MaxAckDelay())),
		)
		if h.ecnTracker != nil {
			for _, pn := range spuriousLosses {
				if h.pendingControlledECNPN == protocol.InvalidPacketNumber || pn > h.pendingControlledECNPN {
					h.pendingControlledECNPN = pn
				}
			}
			var probedAcked []protocol.PacketNumber
			for pn := range h.probedControlledECNPackets.All() {
				if ack.AcksPacket(pn) {
					probedAcked = append(probedAcked, pn)
					if h.pendingControlledECNPN == protocol.InvalidPacketNumber || pn > h.pendingControlledECNPN {
						h.pendingControlledECNPN = pn
					}
				}
			}
			for _, pn := range probedAcked {
				h.probedControlledECNPackets.Delete(pn)
			}
			h.probedControlledECNPackets.DeleteBefore(rcvTime.Add(-3 * h.rttStats.PTO(true)))
		}
		// clean up lost packet history
		h.lostPackets.DeleteBefore(rcvTime.Add(-3 * h.rttStats.PTO(false)))
	}
	if len(ackedPackets) > 0 {
		// Only inform the ECN tracker about new 1-RTT ACKs if the ACK increases the largest acked.
		if encLevel == protocol.Encryption1RTT && h.ecnTracker != nil {
			ackedControlledPN := protocol.InvalidPacketNumber
			for _, packet := range slices.Backward(ackedPackets) {
				if !packet.congestionControlBypassed && !packet.isPathProbePacket {
					ackedControlledPN = packet.PacketNumber
					break
				}
			}
			if largestAcked > pnSpace.largestAcked {
				reportPN := ackedControlledPN
				if h.pendingControlledECNPN != protocol.InvalidPacketNumber &&
					(reportPN == protocol.InvalidPacketNumber || h.pendingControlledECNPN > reportPN) {
					reportPN = h.pendingControlledECNPN
				}
				h.pendingControlledECNPN = protocol.InvalidPacketNumber
				congested := h.ecnTracker.HandleNewlyAcked(ackedPackets, int64(ack.ECT0), int64(ack.ECT1), int64(ack.ECNCE))
				if congested && reportPN != protocol.InvalidPacketNumber {
					if cc == nil {
						h.congestion.OnCongestionEvent(reportPN)
					} else if reportPN >= cc.firstPacketNumber {
						cc.OnCongestionEvent(congestionExt.PacketNumber(reportPN), 0, congestionExt.ByteCount(priorInFlight))
					}
				}
			} else if ackedControlledPN != protocol.InvalidPacketNumber &&
				(h.pendingControlledECNPN == protocol.InvalidPacketNumber || ackedControlledPN > h.pendingControlledECNPN) {
				// Preserve controlled packet attribution when a reordered ACK
				// acknowledges an ECN-marked controlled packet without advancing
				// largestAcked, so a subsequent bypass-only ACK that advances
				// largestAcked and commits the CE increment still notifies the CC.
				h.pendingControlledECNPN = ackedControlledPN
			}
		}

		pnSpace.largestAcked = max(pnSpace.largestAcked, largestAcked)
	}
	// new acked packets can advance largestAcked or update the RTT,
	// and a larger time threshold moves the loss deadline
	h.lostPacketsInfo = h.lostPacketsInfo[:0]
	if len(ackedPackets) > 0 || timeThresholdIncreased {
		h.detectLostPackets(rcvTime, encLevel, cc)
		if encLevel == protocol.Encryption1RTT {
			h.detectLostPathProbes(rcvTime)
		}
	}
	// report spurious losses after any new congestion events from this ACK
	if cc == nil {
		for _, pn := range spuriousLosses {
			h.congestion.OnSpuriousLoss(pn)
		}
	}
	if len(ackedPackets) == 0 {
		if cc != nil && cc.extended != nil && len(h.lostPacketsInfo) != 0 {
			cc.extended.OnCongestionEventEx(congestionExt.ByteCount(priorInFlight), rcvTime, nil, h.lostPacketsInfo)
			h.notifyLeastUnacked(cc)
		}
		if len(spuriousLosses) > 0 && h.qlogger != nil {
			h.qlogMetricsUpdated()
		}
		if timeThresholdIncreased {
			h.setLossDetectionTimer(rcvTime)
		}
		return false, nil
	}

	h.ackedPacketsInfo = h.ackedPacketsInfo[:0]
	var acked1RTTPacket bool
	for _, p := range ackedPackets {
		if p.includedInBytesInFlight {
			if cc == nil {
				h.congestion.OnPacketAcked(p.PacketNumber, priorInFlight)
			} else if cc.reports(p.PacketNumber, p.packet) {
				cc.OnPacketAcked(congestionExt.PacketNumber(p.PacketNumber), congestionExt.ByteCount(p.Length), congestionExt.ByteCount(priorInFlight), rcvTime)
				h.ackedPacketsInfo = append(h.ackedPacketsInfo, congestionExt.AckedPacketInfo{
					PacketNumber: congestionExt.PacketNumber(p.PacketNumber),
					BytesAcked:   congestionExt.ByteCount(p.Length),
					SentTime:     p.SendTime,
				})
			}
		}
		if p.EncryptionLevel == protocol.Encryption1RTT {
			acked1RTTPacket = true
		}
		h.removeFromBytesInFlight(p.packet)
		if !p.isPathProbePacket {
			putPacket(p.packet)
		}
	}

	if cc != nil && cc.extended != nil && (len(h.ackedPacketsInfo) != 0 || len(h.lostPacketsInfo) != 0) {
		cc.extended.OnCongestionEventEx(congestionExt.ByteCount(priorInFlight), rcvTime, h.ackedPacketsInfo, h.lostPacketsInfo)
		h.notifyLeastUnacked(cc)
	}

	// After this point, we must not use ackedPackets any longer!
	// We've already returned the buffers.
	ackedPackets = nil    //nolint:ineffassign // This is just to be on the safe side.
	clear(h.ackedPackets) // make sure the memory is released
	h.ackedPackets = h.ackedPackets[:0]

	// Reset the pto_count unless the client is unsure if the server has validated the client's address.
	if h.peerCompletedAddressValidation {
		if h.qlogger != nil && h.ptoCount != 0 {
			h.qlogger.RecordEvent(qlog.PTOCountUpdated{PTOCount: 0})
		}
		h.ptoCount = 0
	}
	h.numProbesToSend = 0

	if h.qlogger != nil {
		h.qlogMetricsUpdated()
	}

	h.setLossDetectionTimer(rcvTime)
	return acked1RTTPacket, nil
}

func (h *sentPacketHandler) detectSpuriousLosses(ack *wire.AckFrame, ackTime monotime.Time) (_ []protocol.PacketNumber, timeThresholdIncreased bool) {
	var maxPacketReordering protocol.PacketNumber
	var maxTimeReordering time.Duration
	var packetThresholdChanged bool
	ackRangeIdx := len(ack.AckRanges) - 1
	var spuriousLosses []protocol.PacketNumber
	for pn, lost := range h.lostPackets.All() {
		sendTime := lost.SendTime
		ackRange := ack.AckRanges[ackRangeIdx]
		for pn > ackRange.Largest && ackRangeIdx > 0 {
			ackRangeIdx--
			ackRange = ack.AckRanges[ackRangeIdx]
		}
		if pn < ackRange.Smallest {
			continue
		}
		if pn <= ackRange.Largest {
			if !h.packetThresholdDisabled {
				h.packetThresholdDisabled = true
				packetThresholdChanged = true
			}
			packetReordering := h.hist.Difference(ack.LargestAcked(), pn)
			timeReordering := ackTime.Sub(sendTime)
			maxPacketReordering = max(maxPacketReordering, packetReordering)
			if h.minPNToRelaxReordering != protocol.InvalidPacketNumber && pn >= h.minPNToRelaxReordering {
				maxTimeReordering = max(maxTimeReordering, timeReordering)
			}

			if h.qlogger != nil {
				h.qlogger.RecordEvent(qlog.SpuriousLoss{
					EncryptionLevel:  protocol.Encryption1RTT,
					PacketNumber:     pn,
					PacketReordering: uint64(packetReordering),
					TimeReordering:   timeReordering,
					Trigger:          lost.Trigger,
				})
			}
			spuriousLosses = append(spuriousLosses, pn)
		}
	}
	var reportedSpuriousLosses []protocol.PacketNumber
	for _, pn := range spuriousLosses {
		length, bypassed := h.lostPackets.Delete(pn)
		h.connStats.PacketsLost.Add(-1)
		h.connStats.BytesLost.Add(-int64(length))
		if !bypassed {
			reportedSpuriousLosses = append(reportedSpuriousLosses, pn)
		}
	}
	lossDelay := max(
		max(h.rttStats.LatestRTT(), h.rttStats.SmoothedRTT())*time.Duration(8+h.timeThresholdEighths)/8,
		protocol.TimerGranularity,
	)
	if maxTimeReordering > lossDelay && h.timeThresholdEighths < maxTimeThresholdEighths {
		h.timeThresholdEighths = min(2*h.timeThresholdEighths, maxTimeThresholdEighths)
		h.minPNToRelaxReordering = protocol.InvalidPacketNumber
		timeThresholdIncreased = true
	}
	if packetThresholdChanged || timeThresholdIncreased {
		h.qlogRecoveryParametersSet(false)
	}
	return reportedSpuriousLosses, timeThresholdIncreased
}

// Packets are returned in ascending packet number order.
func (h *sentPacketHandler) detectAndRemoveAckedPackets(
	ack *wire.AckFrame,
	encLevel protocol.EncryptionLevel,
) (_ []packetWithPacketNumber, hasAckEliciting bool, _ error) {
	if len(h.ackedPackets) > 0 {
		return nil, false, errors.New("ackhandler BUG: ackedPackets slice not empty")
	}

	if encLevel == protocol.Encryption1RTT {
		for p := range h.hist.SkippedPackets() {
			if ack.AcksPacket(p) {
				return nil, false, &qerr.TransportError{
					ErrorCode:    qerr.ProtocolViolation,
					ErrorMessage: fmt.Sprintf("received an ACK for skipped packet number: %d (%s)", p, encLevel),
				}
			}
		}
	}

	var ackRangeIndex int
	lowestAcked := ack.LowestAcked()
	largestAcked := ack.LargestAcked()
	for pn, p := range h.hist.Packets() {
		// ignore packets below the lowest acked
		if pn < lowestAcked {
			continue
		}
		if pn > largestAcked {
			break
		}
		if p.EncryptionLevel.PacketNumberSpace() != encLevel.PacketNumberSpace() {
			continue
		}

		if ack.HasMissingRanges() {
			ackRange := ack.AckRanges[len(ack.AckRanges)-1-ackRangeIndex]

			for pn > ackRange.Largest && ackRangeIndex < len(ack.AckRanges)-1 {
				ackRangeIndex++
				ackRange = ack.AckRanges[len(ack.AckRanges)-1-ackRangeIndex]
			}

			if pn < ackRange.Smallest { // packet not contained in ACK range
				continue
			}
			if pn > ackRange.Largest {
				return nil, false, fmt.Errorf("BUG: ackhandler would have acked wrong packet %d, while evaluating range %d -> %d", pn, ackRange.Smallest, ackRange.Largest)
			}
		}
		if p.isPathProbePacket {
			probePacket := h.hist.RemovePathProbe(pn)
			// the probe packet might already have been declared lost
			if probePacket != nil {
				h.ackedPackets = append(h.ackedPackets, packetWithPacketNumber{PacketNumber: pn, packet: probePacket})
			}
			continue
		}
		if p.IsAckEliciting() {
			hasAckEliciting = true
		}
		h.ackedPackets = append(h.ackedPackets, packetWithPacketNumber{PacketNumber: pn, packet: p})
	}
	if h.logger.Debug() && len(h.ackedPackets) > 0 {
		pns := make([]protocol.PacketNumber, len(h.ackedPackets))
		for i, p := range h.ackedPackets {
			pns[i] = p.PacketNumber
		}
		h.logger.Debugf("\tnewly acked packets (%d): %d", len(pns), pns)
	}

	for _, p := range h.ackedPackets {
		if p.LargestAcked != protocol.InvalidPacketNumber && encLevel == protocol.Encryption1RTT && h.ignorePacketsBelow != nil {
			h.ignorePacketsBelow(p.LargestAcked + 1)
		}

		for _, f := range p.Frames {
			if f.Handler != nil {
				f.Handler.OnAcked(f.Frame)
			}
		}
		for _, f := range p.StreamFrames {
			if f.Handler != nil {
				f.Handler.OnAcked(f.Frame)
			}
		}
		if err := h.hist.Remove(p.PacketNumber); err != nil {
			return nil, false, err
		}
	}
	// TODO: add support for the transport:packets_acked qlog event
	return h.ackedPackets, hasAckEliciting, nil
}

func (h *sentPacketHandler) getLossTimeAndSpace() (monotime.Time, protocol.EncryptionLevel) {
	var encLevel protocol.EncryptionLevel
	var lossTime monotime.Time

	if h.initialPackets != nil {
		lossTime = h.initialPackets.lossTime
		encLevel = protocol.EncryptionInitial
	}
	if h.handshakePackets != nil && (lossTime.IsZero() || (!h.handshakePackets.lossTime.IsZero() && h.handshakePackets.lossTime.Before(lossTime))) {
		lossTime = h.handshakePackets.lossTime
		encLevel = protocol.EncryptionHandshake
	}
	if lossTime.IsZero() || (!h.appDataPackets.lossTime.IsZero() && h.appDataPackets.lossTime.Before(lossTime)) {
		lossTime = h.appDataPackets.lossTime
		encLevel = protocol.Encryption1RTT
	}
	return lossTime, encLevel
}

func (h *sentPacketHandler) getScaledPTO(includeMaxAckDelay bool) time.Duration {
	pto := h.rttStats.PTO(includeMaxAckDelay) << h.ptoCount
	if pto > maxPTODuration || pto <= 0 {
		return maxPTODuration
	}
	return pto
}

// same logic as getLossTimeAndSpace, but for lastAckElicitingPacketTime instead of lossTime
func (h *sentPacketHandler) getPTOTimeAndSpace(now monotime.Time) (pto monotime.Time, encLevel protocol.EncryptionLevel) {
	// We only send application data probe packets once the handshake is confirmed,
	// because before that, we don't have the keys to decrypt ACKs sent in 1-RTT packets.
	if !h.handshakeConfirmed && !h.hasOutstandingCryptoPackets() {
		if h.peerCompletedAddressValidation {
			return
		}
		t := now.Add(h.getScaledPTO(false))
		if h.initialPackets != nil {
			return t, protocol.EncryptionInitial
		}
		return t, protocol.EncryptionHandshake
	}

	if h.initialPackets != nil && h.initialPackets.numOutstanding > 0 &&
		!h.initialPackets.lastAckElicitingPacketTime.IsZero() {
		encLevel = protocol.EncryptionInitial
		if t := h.initialPackets.lastAckElicitingPacketTime; !t.IsZero() {
			pto = t.Add(h.getScaledPTO(false))
		}
	}
	if h.handshakePackets != nil && h.handshakePackets.numOutstanding > 0 &&
		!h.handshakePackets.lastAckElicitingPacketTime.IsZero() {
		t := h.handshakePackets.lastAckElicitingPacketTime.Add(h.getScaledPTO(false))
		if pto.IsZero() || (!t.IsZero() && t.Before(pto)) {
			pto = t
			encLevel = protocol.EncryptionHandshake
		}
	}
	if h.handshakeConfirmed && h.appDataPackets.numOutstanding > 0 &&
		!h.appDataPackets.lastAckElicitingPacketTime.IsZero() {
		t := h.appDataPackets.lastAckElicitingPacketTime.Add(h.getScaledPTO(true))
		if pto.IsZero() || (!t.IsZero() && t.Before(pto)) {
			pto = t
			encLevel = protocol.Encryption1RTT
		}
	}
	return pto, encLevel
}

func (h *sentPacketHandler) hasOutstandingCryptoPackets() bool {
	if h.initialPackets != nil && h.initialPackets.numOutstanding > 0 {
		return true
	}
	if h.handshakePackets != nil && h.handshakePackets.numOutstanding > 0 {
		return true
	}
	return false
}

func (h *sentPacketHandler) setLossDetectionTimer(now monotime.Time) {
	oldAlarm := h.alarm // only needed in case tracing is enabled
	newAlarm := h.lossDetectionTime(now)
	h.alarm = newAlarm

	hasAlarm := !newAlarm.Time.IsZero()
	if !hasAlarm && !oldAlarm.Time.IsZero() {
		h.logger.Debugf("Canceling loss detection timer.")
		if h.qlogger != nil {
			// The cancelled timer has to carry the identity of the alarm it
			// cancels: without the timer type and the packet number space a
			// cancellation is not attributable, and a PTO cancellation cannot
			// be told from the cancellation of a loss-time timer.
			h.qlogger.RecordEvent(qlog.TimerUpdated{
				Type:      qlog.TimerEventTypeCancelled,
				TimerType: oldAlarm.TimerType,
				EncLevel:  oldAlarm.EncryptionLevel,
			})
		}
	}

	if h.qlogger != nil && hasAlarm && newAlarm != oldAlarm {
		h.qlogger.RecordEvent(qlog.TimerUpdated{
			Type:      qlog.TimerEventTypeSet,
			TimerType: newAlarm.TimerType,
			EncLevel:  newAlarm.EncryptionLevel,
			Time:      newAlarm.Time.ToTime(),
		})
	}
}

func (h *sentPacketHandler) lossDetectionTime(now monotime.Time) alarmTimer {
	// cancel the alarm if no packets are outstanding
	if h.peerCompletedAddressValidation && !h.hist.HasOutstandingPackets() && !h.hist.HasOutstandingPathProbes() {
		return alarmTimer{}
	}

	// cancel the alarm if amplification limited
	if h.isAmplificationLimited() {
		return alarmTimer{}
	}

	var pathProbeLossTime monotime.Time
	if h.hist.HasOutstandingPathProbes() {
		if _, p := h.hist.FirstOutstandingPathProbe(); p != nil {
			pathProbeLossTime = p.SendTime.Add(pathProbePacketLossTimeout)
		}
	}

	// early retransmit timer or time loss detection
	lossTime, encLevel := h.getLossTimeAndSpace()
	if !lossTime.IsZero() && (pathProbeLossTime.IsZero() || lossTime.Before(pathProbeLossTime)) {
		return alarmTimer{
			Time:            lossTime,
			TimerType:       qlog.TimerTypeACK,
			EncryptionLevel: encLevel,
		}
	}
	ptoTime, encLevel := h.getPTOTimeAndSpace(now)
	if !ptoTime.IsZero() && (pathProbeLossTime.IsZero() || ptoTime.Before(pathProbeLossTime)) {
		return alarmTimer{
			Time:            ptoTime,
			TimerType:       qlog.TimerTypePTO,
			EncryptionLevel: encLevel,
		}
	}
	if !pathProbeLossTime.IsZero() {
		return alarmTimer{
			Time:            pathProbeLossTime,
			TimerType:       qlog.TimerTypePathProbe,
			EncryptionLevel: protocol.Encryption1RTT,
		}
	}
	return alarmTimer{}
}

func (h *sentPacketHandler) detectLostPathProbes(now monotime.Time) {
	if !h.hist.HasOutstandingPathProbes() {
		return
	}
	lossTime := now.Add(-pathProbePacketLossTimeout)
	// RemovePathProbe cannot be called while iterating.
	var lostPathProbes []packetWithPacketNumber
	for pn, p := range h.hist.PathProbes() {
		if !p.SendTime.After(lossTime) {
			lostPathProbes = append(lostPathProbes, packetWithPacketNumber{PacketNumber: pn, packet: p})
		}
	}
	for _, p := range lostPathProbes {
		for _, f := range p.Frames {
			f.Handler.OnLost(f.Frame)
		}
		h.hist.RemovePathProbe(p.PacketNumber)
	}
}

func countPacketNumbers(pns []protocol.PacketNumber, lower, upper protocol.PacketNumber) protocol.PacketNumber {
	if len(pns) == 0 || pns[len(pns)-1] <= lower {
		return 0
	}
	var count protocol.PacketNumber
	for _, pn := range pns {
		if pn > lower && pn <= upper {
			count++
		}
	}
	return count
}

func (h *sentPacketHandler) detectLostPackets(now monotime.Time, encLevel protocol.EncryptionLevel, cc *injectedCongestionControl) {
	pnSpace := h.getPacketNumberSpace(encLevel.PacketNumberSpace())
	pnSpace.lossTime = 0
	space := encLevel.PacketNumberSpace()
	usePacketThreshold := space != protocol.PacketNumberSpaceAppData || !h.packetThresholdDisabled
	timeThresholdEighths := uint8(defaultTimeThresholdEighths)
	if space == protocol.PacketNumberSpaceAppData {
		timeThresholdEighths = h.timeThresholdEighths
	}

	lossDelay := max(
		max(h.rttStats.LatestRTT(), h.rttStats.SmoothedRTT())*time.Duration(8+timeThresholdEighths)/8,
		protocol.TimerGranularity,
	)

	// Packets sent before this time are deemed lost.
	lostSendTime := now.Add(-lossDelay)

	priorInFlight := h.bytesInFlight
	for pn, p := range h.hist.Packets() {
		if pn > pnSpace.largestAcked {
			break
		}
		if p.EncryptionLevel.PacketNumberSpace() != space {
			continue
		}

		var distance protocol.PacketNumber
		switch space {
		case protocol.PacketNumberSpaceInitial:
			distance = countPacketNumbers(h.handshakePNs.Initial, pn, pnSpace.largestAcked)
		case protocol.PacketNumberSpaceHandshake:
			distance = countPacketNumbers(h.handshakePNs.Handshake, pn, pnSpace.largestAcked)
		case protocol.PacketNumberSpaceAppData:
			distance = h.hist.Difference(pnSpace.largestAcked, pn)
			if h.handshakePNs != nil {
				distance -= countPacketNumbers(h.handshakePNs.Initial, pn, pnSpace.largestAcked)
				distance -= countPacketNumbers(h.handshakePNs.Handshake, pn, pnSpace.largestAcked)
			}
		}
		var packetLost bool
		var packetLossTrigger qlog.PacketLossReason
		if !p.SendTime.After(lostSendTime) {
			packetLost = true
			packetLossTrigger = qlog.PacketLossTimeThreshold
			if !p.isPathProbePacket && p.IsAckEliciting() && h.logger.Debug() {
				h.logger.Debugf("	lost packet %d (time threshold)", pn)
			}
		} else if usePacketThreshold && distance >= packetThreshold {
			packetLost = true
			packetLossTrigger = qlog.PacketLossReorderingThreshold
			if !p.isPathProbePacket && p.IsAckEliciting() && h.logger.Debug() {
				h.logger.Debugf("	lost packet %d (reordering threshold)", pn)
			}
		} else if pnSpace.lossTime.IsZero() {
			// Note: This conditional is only entered once per call
			lossTime := p.SendTime.Add(lossDelay)
			if h.logger.Debug() {
				h.logger.Debugf("\tsetting loss timer for packet %d (%s) to %s (in %s)", pn, encLevel, lossDelay, lossTime)
			}
			pnSpace.lossTime = lossTime
		}
		if packetLost {
			if !p.isPathProbePacket && h.qlogger != nil {
				// Every lost packet is traced, including packets which were not
				// ack-eliciting: an ACK-only packet is lost just like any other,
				// but its loss causes no retransmission and no congestion event,
				// so it is marked in the event to keep the two populations
				// apart when the trace is analysed.
				h.qlogger.RecordEvent(qlog.PacketLost{
					Header: qlog.PacketHeader{
						PacketType:   qlog.EncryptionLevelToPacketType(p.EncryptionLevel),
						PacketNumber: pn,
					},
					IsMTUProbePacket: p.IsPathMTUProbePacket,
					Trigger:          packetLossTrigger,
					AckEliciting:     p.IsAckEliciting(),
				})
			}
			if p.Outstanding() && space == protocol.PacketNumberSpaceAppData {
				h.lostPackets.Add(pn, p.SendTime, p.Length, p.congestionControlBypassed, packetLossTrigger)
			}
			h.hist.DeclareLost(pn)
			if p.isPathProbePacket {
				continue
			}
			if p.IsAckEliciting() {
				// the bytes in flight need to be reduced no matter if the frames in this packet will be retransmitted
				h.removeFromBytesInFlight(p)
				h.queueFramesForRetransmission(p)
				if !p.IsPathMTUProbePacket {
					h.connStats.PacketsLost.Add(1)
					h.connStats.BytesLost.Add(int64(p.Length))
					if !p.congestionControlBypassed {
						if cc == nil {
							h.congestion.OnCongestionEvent(pn)
						} else if cc.reports(pn, p) {
							cc.OnCongestionEvent(congestionExt.PacketNumber(pn), congestionExt.ByteCount(p.Length), congestionExt.ByteCount(priorInFlight))
							h.lostPacketsInfo = append(h.lostPacketsInfo, congestionExt.LostPacketInfo{
								PacketNumber: congestionExt.PacketNumber(pn),
								BytesLost:    congestionExt.ByteCount(p.Length),
							})
						}
					}
				}
			}
			// ECN validation fails if all ECN-marked packets are lost, including ACK-only packets.
			if p.EncryptionLevel == protocol.Encryption1RTT && h.ecnTracker != nil && !p.congestionControlBypassed {
				h.ecnTracker.LostPacket(pn)
			}
		}
	}
	if h.handshakeConfirmed && h.handshakePNs != nil {
		firstPN := h.hist.FirstPacketNumber()
		highestPN := h.handshakePNs.Highest()
		if firstPN == protocol.InvalidPacketNumber || highestPN == protocol.InvalidPacketNumber || firstPN > highestPN {
			h.handshakePNs = nil
		}
	}
}

func (h *sentPacketHandler) OnLossDetectionTimeout(now monotime.Time) error {
	defer h.setLossDetectionTimer(now)

	if h.handshakeConfirmed {
		h.detectLostPathProbes(now)
	}

	earliestLossTime, encLevel := h.getLossTimeAndSpace()
	if !earliestLossTime.IsZero() {
		if h.logger.Debug() {
			h.logger.Debugf("Loss detection alarm fired in loss timer mode. Loss time: %s", earliestLossTime)
		}
		if h.qlogger != nil {
			h.qlogger.RecordEvent(qlog.TimerUpdated{
				Type:      qlog.TimerEventTypeExpired,
				TimerType: qlog.TimerTypeACK,
				EncLevel:  encLevel,
			})
		}
		// Early retransmit or time loss detection
		cc := h.getInjectedCongestionControl()
		priorInFlight := h.bytesInFlight
		h.lostPacketsInfo = h.lostPacketsInfo[:0]
		h.detectLostPackets(now, encLevel, cc)
		if cc != nil && cc.extended != nil && len(h.lostPacketsInfo) != 0 {
			cc.extended.OnCongestionEventEx(congestionExt.ByteCount(priorInFlight), now, nil, h.lostPacketsInfo)
			h.notifyLeastUnacked(cc)
		}
		h.connStats.CongestionWindow.Store(uint64(h.congestionWindow(cc)))
		return nil
	}

	// PTO
	// When all outstanding are acknowledged, the alarm is canceled in setLossDetectionTimer.
	// However, there's no way to reset the timer in the connection.
	// When OnLossDetectionTimeout is called, we therefore need to make sure that there are
	// actually packets outstanding.
	if h.bytesInFlight == 0 && !h.peerCompletedAddressValidation {
		h.ptoCount++
		h.numProbesToSend++
		if h.initialPackets != nil {
			h.ptoMode = SendPTOInitial
		} else if h.handshakePackets != nil {
			h.ptoMode = SendPTOHandshake
		} else {
			return errors.New("sentPacketHandler BUG: PTO fired, but bytes_in_flight is 0 and Initial and Handshake already dropped")
		}
		return nil
	}

	ptoTime, encLevel := h.getPTOTimeAndSpace(now)
	if ptoTime.IsZero() {
		return nil
	}
	ps := h.getPacketNumberSpace(encLevel.PacketNumberSpace())
	if ps.numOutstanding == 0 && (encLevel != protocol.Encryption1RTT || !h.hist.HasOutstandingPathProbes()) && !h.peerCompletedAddressValidation {
		return nil
	}
	h.ptoCount++
	if h.logger.Debug() {
		h.logger.Debugf("Loss detection alarm for %s fired in PTO mode. PTO count: %d", encLevel, h.ptoCount)
	}
	if h.qlogger != nil {
		// A packet which is lost while it is the last one outstanding is never
		// declared lost: time threshold detection needs a larger packet number
		// to be acknowledged first. The PTO probe is the sender's only reaction,
		// so the packets which were outstanding here are recorded to make those
		// otherwise invisible losses attributable.
		h.qlogger.RecordEvent(qlog.TimerUpdated{
			Type:               qlog.TimerEventTypeExpired,
			TimerType:          qlog.TimerTypePTO,
			EncLevel:           encLevel,
			OutstandingPackets: h.hist.OutstandingPackets(encLevel.PacketNumberSpace()),
		})
		h.qlogger.RecordEvent(qlog.PTOCountUpdated{PTOCount: h.ptoCount})
	}
	h.numProbesToSend += 2
	//nolint:exhaustive // We never arm a PTO timer for 0-RTT packets.
	switch encLevel {
	case protocol.EncryptionInitial:
		h.ptoMode = SendPTOInitial
	case protocol.EncryptionHandshake:
		h.ptoMode = SendPTOHandshake
	case protocol.Encryption1RTT:
		// skip a packet number in order to elicit an immediate ACK
		pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		h.hist.SkippedPacket(pn)
		h.ptoMode = SendPTOAppData
	default:
		return fmt.Errorf("PTO timer in unexpected encryption level: %s", encLevel)
	}
	return nil
}

func (h *sentPacketHandler) GetLossDetectionTimeout() monotime.Time {
	return h.alarm.Time
}

func (h *sentPacketHandler) ECNMode(isShortHeaderPacket bool) protocol.ECN {
	if !h.enableECN {
		return protocol.ECNUnsupported
	}
	// Before handshake confirmation, 1-RTT packets might be coalesced with long header packets.
	if !isShortHeaderPacket || !h.handshakeConfirmed {
		return protocol.ECNNon
	}
	return h.ecnTracker.Mode()
}

// packetNumberSizingUnit is the packet size the congestion window is expressed
// in when deriving the packet number length. The imitated client coalesces a
// packet into a datagram and then caps the next packet to the room that is
// left, so a nearly full datagram makes the window look like a large number of
// packets and lengthens the packet number for exactly one packet. Too little
// room for a header and it keeps the full size instead.
func (h *sentPacketHandler) packetNumberSizingUnit() protocol.ByteCount {
	if h.lastDatagramPadding >= minDatagramRoomForSizing {
		return h.lastDatagramPadding
	}
	return h.maxDatagramSize
}

func (h *sentPacketHandler) PeekPacketNumber(space protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen) {
	pnSpace := h.getPacketNumberSpace(space)
	pn := h.pns.Peek(space == protocol.PacketNumberSpaceAppData)
	// See section 17.1 of RFC 9000.
	if h.shortPacketNumbers {
		var cwndPackets protocol.PacketNumber
		if size := h.packetNumberSizingUnit(); size > 0 {
			cwndPackets = protocol.PacketNumber(h.congestionWindow(h.getInjectedCongestionControl()) / size)
		}
		return pn, protocol.PacketNumberLengthForHeaderChrome(pn, pnSpace.largestAcked, cwndPackets)
	}
	return pn, protocol.PacketNumberLengthForHeader(pn, pnSpace.largestAcked)
}

func (h *sentPacketHandler) PopPacketNumber(space protocol.PacketNumberSpace) protocol.PacketNumber {
	skipped, pn := h.pns.Pop(space == protocol.PacketNumberSpaceAppData)
	if skipped {
		skippedPN := pn - 1
		h.hist.SkippedPacket(skippedPN)
		if h.logger.Debug() {
			h.logger.Debugf("Skipping packet number %d", skippedPN)
		}
	}
	return pn
}

func (h *sentPacketHandler) SendMode(now monotime.Time) SendMode {
	numTrackedPackets := h.hist.Len()

	if h.isAmplificationLimited() {
		h.logger.Debugf("Amplification window limited. Received %d bytes, already sent out %d bytes", h.bytesReceived, h.bytesSent)
		return SendNone
	}
	// Don't send any packets if we're keeping track of the maximum number of packets.
	// Note that since MaxOutstandingSentPackets is smaller than MaxTrackedSentPackets,
	// we will stop sending out new data when reaching MaxOutstandingSentPackets,
	// but still allow sending of retransmissions and ACKs.
	if numTrackedPackets >= protocol.MaxTrackedSentPackets {
		if h.logger.Debug() {
			h.logger.Debugf("Limited by the number of tracked packets: tracking %d packets, maximum %d", numTrackedPackets, protocol.MaxTrackedSentPackets)
		}
		return SendNone
	}
	if h.numProbesToSend > 0 {
		return h.ptoMode
	}
	// Only send ACKs if we're congestion limited.
	cc := h.getInjectedCongestionControl()
	var canSend bool
	if cc != nil {
		canSend = cc.CanSend(congestionExt.ByteCount(h.bytesInFlight))
	} else {
		canSend = h.congestion.CanSend(h.bytesInFlight)
	}
	if !canSend {
		if h.logger.Debug() {
			h.logger.Debugf("Congestion limited: bytes in flight %d, window %d", h.bytesInFlight, h.congestionWindow(cc))
		}
		return SendAck
	}
	if numTrackedPackets >= protocol.MaxOutstandingSentPackets {
		if h.logger.Debug() {
			h.logger.Debugf("Max outstanding limited: tracking %d packets, maximum: %d", numTrackedPackets, protocol.MaxOutstandingSentPackets)
		}
		return SendAck
	}
	var hasPacingBudget bool
	if cc != nil {
		hasPacingBudget = cc.HasPacingBudget(now)
	} else {
		hasPacingBudget = h.congestion.HasPacingBudget(now)
	}
	if !hasPacingBudget {
		return SendPacingLimited
	}
	return SendAny
}

func (h *sentPacketHandler) TimeUntilSend() monotime.Time {
	if cc := h.getInjectedCongestionControl(); cc != nil {
		return cc.TimeUntilSend(congestionExt.ByteCount(h.bytesInFlight))
	}
	return h.congestion.TimeUntilSend()
}

func (h *sentPacketHandler) SetMaxDatagramSize(s protocol.ByteCount) {
	h.maxDatagramSize = s
	h.congestion.SetMaxDatagramSize(s)
	h.injectedCongestionMutex.Lock()
	cc := h.injectedCongestion
	if s > h.largestMaxDatagramSize {
		h.largestMaxDatagramSize = s
		if cc != nil {
			cc.SetMaxDatagramSize(congestionExt.ByteCount(s))
		}
	}
	h.injectedCongestionMutex.Unlock()
	h.connStats.CongestionWindow.Store(uint64(h.congestionWindow(cc)))
}

func (h *sentPacketHandler) SetLastDatagramPadding(n protocol.ByteCount) {
	h.lastDatagramPadding = n
}

func (h *sentPacketHandler) isAmplificationLimited() bool {
	if h.peerAddressValidated {
		return false
	}
	return h.bytesSent >= amplificationFactor*h.bytesReceived
}

func (h *sentPacketHandler) QueueProbePacket(space protocol.PacketNumberSpace, now monotime.Time) bool {
	pn, p := h.hist.FirstOutstanding(space)
	if p == nil {
		return false
	}
	// TODO: don't declare the packet lost here.
	// Keep track of acknowledged frames instead.
	// Call DeclareLost before queueFramesForRetransmission, which clears the packet's frames.
	h.hist.DeclareLost(pn)
	h.removeFromBytesInFlight(p)
	h.queueFramesForRetransmission(p)
	if p.EncryptionLevel == protocol.Encryption1RTT && h.ecnTracker != nil && !p.congestionControlBypassed {
		h.ecnTracker.LostPacket(pn)
		if !p.isPathProbePacket {
			retireTime := max(p.SendTime, now)
			h.probedControlledECNPackets.Add(pn, retireTime, p.Length, false, "")
		}
	}
	return true
}

func (h *sentPacketHandler) queueFramesForRetransmission(p *packet) {
	if len(p.Frames) == 0 && len(p.StreamFrames) == 0 {
		panic("no frames")
	}
	for _, f := range p.Frames {
		if f.Handler != nil {
			f.Handler.OnLost(f.Frame)
		}
	}
	for _, f := range p.StreamFrames {
		if f.Handler != nil {
			f.Handler.OnLost(f.Frame)
		}
	}
	p.StreamFrames = nil
	p.Frames = nil
}

func (h *sentPacketHandler) ResetForRetry(now monotime.Time) {
	h.bytesInFlight = 0
	var firstPacketSendTime monotime.Time
	// Only Initial and 0-RTT packets can have been sent before a Retry.
	for _, p := range h.hist.Packets() {
		if p.EncryptionLevel == protocol.EncryptionInitial && firstPacketSendTime.IsZero() {
			firstPacketSendTime = p.SendTime
		}
		if p.IsAckEliciting() {
			h.queueFramesForRetransmission(p)
		}
	}

	// Only use the Retry to estimate the RTT if we didn't send any retransmission for the Initial.
	// Otherwise, we don't know which Initial the Retry was sent in response to.
	if h.ptoCount == 0 {
		// Don't set the RTT to a value lower than 5ms here.
		h.rttStats.UpdateRTT(max(minRTTAfterRetry, now.Sub(firstPacketSendTime)), 0)
		if h.logger.Debug() {
			h.logger.Debugf("\tupdated RTT: %s (σ: %s)", h.rttStats.SmoothedRTT(), h.rttStats.MeanDeviation())
		}
		if h.qlogger != nil {
			h.qlogMetricsUpdated()
		}
	}
	h.hist = *newSentPacketHistory()
	h.handshakePNs.Initial = h.handshakePNs.Initial[:0]
	h.handshakePNs.Handshake = h.handshakePNs.Handshake[:0]
	h.initialPackets = newPacketNumberSpace()
	h.appDataPackets = newPacketNumberSpace()
	h.pendingControlledECNPN = protocol.InvalidPacketNumber
	h.probedControlledECNPackets.Reset()
	oldAlarm := h.alarm
	h.alarm = alarmTimer{}
	if h.qlogger != nil {
		h.qlogger.RecordEvent(qlog.PTOCountUpdated{PTOCount: 0})
		if !oldAlarm.Time.IsZero() {
			// Discarding a packet number space cancels the timer of that
			// space: the alarm it replaces says which one it was.
			h.qlogger.RecordEvent(qlog.TimerUpdated{
				Type:      qlog.TimerEventTypeCancelled,
				TimerType: oldAlarm.TimerType,
				EncLevel:  oldAlarm.EncryptionLevel,
			})
		}
	}
	h.ptoCount = 0
}

func (h *sentPacketHandler) MigratedPath(now monotime.Time, initialMaxDatagramSize protocol.ByteCount) {
	// Packets sent on the old path are expected to have arrived within 3 PTOs of the old path.
	oldPathDrainTime := now.Add(3 * h.rttStats.PTO(true))
	h.rttStats.ResetForPathMigration()
	h.lastMetrics = qlog.MetricsUpdated{}
	h.packetThresholdDisabled = false
	h.timeThresholdEighths = defaultTimeThresholdEighths
	h.minPNToRelaxReordering = protocol.InvalidPacketNumber
	h.pendingControlledECNPN = protocol.InvalidPacketNumber
	h.lostPackets.Reset()
	h.probedControlledECNPackets.Reset()
	cc := h.getInjectedCongestionControl()
	for pn, p := range h.hist.Packets() {
		if p.EncryptionLevel.PacketNumberSpace() != protocol.PacketNumberSpaceAppData {
			continue
		}
		h.hist.DeclareLost(pn)
		if !p.isPathProbePacket {
			h.removeFromBytesInFlight(p)
			h.neuterPacket(cc, pn, p)
			if p.IsAckEliciting() {
				h.queueFramesForRetransmission(p)
			}
		}
	}
	for pn := range h.hist.PathProbes() {
		h.hist.RemovePathProbe(pn)
	}
	h.congestion = congestion.NewRenoSender(h.rttStats, initialMaxDatagramSize, h.qlogger)
	h.maxDatagramSize = initialMaxDatagramSize
	h.connStats.CongestionWindow.Store(uint64(h.congestionWindow(cc)))
	if h.ecnTracker != nil {
		h.ecnTracker.MigratedPath(oldPathDrainTime)
	}
	h.qlogRecoveryParametersSet(true)
	h.setLossDetectionTimer(now)
}

func (h *sentPacketHandler) SetCongestionControl(cc congestionExt.CongestionControl) {
	cc.SetRTTStatsProvider(h.rttStats)
	installed := &injectedCongestionControl{CongestionControl: cc}
	if ccEx, isEx := cc.(congestionExt.CongestionControlEx); isEx {
		installed.extended = ccEx
	}
	h.injectedCongestionMutex.Lock()
	installed.firstPacketNumber = h.largestSentPacketNumber + 1
	cc.SetMaxDatagramSize(congestionExt.ByteCount(h.largestMaxDatagramSize))
	h.injectedCongestion = installed
	h.injectedCongestionMutex.Unlock()
}

// Chromium runs QuicConnection::CheckIfApplicationLimited after every flush, including the
// flushes that only carry acknowledgements and control frames, and reports application-limited
// when no packet is buffered in the writer and no stream is willing to write. Streams blocked by
// flow control are not willing to write, and the stream send buffers there hold everything the
// application queued. SendStream.Write hands the framer one call's worth of data at a time, so
// a sender that keeps up with the pacer also runs out of stream data between its Write calls;
// the report is therefore only made once the connection has stayed application-limited for
// longer than the burst the pacer allows.
func (h *sentPacketHandler) UpdateAppLimited(now monotime.Time, hasPendingData bool) {
	if hasPendingData || h.SendMode(now) != SendAny {
		h.appLimitedSince = 0
	} else if h.appLimitedSince.IsZero() {
		h.appLimitedSince = now
	}
}

// CanSendUncongestedDatagram applies transport and resource limits, independently
// of the congestion controller. Reserve packet-history capacity for control and
// recovery traffic, including when a DATAGRAM-only peer stops acknowledging.
func (h *sentPacketHandler) CanSendUncongestedDatagram() bool {
	return h.handshakeConfirmed && !h.isAmplificationLimited() &&
		h.numProbesToSend == 0 && h.hist.Len() < protocol.MaxOutstandingSentPackets-64
}
