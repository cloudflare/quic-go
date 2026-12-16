package congestion

import (
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// A SendAlgorithm performs congestion control
type SendAlgorithm interface {
	TimeUntilSend() monotime.Time
	HasPacingBudget(now monotime.Time) bool
	OnPacketSent(sentTime monotime.Time, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool)
	CanSend(bytesInFlight protocol.ByteCount) bool
	GetCongestionWindow() protocol.ByteCount
	MaybeExitSlowStart()
	OnPacketAcked(number protocol.PacketNumber, priorInFlight protocol.ByteCount)
	OnCongestionEvent(number protocol.PacketNumber)
	OnSpuriousLoss(number protocol.PacketNumber)
	SetMaxDatagramSize(protocol.ByteCount)
}

// PacketEventSendAlgorithm is an optional interface implemented by congestion
// controllers (such as BBRv3) that require per-packet byte counts, receive
// timestamps, and distinction between packet loss and ECN CE marks.
type PacketEventSendAlgorithm interface {
	SendAlgorithm
	OnPacketSentWithInFlight(sentTime monotime.Time, bytesInFlight protocol.ByteCount, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool)
	OnPacketAckedWithBytes(number protocol.PacketNumber, ackedBytes protocol.ByteCount, priorInFlight protocol.ByteCount, eventTime monotime.Time)
	OnPacketLost(number protocol.PacketNumber, lostBytes protocol.ByteCount, eventTime monotime.Time)
	OnSpuriousLossAt(number protocol.PacketNumber, eventTime monotime.Time)
}
