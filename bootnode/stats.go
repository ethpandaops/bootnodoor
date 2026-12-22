package bootnode

import (
	"time"

	v4protocol "github.com/ethpandaops/bootnodoor/discv4/protocol"
	v5protocol "github.com/ethpandaops/bootnodoor/discv5/protocol"
	"github.com/ethpandaops/bootnodoor/discv5/session"
	"github.com/ethpandaops/bootnodoor/services"
	"github.com/ethpandaops/bootnodoor/transport"
)

// Stats aggregates the live counters the web UI renders. Everything here is
// summed across both layers (EL and CL lookup services) and across all
// discovery identities, of which there are two when separate EL and CL keys
// are configured.
type Stats struct {
	Lookups  services.LookupStats
	Ping     services.PingStats
	Discv5   Discv5Stats
	Discv4   v4protocol.HandlerStats
	HasV4    bool
	Sessions session.Stats
	Packets  transport.MetricsSnapshot

	// LookupsEL and LookupsCL are the per-layer parts of Lookups.
	LookupsEL services.LookupStats
	LookupsCL services.LookupStats

	// LivenessEL and LivenessCL split the liveness-check pings by layer; Ping
	// holds the same pings split by protocol.
	LivenessEL LivenessStats
	LivenessCL LivenessStats

	// ServeV5 and ServeV4 report how FINDNODE requests were answered.
	ServeV5 ServeStats
	ServeV4 ServeStats

	// Handshakes is summed over the discv5 identities.
	Handshakes v5protocol.HandshakeStats

	// SessionLimit is the combined session cache capacity of all discv5
	// identities (0 when discv5 is disabled).
	SessionLimit int

	// IPDiscovery is nil when IP discovery is disabled.
	IPDiscovery *services.IPDiscoveryStats
}

// Discv5Stats is the deliberate subset of protocol.HandlerStats the web UI renders, summed per identity.
type Discv5Stats struct {
	InvalidPackets     int
	FindNodeReceived   int
	PendingHandshakes  int
	PendingChallenges  int
	RejectedHandshakes int
	RejectedChallenges int
	EvictedHandshakes  int
	EvictedChallenges  int
	RequestsSent       int
	RequestsAnswered   int
	RequestsTimedOut   int
	RequestsPending    int
}

// GetStats returns a snapshot of the service's discovery counters.
func (s *Service) GetStats() Stats {
	var out Stats

	if s.elLookupService != nil {
		out.LookupsEL = s.elLookupService.GetStats()
	}
	if s.clLookupService != nil {
		out.LookupsCL = s.clLookupService.GetStats()
	}
	for _, l := range []services.LookupStats{out.LookupsEL, out.LookupsCL} {
		out.Lookups.LookupsStarted += l.LookupsStarted
		out.Lookups.LookupsCompleted += l.LookupsCompleted
		out.Lookups.LookupsFailed += l.LookupsFailed
		out.Lookups.LookupsTimedOut += l.LookupsTimedOut
		out.Lookups.NodesDiscovered += l.NodesDiscovered
		out.Lookups.NodesAccepted += l.NodesAccepted
		out.Lookups.RejectedFilter += l.RejectedFilter
		out.Lookups.RejectedLayer += l.RejectedLayer
		out.Lookups.RejectedPool += l.RejectedPool
		out.Lookups.LookupsV5 += l.LookupsV5
		out.Lookups.LookupsV4 += l.LookupsV4
	}

	out.LivenessEL = s.livenessEL.snapshot()
	out.LivenessCL = s.livenessCL.snapshot()
	out.ServeV5 = s.serveV5.snapshot()
	out.ServeV4 = s.serveV4.snapshot()

	if s.ipDiscovery != nil {
		ipStats := s.ipDiscovery.GetStats()
		out.IPDiscovery = &ipStats
	}

	var totalRTT time.Duration
	rttSamples := 0
	seenTransports := make(map[*transport.UDPTransport]bool)

	for _, id := range s.identities {
		if id.pingService != nil {
			p := id.pingService.GetStats()
			out.Ping.PingsSent += p.PingsSent
			out.Ping.PongsReceived += p.PongsReceived
			out.Ping.PingTimeouts += p.PingTimeouts
			out.Ping.PingsV5 += p.PingsV5
			out.Ping.PingsV4 += p.PingsV4
			out.Ping.PongsV5 += p.PongsV5
			out.Ping.PongsV4 += p.PongsV4
			// Weight by the sample count behind each average: EL and CL rarely
			// answer the same number of pings, and averaging the averages would
			// let the quieter identity move the aggregate as much as the busier one.
			if p.AverageRTT > 0 && p.PongsReceived > 0 {
				totalRTT += p.AverageRTT * time.Duration(p.PongsReceived)
				rttSamples += p.PongsReceived
			}
		}

		if id.discv5Service != nil {
			if h := id.discv5Service.Handler(); h != nil {
				d := h.GetStats()
				out.Discv5.InvalidPackets += d.InvalidPackets
				out.Discv5.FindNodeReceived += d.FindNodeReceived
				out.Discv5.PendingHandshakes += d.PendingHandshakes
				out.Discv5.PendingChallenges += d.PendingChallenges
				out.Discv5.RejectedHandshakes += d.RejectedHandshakes
				out.Discv5.RejectedChallenges += d.RejectedChallenges
				out.Discv5.EvictedHandshakes += d.EvictedHandshakes
				out.Discv5.EvictedChallenges += d.EvictedChallenges
				out.Discv5.RequestsSent += d.RequestStats.TotalRequests
				out.Discv5.RequestsAnswered += d.RequestStats.SuccessfulRequests
				out.Discv5.RequestsTimedOut += d.RequestStats.TimedOutRequests
				out.Discv5.RequestsPending += d.RequestStats.PendingRequests

				hs := h.HandshakeStats()
				out.Handshakes.WhoareyouSent += hs.WhoareyouSent
				out.Handshakes.InboundNew += hs.InboundNew
				out.Handshakes.InboundReturning += hs.InboundReturning
				out.Handshakes.OutboundNew += hs.OutboundNew
				out.Handshakes.OutboundReturning += hs.OutboundReturning
			}
			if c := id.discv5Service.Sessions(); c != nil {
				sess := c.GetStats()
				out.Sessions.Total += sess.Total
				out.Sessions.Active += sess.Active
				out.Sessions.Expired += sess.Expired
				out.SessionLimit += s.config.MaxSessions
			}
		}

		// Identities sharing a bind port share one socket, so its packet
		// counters must only be added once.
		if id.transport != nil && !seenTransports[id.transport] {
			seenTransports[id.transport] = true
			m := id.transport.Metrics().Snapshot()
			out.Packets.PacketsSent += m.PacketsSent
			out.Packets.PacketsReceived += m.PacketsReceived
			out.Packets.PacketsDropped += m.PacketsDropped
			out.Packets.BytesSent += m.BytesSent
			out.Packets.BytesReceived += m.BytesReceived
			out.Packets.SendErrors += m.SendErrors
			out.Packets.ReceiveErrors += m.ReceiveErrors
			out.Packets.RateLimited += m.RateLimited
			out.Packets.PacketsFellThrough += m.PacketsFellThrough
			out.Packets.PacketsUnhandled += m.PacketsUnhandled
		}
	}

	if rttSamples > 0 {
		out.Ping.AverageRTT = totalRTT / time.Duration(rttSamples)
	}
	if out.Ping.PingsSent > 0 {
		out.Ping.SuccessRate = float64(out.Ping.PongsReceived) / float64(out.Ping.PingsSent) * 100
	}

	if v4 := s.getV4Service(); v4 != nil {
		if h := v4.Handler(); h != nil {
			out.Discv4 = h.GetStats()
			out.HasV4 = true
		}
	}

	return out
}
