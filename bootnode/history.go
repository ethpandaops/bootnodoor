package bootnode

import (
	"sync"
	"time"
)

const (
	// HistoryInterval is how often the service samples its counters.
	HistoryInterval = 10 * time.Second

	// historyPoints is the number of samples kept: 30 minutes plus the one
	// sample needed to turn the oldest interval into a delta.
	historyPoints = 181
)

// HistoryPoint is one sample of the counters the web UI charts. Counter fields
// are cumulative since the service was created; a chart shows the difference
// between neighbouring points.
type HistoryPoint struct {
	Time time.Time

	// Counters.
	PacketsReceived uint64
	PacketsSent     uint64
	RequestsV5      uint64 // ServeStats.Requests, discv5
	RequestsV4      uint64 // ServeStats.Requests, discv4
	NodesReturned   uint64 // ServeStats.NodesReturned, both protocols
	EmptyWithheld   uint64 // ServeStats.EmptyWithheld, both protocols
	Handshakes      uint64 // Inbound discv5 handshakes

	// Gauges.
	ELNodes  int // Active EL pool size
	CLNodes  int // Active CL pool size
	Sessions int // Cached discv5 sessions
}

// history is a fixed-size ring of samples.
type history struct {
	mu     sync.Mutex
	points [historyPoints]HistoryPoint
	next   int
	count  int
}

func (h *history) add(p HistoryPoint) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.points[h.next] = p
	h.next = (h.next + 1) % historyPoints

	if h.count < historyPoints {
		h.count++
	}
}

// snapshot returns the samples, oldest first.
func (h *history) snapshot() []HistoryPoint {
	h.mu.Lock()
	defer h.mu.Unlock()

	out := make([]HistoryPoint, 0, h.count)
	start := (h.next - h.count + historyPoints) % historyPoints

	for i := range h.count {
		out = append(out, h.points[(start+i)%historyPoints])
	}

	return out
}

// History returns the counter samples taken every HistoryInterval while the
// service runs, oldest first, covering at most the last 30 minutes.
func (s *Service) History() []HistoryPoint {
	return s.history.snapshot()
}

// historyPoint samples the charted counters.
func (s *Service) historyPoint(now time.Time) HistoryPoint {
	stats := s.GetStats()

	p := HistoryPoint{
		Time:            now,
		PacketsReceived: stats.Packets.PacketsReceived,
		PacketsSent:     stats.Packets.PacketsSent,
		RequestsV5:      stats.ServeV5.Requests,
		RequestsV4:      stats.ServeV4.Requests,
		NodesReturned:   stats.ServeV5.NodesReturned + stats.ServeV4.NodesReturned,
		EmptyWithheld:   stats.ServeV5.EmptyWithheld + stats.ServeV4.EmptyWithheld,
		Handshakes:      stats.Handshakes.InboundNew + stats.Handshakes.InboundReturning,
		Sessions:        stats.Sessions.Total,
	}

	if s.elTable != nil {
		p.ELNodes = s.elTable.ActiveSize()
	}

	if s.clTable != nil {
		p.CLNodes = s.clTable.ActiveSize()
	}

	return p
}

// historyLoop samples the counters until the service stops.
func (s *Service) historyLoop() {
	ticker := time.NewTicker(HistoryInterval)
	defer ticker.Stop()

	s.history.add(s.historyPoint(time.Now()))

	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			s.history.add(s.historyPoint(now))
		}
	}
}
