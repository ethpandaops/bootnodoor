package protocol

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	dto "github.com/prometheus/client_model/go"

	"github.com/ethpandaops/bootnodoor/discv5/node"
)

var (
	whoareyouSent = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "bootnodoor_discv5_whoareyou_sent_total",
		Help: "WHOAREYOU challenges sent, including repeats and challenges that never complete.",
	}, []string{"identity"})
	handshakesCompleted = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "bootnodoor_discv5_handshakes_total",
		Help: "Authenticated discv5 handshakes. Inbound counts a verified handshake packet; outbound counts the first reply decrypted with the new keys. Peer is returning when the node already completed a handshake in the current or previous 6h window. Once a window holds the tracker limit, a node not yet in it counts as new on each handshake.",
	}, []string{"identity", "direction", "peer"})
	sessionsCached = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "bootnodoor_discv5_sessions",
		Help: "Sessions in the session cache.",
	}, []string{"identity"})
	windowDistinctPeers = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "bootnodoor_discv5_window_distinct_peers",
		Help: "Distinct node IDs that completed a handshake in the last finished 6h window, capped at the tracker limit.",
	}, []string{"identity"})
)

const (
	peerWindow      = 6 * time.Hour
	peerWindowLimit = 200_000
)

// peerWindows tells a returning peer from a new one with two rotating sets, so memory stays
// bounded by the cap however many node IDs a peer generates. Windows are fixed intervals from
// the start, so an idle gap does not stretch the previous window.
type peerWindows struct {
	mu       sync.Mutex
	current  map[node.ID]struct{}
	previous map[node.ID]struct{}
	started  time.Time
}

func newPeerWindows(now time.Time) *peerWindows {
	return &peerWindows{current: map[node.ID]struct{}{}, previous: map[node.ID]struct{}{}, started: now}
}

// observe records a handshake and reports whether the node completed one in this or the
// previous window. finished is the distinct count of the window that ended last, or -1 when
// no window ended.
func (p *peerWindows) observe(id node.ID, now time.Time) (returning bool, finished int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	finished = -1
	if ended := now.Sub(p.started) / peerWindow; ended > 0 {
		finished = len(p.current)
		p.previous = p.current
		if ended > 1 {
			finished = 0
			p.previous = map[node.ID]struct{}{}
		}
		p.current = map[node.ID]struct{}{}
		p.started = p.started.Add(ended * peerWindow)
	}
	_, inCurrent := p.current[id]
	_, inPrevious := p.previous[id]
	if !inCurrent && len(p.current) < peerWindowLimit {
		p.current[id] = struct{}{}
	}
	return inCurrent || inPrevious, finished
}

func (h *Handler) recordHandshake(id node.ID, direction string) {
	returning, finished := h.peers.observe(id, time.Now())
	peer := "new"
	if returning {
		peer = "returning"
	}
	handshakesCompleted.WithLabelValues(h.config.MetricsIdentity, direction, peer).Inc()
	if finished >= 0 {
		windowDistinctPeers.WithLabelValues(h.config.MetricsIdentity).Set(float64(finished))
	}
}

// HandshakeStats is this handler's share of the handshake metrics, read back
// from the Prometheus collectors so the web UI and /metrics cannot disagree.
//
// The collectors are keyed by Config.MetricsIdentity, so handlers sharing an
// identity label share these numbers.
type HandshakeStats struct {
	// WhoareyouSent counts WHOAREYOU challenges sent, including repeats and
	// challenges that never complete.
	WhoareyouSent uint64
	// Inbound counts handshakes a peer completed with us, split by whether the
	// peer already completed one in the current or previous 6h window.
	InboundNew       uint64
	InboundReturning uint64
	// Outbound counts handshakes we initiated that the peer answered.
	OutboundNew       uint64
	OutboundReturning uint64
}

// HandshakeStats returns the handshake counters for this handler's identity.
func (h *Handler) HandshakeStats() HandshakeStats {
	id := h.config.MetricsIdentity

	return HandshakeStats{
		WhoareyouSent:     counterValue(whoareyouSent.WithLabelValues(id)),
		InboundNew:        counterValue(handshakesCompleted.WithLabelValues(id, "inbound", "new")),
		InboundReturning:  counterValue(handshakesCompleted.WithLabelValues(id, "inbound", "returning")),
		OutboundNew:       counterValue(handshakesCompleted.WithLabelValues(id, "outbound", "new")),
		OutboundReturning: counterValue(handshakesCompleted.WithLabelValues(id, "outbound", "returning")),
	}
}

// counterValue reads a counter's current value.
func counterValue(c prometheus.Counter) uint64 {
	var m dto.Metric
	if err := c.Write(&m); err != nil || m.Counter == nil {
		return 0
	}

	return uint64(m.Counter.GetValue())
}
