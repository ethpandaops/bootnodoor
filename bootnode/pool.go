package bootnode

import (
	"maps"
	"sync"
	"time"

	"github.com/ethpandaops/bootnodoor/db"
	"github.com/ethpandaops/bootnodoor/nodes"
)

// badNodeCacheTTL bounds how often the web UI can make the service query the
// bad-node table.
const badNodeCacheTTL = 15 * time.Second

// PoolStats describes one layer's active pool from the point of view of a
// FINDNODE requester. Every count below Live is a subset of the live nodes.
type PoolStats struct {
	// Active is the size of the in-memory pool.
	Active int
	// Live counts pool nodes passing the table's liveness rule (heard from
	// within MaxNodeAge, fewer than MaxFailures consecutive failed pings). Only
	// these are candidates for a FINDNODE response.
	Live int
	// RecentlySeen counts pool nodes heard from within the given window.
	RecentlySeen int

	// SpeaksV5 and SpeaksV4 count live nodes flagged for each protocol.
	SpeaksV5 int
	SpeaksV4 int

	// ServableV5 and ServableV4 count live nodes a requester on the public
	// internet can be given over each protocol; the LAN variants count what a
	// requester on a private network can be given.
	ServableV5    int
	ServableV4    int
	ServableV5LAN int
	ServableV4LAN int

	// Routable counts live nodes advertising a publicly routable address,
	// NonRoutable those advertising only private, loopback or link-local
	// addresses, and NoAddress those advertising none.
	Routable    int
	NonRoutable int
	NoAddress   int

	// IPv4Only, IPv6Only and DualStack split the live nodes by the address
	// families their record advertises.
	IPv4Only  int
	IPv6Only  int
	DualStack int
}

// PoolStats summarises the active pool of a layer. recent is the window for
// RecentlySeen. It returns the zero value when the layer is not enabled.
func (s *Service) PoolStats(layer db.NodeLayer, recent time.Duration) PoolStats {
	table := s.elTable
	if layer == db.LayerCL {
		table = s.clTable
	}

	if table == nil {
		return PoolStats{}
	}

	return poolStats(table.GetActiveNodes(), s.config.MaxNodeAge, s.config.MaxFailures, recent)
}

func poolStats(active []*nodes.Node, maxAge time.Duration, maxFailures int, recent time.Duration) PoolStats {
	stats := PoolStats{Active: len(active)}
	now := time.Now()

	for _, n := range active {
		if last := n.LastSeen(); !last.IsZero() && now.Sub(last) < recent {
			stats.RecentlySeen++
		}

		if !n.IsAlive(maxAge, maxFailures) {
			continue
		}

		stats.Live++

		if n.HasV5() {
			stats.SpeaksV5++
		}

		if n.HasV4() {
			stats.SpeaksV4++
		}

		if servable(n, false, true) == withholdNone {
			stats.ServableV5++
		}

		if servable(n, false, false) == withholdNone {
			stats.ServableV4++
		}

		if servable(n, true, true) == withholdNone {
			stats.ServableV5LAN++
		}

		if servable(n, true, false) == withholdNone {
			stats.ServableV4LAN++
		}

		record := n.Record()
		hasV4, hasV6 := record.IP() != nil, record.IP6() != nil

		switch {
		case hasV4 && hasV6:
			stats.DualStack++
		case hasV4:
			stats.IPv4Only++
		case hasV6:
			stats.IPv6Only++
		}

		switch {
		case !hasV4 && !hasV6:
			stats.NoAddress++
		case record.HasWANAddress():
			stats.Routable++
		default:
			stats.NonRoutable++
		}
	}

	return stats
}

// badNodeCache holds the last bad-node count so that page refreshes do not
// each run the aggregate query.
type badNodeCache struct {
	mu     sync.Mutex
	at     time.Time
	counts map[db.NodeLayer]map[string]int
}

// BadNodeCounts returns the number of nodes currently marked bad, per layer and
// rejection reason. A node is marked when its record fails admission and the
// mark is dropped when it is later admitted, or after
// db.BadNodeRecheckInterval. The result is cached for a few seconds.
func (s *Service) BadNodeCounts() map[db.NodeLayer]map[string]int {
	s.badNodes.mu.Lock()
	defer s.badNodes.mu.Unlock()

	if s.badNodes.counts == nil || time.Since(s.badNodes.at) > badNodeCacheTTL {
		counts, err := s.config.Database.GetBadNodeReasonCounts()
		if err != nil {
			s.config.Logger.WithError(err).Debug("failed to count bad nodes")

			counts = make(map[db.NodeLayer]map[string]int)
		}

		s.badNodes.counts = counts
		s.badNodes.at = time.Now()
	}

	out := make(map[db.NodeLayer]map[string]int, len(s.badNodes.counts))
	for layer, reasons := range s.badNodes.counts {
		out[layer] = maps.Clone(reasons)
	}

	return out
}
