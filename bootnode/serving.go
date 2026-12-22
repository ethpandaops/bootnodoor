package bootnode

import (
	"sync/atomic"

	"github.com/ethpandaops/bootnodoor/nodes"
)

// withhold is why a table node is left out of a FINDNODE response.
type withhold int

const (
	// withholdNone means the node may be returned to the requester.
	withholdNone withhold = iota
	// withholdProtocol means the node does not speak the requested protocol.
	withholdProtocol
	// withholdNoAddress means the node's record carries no IP address.
	withholdNoAddress
	// withholdNonRoutable means the requester is on the public internet and the
	// node advertises no address reachable from there (the LAN filter).
	withholdNonRoutable
	// withholdDuplicate means the node was already selected for this response,
	// which happens when it sits in both the EL and the CL table.
	withholdDuplicate

	withholdReasons
)

// servable decides whether a table node may be returned to a requester, and if
// not, why. It is the single rule behind both the FINDNODE responses and the
// servable counts in PoolStats, so the two cannot drift apart.
func servable(n *nodes.Node, requesterIsLAN, needsV5 bool) withhold {
	// Check protocol support
	if needsV5 && !n.HasV5() {
		return withholdProtocol
	}

	if !needsV5 && !n.HasV4() {
		return withholdProtocol
	}

	// Apply LAN-aware filtering. A record can carry an address per family
	// and clients dial the most global one, so a node is only withheld
	// from a WAN requester when neither address is routable.
	record := n.Record()
	if record.IP() == nil && record.IP6() == nil {
		return withholdNoAddress
	}

	// WAN requesters only get WAN nodes
	if !requesterIsLAN && !record.HasWANAddress() {
		return withholdNonRoutable
	}

	return withholdNone
}

// serveCounters counts how one protocol's FINDNODE requests were answered.
type serveCounters struct {
	requests       atomic.Uint64
	fromEL         atomic.Uint64
	fromCL         atomic.Uint64
	refusedLayer   atomic.Uint64
	answered       atomic.Uint64
	emptyNoMatch   atomic.Uint64
	emptyWithheld  atomic.Uint64
	candidates     atomic.Uint64
	nodesReturned  atomic.Uint64
	nodesTruncated atomic.Uint64
	withheld       [withholdReasons]atomic.Uint64
}

// countFiltered records the outcome of filtering one request's candidates.
func (c *serveCounters) countFiltered(candidates int, withheld *[withholdReasons]int) {
	c.candidates.Add(uint64(candidates))

	for reason := withholdProtocol; reason < withholdReasons; reason++ {
		if withheld[reason] > 0 {
			c.withheld[reason].Add(uint64(withheld[reason]))
		}
	}
}

// countResponse records one answered request: candidates is how many nodes the
// tables offered, selected how many survived filtering, and limit the most the
// protocol sends in one response (0 for no limit).
func (c *serveCounters) countResponse(candidates, selected, limit int) {
	returned := selected
	if limit > 0 && returned > limit {
		returned = limit
		c.nodesTruncated.Add(uint64(selected - limit))
	}

	switch {
	case returned > 0:
		c.answered.Add(1)
		c.nodesReturned.Add(uint64(returned))
	case candidates > 0:
		c.emptyWithheld.Add(1)
	default:
		c.emptyNoMatch.Add(1)
	}
}

// ServeStats reports how FINDNODE requests on one protocol were answered since
// the service was created.
//
// Requests = Answered + EmptyNoMatch + EmptyWithheld + RefusedLayer, and
// Candidates = NodesReturned + NodesTruncated + the four Withheld counts.
type ServeStats struct {
	// Requests counts FINDNODE requests answered from the routing tables. For
	// discv5 that excludes distance-0 requests (a peer fetching our own record);
	// for discv4 it excludes requests refused for lack of an endpoint proof.
	Requests uint64
	// FromEL and FromCL count the requests that drew on each table. A request
	// from a peer of unknown layer draws on both.
	FromEL uint64
	FromCL uint64
	// RefusedLayer counts requests answered empty because the requester's record
	// names a layer but passes neither layer's fork filter (discv5 only).
	RefusedLayer uint64
	// Answered counts requests answered with at least one node.
	Answered uint64
	// EmptyNoMatch counts empty responses where the tables held no live node at
	// the requested distances, which is normal for narrow distance queries.
	EmptyNoMatch uint64
	// EmptyWithheld counts empty responses where the tables did offer nodes but
	// every one of them was withheld. Sustained growth means peers are being
	// turned away although the tables are populated.
	EmptyWithheld uint64
	// Candidates counts nodes the tables offered across all requests.
	Candidates uint64
	// NodesReturned counts node records put into responses.
	NodesReturned uint64
	// NodesTruncated counts nodes dropped by the per-response limit.
	NodesTruncated uint64
	// WithheldProtocol counts candidates not known to speak the protocol.
	WithheldProtocol uint64
	// WithheldNoAddress counts candidates whose record has no IP address.
	WithheldNoAddress uint64
	// WithheldNonRoutable counts candidates withheld from a public requester
	// because they advertise no publicly routable address.
	WithheldNonRoutable uint64
	// WithheldDuplicate counts candidates offered by both tables for one request.
	WithheldDuplicate uint64
}

func (c *serveCounters) snapshot() ServeStats {
	return ServeStats{
		Requests:            c.requests.Load(),
		FromEL:              c.fromEL.Load(),
		FromCL:              c.fromCL.Load(),
		RefusedLayer:        c.refusedLayer.Load(),
		Answered:            c.answered.Load(),
		EmptyNoMatch:        c.emptyNoMatch.Load(),
		EmptyWithheld:       c.emptyWithheld.Load(),
		Candidates:          c.candidates.Load(),
		NodesReturned:       c.nodesReturned.Load(),
		NodesTruncated:      c.nodesTruncated.Load(),
		WithheldProtocol:    c.withheld[withholdProtocol].Load(),
		WithheldNoAddress:   c.withheld[withholdNoAddress].Load(),
		WithheldNonRoutable: c.withheld[withholdNonRoutable].Load(),
		WithheldDuplicate:   c.withheld[withholdDuplicate].Load(),
	}
}

// livenessCounters counts one layer's liveness-check pings.
type livenessCounters struct {
	pinged   atomic.Uint64
	answered atomic.Uint64
}

// LivenessStats reports one layer's liveness checks: how many pool nodes were
// pinged and how many answered, over either protocol.
type LivenessStats struct {
	Pinged   uint64
	Answered uint64
}

func (c *livenessCounters) count(results map[[32]byte]bool) {
	answered := 0

	for _, ok := range results {
		if ok {
			answered++
		}
	}

	c.pinged.Add(uint64(len(results)))
	c.answered.Add(uint64(answered))
}

func (c *livenessCounters) snapshot() LivenessStats {
	return LivenessStats{Pinged: c.pinged.Load(), Answered: c.answered.Load()}
}
