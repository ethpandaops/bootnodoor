package bootnode

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/ethpandaops/bootnodoor/db"
	"github.com/ethpandaops/bootnodoor/nodes"
)

const (
	recordRelayed   = "relayed"
	recordRequested = "requested"
	recordOther     = "other"
)

var (
	wrongChainEvictions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "bootnodoor_wrong_chain_evictions_total",
		Help: "Table entries evicted and marked bad on a wrong-chain record. Source relayed is a discv5 lookup record from a NODES response, not fetched from the node itself; requested is a discv4 lookup record fetched from the node with ENRRequest; other is every other path, including one that reuses a record first learned by relay.",
	}, []string{"layer", "source"})
	lookupRejections = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "bootnodoor_lookup_rejections_total",
		Help: "Lookup records rejected on their metadata, before contact with the node. Source is relayed or requested, as for bootnodoor_wrong_chain_evictions_total.",
	}, []string{"layer", "source", "reason"})
)

// lookupRecordSource tells a discv5 lookup record, which came in another node's NODES response,
// from a discv4 lookup record, which the lookup fetched from the node itself.
func lookupRecordSource(n *nodes.Node) string {
	if n.HasV5() {
		return recordRelayed
	}
	return recordRequested
}

func (s *Service) rejectLookup(n *nodes.Node, layer db.NodeLayer, reason string) {
	lookupRejections.WithLabelValues(string(layer), lookupRecordSource(n), reason).Inc()
	s.markBadNode(n, layer, reason)
}
