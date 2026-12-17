package handlers

import (
	"encoding/hex"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ethpandaops/bootnodoor/bootnode"
	"github.com/ethpandaops/bootnodoor/bootnode/clconfig"
	"github.com/ethpandaops/bootnodoor/buildver"
	"github.com/ethpandaops/bootnodoor/db"
	v5node "github.com/ethpandaops/bootnodoor/discv5/node"
	"github.com/ethpandaops/bootnodoor/nodes"
	"github.com/ethpandaops/bootnodoor/services"
)

const (
	// maxOverviewClients is the number of client names listed per layer before
	// the rest is folded into "other".
	maxOverviewClients = 6

	recordKindENR   = "enr"
	recordKindEnode = "enode"
)

// OverviewPageData is the data behind the overview page. It is rendered once
// into the page and then refreshed as JSON (?ajax=1), so field names are part
// of the contract with overview.js.
type OverviewPageData struct {
	NetworkName string
	Version     string

	// Running is false for a service that has not been started; StartTime and
	// Uptime (seconds) are zero then. ServerTime lets the browser correct for
	// clock skew. All times are unix seconds.
	Running    bool
	StartTime  int64
	Uptime     int64
	ServerTime int64

	Config     bootnode.Info
	Identities []OverviewIdentity
	Layers     []OverviewLayer

	ServeV5 *bootnode.ServeStats // nil when discv5 is disabled
	ServeV4 *bootnode.ServeStats // nil when discv4 is disabled

	// FindNodeV5Received counts every discv5 FINDNODE, including distance-0
	// requests for our own record; FindNodeV4Refused counts discv4 FINDNODE
	// dropped because the sender had no endpoint proof.
	FindNodeV5Received int
	FindNodeV4Refused  uint64

	Rates       OverviewRates
	Traffic     OverviewTraffic
	Sessions    OverviewSessions
	Ping        services.PingStats
	AvgRTTMs    float64
	Storage     OverviewStorage
	IPDiscovery *OverviewIPDiscovery // nil when IP discovery is disabled
	History     OverviewHistory
}

// OverviewIdentity is one local discovery identity with the records to hand
// out for it.
type OverviewIdentity struct {
	Layer  string // "" for a shared identity, else layerEL or layerCL
	Title  string
	NodeID string // Hex node ID (keccak256 of the public key)
	PeerID string // libp2p peer ID
	Seq    uint64 // Sequence number of the live record

	IP4 *NodeEndpoint // Advertised IPv4 endpoint (nil if none)
	IP6 *NodeEndpoint // Advertised IPv6 endpoint (nil if none)

	ForkID     string   `json:",omitempty"` // "eth" fork hash advertised
	ForkDigest string   `json:",omitempty"` // "eth2" fork digest advertised
	Keys       []string // Keys of the live record, sorted

	Records []OverviewRecord
}

// OverviewRecord is one copyable ENR or enode of an identity.
type OverviewRecord struct {
	Label string
	Kind  string // recordKindENR or recordKindEnode
	Hint  string // Who the record is for
	Value string
	Path  string // Plain-text endpoint serving the same value
}

// OverviewCount is one bar of a small distribution.
type OverviewCount struct {
	Label   string
	Count   int
	Current bool `json:",omitempty"` // Fork distributions: matches our current fork
}

// OverviewFork is one entry of a layer's fork schedule.
type OverviewFork struct {
	Name       string
	Digest     string // EL fork hash / CL fork digest
	Activation string // "#block", "@timestamp" or epoch; "genesis" for the first
	Time       int64  `json:",omitempty"` // Activation as unix seconds, if known
	Current    bool   `json:",omitempty"`
	Next       bool   `json:",omitempty"`
}

// OverviewOldDigest is a previous CL fork digest still inside its grace period.
type OverviewOldDigest struct {
	Digest    string
	Remaining int64 // Seconds left
}

// OverviewAdmission reports a layer's fork filter decisions. It counts checks,
// not nodes: a node is re-checked whenever it completes a handshake, updates
// its record or is rediscovered by a lookup.
type OverviewAdmission struct {
	Checks   uint64
	Accepted uint64
	Rejected uint64
	// AcceptedOld and AcceptedHistorical are the CL-only parts of Accepted:
	// previous digest inside the grace period, and any older digest of this
	// network.
	AcceptedOld        uint64
	AcceptedHistorical uint64
}

// OverviewLayer is everything the page shows about one layer.
type OverviewLayer struct {
	Layer string // layerEL or layerCL
	Name  string

	Pool      bootnode.PoolStats
	MaxActive int // Configured pool capacity
	Reserve   int // Persisted nodes not in the active pool
	UniqueIPs int // Distinct IP addresses in the active pool

	// DeadRemoved counts pool nodes pruned for failing the liveness rule,
	// IPLimitRejected nodes refused or evicted by the per-IP limit.
	DeadRemoved     int
	IPLimitRejected int

	Lookups   services.LookupStats
	Liveness  bootnode.LivenessStats
	Admission OverviewAdmission

	// BadNodes are the nodes currently marked bad by reason.
	BadNodes []OverviewCount

	Clients []OverviewCount // Client names of the pool nodes that announce one
	Forks   []OverviewCount // Fork hash / digest of the pool nodes

	// Chain data.
	ChainID      string `json:",omitempty"` // EL chain ID
	GenesisTime  uint64 `json:",omitempty"`
	CurrentFork  string // Name of the active fork
	CurrentID    string // Fork hash / digest we advertise
	CurrentEpoch uint64 `json:",omitempty"` // CL only
	GracePeriod  string `json:",omitempty"` // CL only
	OldDigests   []OverviewOldDigest
	Schedule     []OverviewFork

	// Node database write queue of this layer.
	QueueSize        int
	ProcessedUpdates int64
	MergedUpdates    int64
	FailedUpdates    int64
}

// OverviewRates are request rates per second over the trailing window. A rate
// is nil until the history covers its window.
type OverviewRates struct {
	Requests1m *float64
	Requests5m *float64
	Nodes1m    *float64
	Nodes5m    *float64
	PacketsIn  *float64 // 1m
	PacketsOut *float64 // 1m
}

// OverviewTraffic is the UDP socket traffic, summed over all sockets.
type OverviewTraffic struct {
	PacketsReceived uint64
	PacketsSent     uint64
	BytesReceived   uint64
	BytesSent       uint64
	// RateLimited counts inbound packets dropped by the per-IP rate limiter,
	// Unhandled packets no protocol handler recognised.
	RateLimited   uint64
	Unhandled     uint64
	SendErrors    uint64
	ReceiveErrors uint64
	// Discv4 packets seen by the discv4 handler, and how many it rejected as
	// expired; zero when discv4 is disabled.
	Discv4Received uint64
	Discv4Sent     uint64
	Discv4Expired  uint64
}

// OverviewSessions is the discv5 session and handshake state, summed over the
// discv5 identities.
type OverviewSessions struct {
	Cached  int // Sessions in the cache
	Expired int // Cached sessions past their lifetime, awaiting cleanup
	Limit   int // Cache capacity

	HandshakesInNew       uint64
	HandshakesInReturning uint64
	HandshakesOut         uint64
	WhoareyouSent         uint64

	PendingHandshakes int
	PendingChallenges int
	// Rejected counts handshakes and challenges refused by the per-IP limit,
	// Evicted those dropped to make room when the pending set was full.
	Rejected int
	Evicted  int

	// Requests we sent over discv5 (PING, FINDNODE) and how they ended.
	RequestsSent     int
	RequestsAnswered int
	RequestsTimedOut int
}

// OverviewStorage is the shared database behind both layers.
type OverviewStorage struct {
	Transactions    int64 // Write transactions since start
	OpenConnections int
}

// OverviewIPDiscovery is the state of endpoint discovery from PONG reports.
type OverviewIPDiscovery struct {
	ReportsIPv4   int
	ReportsIPv6   int
	ConsensusIPv4 string // "ip:port" once peers agree, else empty
	ConsensusIPv6 string
}

// OverviewHistory holds the chart series, oldest first. Counter series are
// per-second rates over each sampling interval; gauge series are the sampled
// values. A service that has not been running long has fewer points.
type OverviewHistory struct {
	Interval      int // Seconds between points
	Requests      []float64
	NodesReturned []float64
	PacketsIn     []float64
	PacketsOut    []float64
	ELNodes       []int
	CLNodes       []int
	Sessions      []int
}

func (fh *FrontendHandler) getOverviewPageData() *OverviewPageData {
	svc := fh.bootnodeService
	stats := svc.GetStats()
	info := svc.Info()
	now := time.Now()

	pageData := &OverviewPageData{
		Version:            buildver.GetBuildVersion(),
		ServerTime:         now.Unix(),
		Config:             info,
		Identities:         fh.overviewIdentities(),
		Layers:             make([]OverviewLayer, 0, 2),
		FindNodeV5Received: stats.Discv5.FindNodeReceived,
		FindNodeV4Refused:  stats.Discv4.UnbondedFindnode,
		Ping:               stats.Ping,
		AvgRTTMs:           float64(stats.Ping.AverageRTT.Microseconds()) / 1000,
		Traffic: OverviewTraffic{
			PacketsReceived: stats.Packets.PacketsReceived,
			PacketsSent:     stats.Packets.PacketsSent,
			BytesReceived:   stats.Packets.BytesReceived,
			BytesSent:       stats.Packets.BytesSent,
			RateLimited:     stats.Packets.RateLimited,
			Unhandled:       stats.Packets.PacketsUnhandled,
			SendErrors:      stats.Packets.SendErrors,
			ReceiveErrors:   stats.Packets.ReceiveErrors,
			Discv4Received:  stats.Discv4.PacketsReceived,
			Discv4Sent:      stats.Discv4.PacketsSent,
			Discv4Expired:   stats.Discv4.ExpiredPackets,
		},
		Sessions: OverviewSessions{
			Cached:                stats.Sessions.Total,
			Expired:               stats.Sessions.Expired,
			Limit:                 stats.SessionLimit,
			HandshakesInNew:       stats.Handshakes.InboundNew,
			HandshakesInReturning: stats.Handshakes.InboundReturning,
			HandshakesOut:         stats.Handshakes.OutboundNew + stats.Handshakes.OutboundReturning,
			WhoareyouSent:         stats.Handshakes.WhoareyouSent,
			PendingHandshakes:     stats.Discv5.PendingHandshakes,
			PendingChallenges:     stats.Discv5.PendingChallenges,
			Rejected:              stats.Discv5.RejectedHandshakes + stats.Discv5.RejectedChallenges,
			Evicted:               stats.Discv5.EvictedHandshakes + stats.Discv5.EvictedChallenges,
			RequestsSent:          stats.Discv5.RequestsSent,
			RequestsAnswered:      stats.Discv5.RequestsAnswered,
			RequestsTimedOut:      stats.Discv5.RequestsTimedOut,
		},
	}

	if start := svc.StartTime(); !start.IsZero() {
		pageData.Running = true
		pageData.StartTime = start.Unix()
		pageData.Uptime = int64(now.Sub(start).Seconds())
	}

	if info.Discv5 {
		pageData.ServeV5 = &stats.ServeV5
	}

	if stats.HasV4 {
		pageData.ServeV4 = &stats.ServeV4
	}

	if stats.IPDiscovery != nil {
		pageData.IPDiscovery = &OverviewIPDiscovery{
			ReportsIPv4:   stats.IPDiscovery.TotalReportsIPv4,
			ReportsIPv6:   stats.IPDiscovery.TotalReportsIPv6,
			ConsensusIPv4: stats.IPDiscovery.ConsensusIPv4Addr,
			ConsensusIPv6: stats.IPDiscovery.ConsensusIPv6Addr,
		}
	}

	badNodes := svc.BadNodeCounts()

	if svc.ELTable() != nil {
		layer := fh.overviewLayer(layerEL, svc.ELTable(), svc.ELNodeDB(), badNodes[db.LayerEL])
		layer.Lookups = stats.LookupsEL
		layer.Liveness = stats.LivenessEL
		fh.fillELChain(&layer, info)
		pageData.Layers = append(pageData.Layers, layer)
	}

	if svc.CLTable() != nil {
		layer := fh.overviewLayer(layerCL, svc.CLTable(), svc.CLNodeDB(), badNodes[db.LayerCL])
		layer.Lookups = stats.LookupsCL
		layer.Liveness = stats.LivenessCL
		pageData.NetworkName = fh.fillCLChain(&layer, now)
		pageData.Layers = append(pageData.Layers, layer)
	}

	// Both layers write through one database, so its counters are read once
	// rather than summed per layer.
	for _, ndb := range []*nodes.NodeDB{svc.ELNodeDB(), svc.CLNodeDB()} {
		if ndb != nil {
			dbStats := ndb.GetStats()
			pageData.Storage = OverviewStorage{
				Transactions:    dbStats.Transactions,
				OpenConnections: dbStats.OpenConnections,
			}

			break
		}
	}

	history := svc.History()
	pageData.History = newOverviewHistory(history)
	pageData.Rates = newOverviewRates(history)

	return pageData
}

// overviewIdentities lists the local identities with their records.
func (fh *FrontendHandler) overviewIdentities() []OverviewIdentity {
	svc := fh.bootnodeService
	elNode, clNode := svc.ELLocalNode(), svc.CLLocalNode()

	if svc.HasSeparateIdentities() {
		el := newOverviewIdentity(layerEL, "Execution layer identity", elNode)
		el.Records = []OverviewRecord{
			fh.enrRecord("ENR", "Live record carrying the eth fork ID; what EL peers get from discovery.",
				"/enr?layer=el", elNode, false),
			fh.enrRecord("Generic ENR", "No fork fields; the record to commit to static bootnode lists.",
				"/enr?layer=el&generic=1", elNode, true),
			enodeRecord(elNode),
		}

		cl := newOverviewIdentity(layerCL, "Consensus layer identity", clNode)
		cl.Records = []OverviewRecord{
			fh.enrRecord("ENR", "Live record carrying the eth2 fork digest; what CL peers get from discovery.",
				"/enr?layer=cl", clNode, false),
			fh.enrRecord("Generic ENR", "No fork fields; the record to commit to static bootnode lists.",
				"/enr?layer=cl&generic=1", clNode, true),
		}

		return []OverviewIdentity{el, cl}
	}

	local := svc.LocalNode()
	identity := newOverviewIdentity("", "Bootnode identity", local)

	switch {
	case elNode != nil && clNode != nil:
		identity.Records = append(identity.Records,
			fh.enrRecord("Discoverable ENR", "Live record carrying both eth and eth2; what peers get from discovery.",
				"/enr", local, false))

		if value, err := svc.ELENR(); err == nil {
			identity.Records = append(identity.Records, OverviewRecord{
				Label: "EL ENR", Kind: recordKindENR, Value: value, Path: "/el-enr",
				Hint: "eth only, for execution clients that reject a record carrying eth2.",
			})
		}

		if value, err := svc.CLENR(); err == nil {
			identity.Records = append(identity.Records, OverviewRecord{
				Label: "CL ENR", Kind: recordKindENR, Value: value, Path: "/cl-enr",
				Hint: "eth2 only, for consensus clients that reject a record carrying eth.",
			})
		}
	default:
		identity.Records = append(identity.Records,
			fh.enrRecord("Discoverable ENR", "Live record with the fork field; what peers get from discovery.",
				"/enr", local, false))
	}

	identity.Records = append(identity.Records,
		fh.enrRecord("Generic ENR", "No fork fields; the record to commit to static bootnode lists.",
			"/enr?generic=1", local, true))

	if elNode != nil {
		identity.Records = append(identity.Records, enodeRecord(elNode))
	}

	return []OverviewIdentity{identity}
}

func newOverviewIdentity(layer, title string, local *v5node.Node) OverviewIdentity {
	id := local.ID()
	record := local.Record()

	identity := OverviewIdentity{
		Layer:  layer,
		Title:  title,
		NodeID: hex.EncodeToString(id[:]),
		PeerID: local.PeerID(),
		Seq:    record.Seq(),
	}

	identity.IP4, identity.IP6 = recordEndpoints(record)
	identity.Keys, _ = recordKeys(record)

	if forks, ok := record.Eth(); ok && len(forks) > 0 {
		identity.ForkID = formatForkDigest(forks[0].ForkID)
	}

	if eth2, ok := record.Eth2(); ok {
		identity.ForkDigest = formatForkDigest(eth2.ForkDigest)
	}

	return identity
}

// enrRecord builds the entry for an identity's live or generic record.
func (fh *FrontendHandler) enrRecord(label, hint, path string, local *v5node.Node, generic bool) OverviewRecord {
	var value string

	if generic {
		value, _ = fh.bootnodeService.GenericENR(local)
	} else {
		value, _ = local.Record().EncodeBase64()
	}

	return OverviewRecord{Label: label, Kind: recordKindENR, Hint: hint, Value: value, Path: path}
}

func enodeRecord(elNode *v5node.Node) OverviewRecord {
	return OverviewRecord{
		Label: "Enode",
		Kind:  recordKindEnode,
		Hint:  "enode:// URL for execution clients (discv4); discovery port in ?discport=, no RLPx.",
		Value: localEnode(elNode),
		Path:  "/enode",
	}
}

// overviewLayer assembles the pool, table and database numbers of a layer.
func (fh *FrontendHandler) overviewLayer(
	layer string,
	table *nodes.FlatTable,
	ndb *nodes.NodeDB,
	badNodes map[string]int,
) OverviewLayer {
	dbLayer, name := db.LayerEL, "Execution layer"
	if layer == layerCL {
		dbLayer, name = db.LayerCL, "Consensus layer"
	}

	tableStats := table.GetStats()

	out := OverviewLayer{
		Layer:       layer,
		Name:        name,
		Pool:        fh.bootnodeService.PoolStats(dbLayer, nodeAliveWindow),
		MaxActive:   fh.bootnodeService.Info().MaxActiveNodes,
		Reserve:     tableStats.InactiveNodes,
		UniqueIPs:   tableStats.IPStats.UniqueIPs,
		DeadRemoved: tableStats.DeadNodesRemoved,
		// The table's own counter covers both refused admissions and evictions
		// after a move; the limiter's counter repeats the evictions.
		IPLimitRejected: tableStats.IPLimitRejections,
		BadNodes:        sortedCounts(badNodes, 0),
	}

	clients := make(map[string]int, 8)
	forks := make(map[string]int, 4)

	for _, n := range table.GetActiveNodes() {
		record := n.Record()
		if record == nil {
			continue
		}

		if client := clientName(recordClient(record)); client != "" {
			clients[client]++
		}

		var data NodeData
		if layer == layerEL {
			fillELRecordData(&data, record)
		} else {
			fillCLRecordData(&data, record)
		}

		if data.HasForkData {
			forks[data.ForkDigest]++
		} else {
			forks["none"]++
		}
	}

	out.Clients = sortedCounts(clients, maxOverviewClients)
	out.Forks = sortedCounts(forks, maxOverviewClients)

	if ndb != nil {
		dbStats := ndb.GetStats()
		out.QueueSize = dbStats.QueueSize
		out.ProcessedUpdates = dbStats.ProcessedUpdates
		out.MergedUpdates = dbStats.MergedUpdates
		out.FailedUpdates = dbStats.FailedUpdates
	}

	return out
}

// fillELChain adds the EL chain data: fork schedule, advertised fork ID and
// the fork ID admission counters.
func (fh *FrontendHandler) fillELChain(layer *OverviewLayer, info bootnode.Info) {
	svc := fh.bootnodeService
	layer.GenesisTime = info.ELGenesisTime

	if cfg := svc.ELConfig(); cfg != nil && cfg.ChainID != nil {
		layer.ChainID = cfg.ChainID.String()
	}

	enrMgr := svc.ENRManager()
	if enrMgr == nil {
		return
	}

	elFilter := enrMgr.GetELFilter()
	if elFilter == nil {
		return
	}

	filterStats := elFilter.GetStats()
	layer.Admission = OverviewAdmission{
		Checks:   filterStats.TotalChecks,
		Accepted: filterStats.Accepted,
		Rejected: filterStats.Rejected,
	}

	headBlock, headTime := bootnode.StaticHead()
	current := elFilter.GetCurrentForkID(headBlock, headTime)
	layer.CurrentID = formatForkDigest(current.Hash)

	forks := elFilter.GetAllForkIDsWithNames()
	layer.Schedule = make([]OverviewFork, 0, len(forks))

	currentIdx := -1

	for i, fork := range forks {
		entry := OverviewFork{
			Name:       fork.Name,
			Digest:     formatForkDigest(fork.ForkID.Hash),
			Activation: "genesis",
		}

		switch {
		case fork.Activation == 0:
		case fork.IsTime:
			entry.Activation = "@" + uintString(fork.Activation)
			entry.Time = int64(fork.Activation) //nolint:gosec // fork timestamps fit in int64
		default:
			entry.Activation = "#" + uintString(fork.Activation)
		}

		if fork.ForkID.Hash == current.Hash {
			entry.Current = true
			layer.CurrentFork = fork.Name
			currentIdx = i
		}

		layer.Schedule = append(layer.Schedule, entry)
	}

	if currentIdx >= 0 && currentIdx+1 < len(layer.Schedule) {
		layer.Schedule[currentIdx+1].Next = true
	}

	markCurrentFork(layer.Forks, layer.CurrentID)
}

// fillCLChain adds the CL chain data: fork schedule, advertised fork digest
// and the fork digest admission counters. It returns the network name.
func (fh *FrontendHandler) fillCLChain(layer *OverviewLayer, now time.Time) string {
	svc := fh.bootnodeService

	cfg := svc.CLConfig()
	if cfg == nil {
		return ""
	}

	layer.GenesisTime = cfg.GetGenesisTime()

	secondsPerSlot := cfg.SecondsPerSlot
	if secondsPerSlot == 0 {
		secondsPerSlot = 12
	}

	slotsPerEpoch := cfg.GetSlotsPerEpoch()
	if slotsPerEpoch == 0 {
		slotsPerEpoch = 32
	}

	hasEpoch := layer.GenesisTime != 0
	if hasEpoch {
		layer.CurrentEpoch = uint64(clconfig.GetCurrentEpoch(
			layer.GenesisTime, uint64(now.Unix()), secondsPerSlot, slotsPerEpoch)) //nolint:gosec // wall clock is positive
	}

	currentDigest := cfg.GetCurrentForkDigest()
	layer.CurrentID = "0x" + currentDigest.String()

	infos := cfg.GetAllForkDigestInfos()
	sort.SliceStable(infos, func(i, j int) bool { return infos[i].Epoch < infos[j].Epoch })

	layer.Schedule = make([]OverviewFork, 0, len(infos))
	nextMarked := false

	for _, fork := range infos {
		if fork.Epoch == math.MaxUint64 {
			continue
		}

		entry := OverviewFork{
			Name:       titleCase(fork.Name),
			Digest:     "0x" + fork.Digest.String(),
			Activation: uintString(fork.Epoch),
			Current:    fork.Digest == currentDigest,
		}

		if fork.Epoch == 0 {
			entry.Activation = "genesis"
		}

		if hasEpoch {
			if offset, ok := epochOffsetSeconds(fork.Epoch, slotsPerEpoch, secondsPerSlot); ok {
				entry.Time = int64(layer.GenesisTime + offset) //nolint:gosec // bounded by epochOffsetSeconds
			}

			if !nextMarked && fork.Epoch > layer.CurrentEpoch {
				entry.Next = true
				nextMarked = true
			}
		}

		if entry.Current {
			layer.CurrentFork = entry.Name
		}

		layer.Schedule = append(layer.Schedule, entry)
	}

	markCurrentFork(layer.Forks, layer.CurrentID)

	networkName := cfg.ConfigName

	enrMgr := svc.ENRManager()
	if enrMgr == nil {
		return networkName
	}

	clFilter := enrMgr.GetCLFilter()
	if clFilter == nil {
		return networkName
	}

	filterStats := clFilter.GetStats()
	accepted := filterStats.AcceptedCurrent + filterStats.AcceptedOld + filterStats.AcceptedHistorical
	layer.Admission = OverviewAdmission{
		Checks:             nonNegative(filterStats.TotalChecks),
		Accepted:           nonNegative(accepted),
		Rejected:           nonNegative(filterStats.RejectedInvalid),
		AcceptedOld:        nonNegative(filterStats.AcceptedOld),
		AcceptedHistorical: nonNegative(filterStats.AcceptedHistorical),
	}
	layer.GracePeriod = clFilter.GetGracePeriod()

	for digest, remaining := range clFilter.GetOldForkDigests() {
		layer.OldDigests = append(layer.OldDigests, OverviewOldDigest{
			Digest:    "0x" + digest.String(),
			Remaining: int64(remaining.Seconds()),
		})
	}

	sort.Slice(layer.OldDigests, func(i, j int) bool {
		return layer.OldDigests[i].Remaining > layer.OldDigests[j].Remaining
	})

	return networkName
}

// epochOffsetSeconds returns the seconds from genesis to the start of an
// epoch, or false if that does not fit a unix timestamp.
func epochOffsetSeconds(epoch, slotsPerEpoch, secondsPerSlot uint64) (uint64, bool) {
	perEpoch := slotsPerEpoch * secondsPerSlot
	if perEpoch == 0 || epoch > uint64(math.MaxInt64/2)/perEpoch {
		return 0, false
	}

	return epoch * perEpoch, true
}

// markCurrentFork flags the distribution entry matching our own fork.
func markCurrentFork(forks []OverviewCount, current string) {
	for i := range forks {
		forks[i].Current = forks[i].Label == current
	}
}

// clientName reduces a client string such as "Geth/v1.16.0/linux" to its name.
func clientName(client string) string {
	name, _, _ := strings.Cut(client, "/")

	return strings.TrimSpace(name)
}

// sortedCounts orders a distribution by descending count, then label. With
// limit > 0 everything past the first limit entries is folded into "other".
func sortedCounts(counts map[string]int, limit int) []OverviewCount {
	out := make([]OverviewCount, 0, len(counts))
	for label, count := range counts {
		out = append(out, OverviewCount{Label: label, Count: count})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}

		return out[i].Label < out[j].Label
	})

	if limit > 0 && len(out) > limit {
		other := 0
		for _, entry := range out[limit:] {
			other += entry.Count
		}

		out = append(out[:limit], OverviewCount{Label: "other", Count: other})
	}

	return out
}

// newOverviewHistory turns counter samples into chart series.
func newOverviewHistory(points []bootnode.HistoryPoint) OverviewHistory {
	out := OverviewHistory{Interval: int(bootnode.HistoryInterval / time.Second)}
	if len(points) < 2 {
		return out
	}

	intervals := len(points) - 1
	out.Requests = make([]float64, 0, intervals)
	out.NodesReturned = make([]float64, 0, intervals)
	out.PacketsIn = make([]float64, 0, intervals)
	out.PacketsOut = make([]float64, 0, intervals)
	out.ELNodes = make([]int, 0, intervals)
	out.CLNodes = make([]int, 0, intervals)
	out.Sessions = make([]int, 0, intervals)

	for i := 1; i < len(points); i++ {
		prev, cur := points[i-1], points[i]

		seconds := cur.Time.Sub(prev.Time).Seconds()
		if seconds <= 0 {
			seconds = bootnode.HistoryInterval.Seconds()
		}

		out.Requests = append(out.Requests,
			perSecond(cur.RequestsV5+cur.RequestsV4, prev.RequestsV5+prev.RequestsV4, seconds))
		out.NodesReturned = append(out.NodesReturned, perSecond(cur.NodesReturned, prev.NodesReturned, seconds))
		out.PacketsIn = append(out.PacketsIn, perSecond(cur.PacketsReceived, prev.PacketsReceived, seconds))
		out.PacketsOut = append(out.PacketsOut, perSecond(cur.PacketsSent, prev.PacketsSent, seconds))
		out.ELNodes = append(out.ELNodes, cur.ELNodes)
		out.CLNodes = append(out.CLNodes, cur.CLNodes)
		out.Sessions = append(out.Sessions, cur.Sessions)
	}

	return out
}

// newOverviewRates derives the trailing 1 and 5 minute rates.
func newOverviewRates(points []bootnode.HistoryPoint) OverviewRates {
	requests := func(p bootnode.HistoryPoint) uint64 { return p.RequestsV5 + p.RequestsV4 }
	returned := func(p bootnode.HistoryPoint) uint64 { return p.NodesReturned }

	return OverviewRates{
		Requests1m: trailingRate(points, time.Minute, requests),
		Requests5m: trailingRate(points, 5*time.Minute, requests),
		Nodes1m:    trailingRate(points, time.Minute, returned),
		Nodes5m:    trailingRate(points, 5*time.Minute, returned),
		PacketsIn: trailingRate(points, time.Minute,
			func(p bootnode.HistoryPoint) uint64 { return p.PacketsReceived }),
		PacketsOut: trailingRate(points, time.Minute,
			func(p bootnode.HistoryPoint) uint64 { return p.PacketsSent }),
	}
}

// trailingRate returns the per-second rate of a counter over the trailing
// window, measured between the newest sample and the oldest one inside the
// window. It is nil until the samples span at least 90% of the window.
func trailingRate(
	points []bootnode.HistoryPoint,
	window time.Duration,
	value func(bootnode.HistoryPoint) uint64,
) *float64 {
	if len(points) < 2 {
		return nil
	}

	last := points[len(points)-1]
	first := last

	for i := len(points) - 2; i >= 0; i-- {
		// Half an interval of slack so a late tick does not shorten the window
		// by a whole sample.
		if last.Time.Sub(points[i].Time) > window+bootnode.HistoryInterval/2 {
			break
		}

		first = points[i]
	}

	span := last.Time.Sub(first.Time)
	if span < window*9/10 {
		return nil
	}

	rate := perSecond(value(last), value(first), span.Seconds())

	return &rate
}

// perSecond is the rate between two readings of a counter. A reading below
// the previous one (a counter reset) yields 0 rather than a huge number.
func perSecond(cur, prev uint64, seconds float64) float64 {
	if cur < prev || seconds <= 0 {
		return 0
	}

	return float64(cur-prev) / seconds
}

func titleCase(s string) string {
	if s == "" {
		return s
	}

	return strings.ToUpper(s[:1]) + s[1:]
}

func uintString(v uint64) string {
	return strconv.FormatUint(v, 10)
}

// nonNegative converts a counter kept as int.
func nonNegative(v int) uint64 {
	if v < 0 {
		return 0
	}

	return uint64(v)
}
