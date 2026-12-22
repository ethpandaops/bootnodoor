package bootnode

import (
	"net"
	"testing"
	"time"

	"github.com/ethpandaops/bootnodoor/bootnode/clconfig"
	"github.com/ethpandaops/bootnodoor/db"
	v5node "github.com/ethpandaops/bootnodoor/discv5/node"
	v5protocol "github.com/ethpandaops/bootnodoor/discv5/protocol"
	"github.com/ethpandaops/bootnodoor/nodes"
)

var (
	wanRequester = &net.UDPAddr{IP: net.IPv4(8, 8, 4, 4), Port: 30303}
	lanRequester = &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 30303}
)

// dualLayerNodeAt is dualLayerNode at a chosen address.
func dualLayerNodeAt(t *testing.T, s *Service, ip net.IP) *v5node.Node {
	t.Helper()

	forkID := s.enrManager.GetELFilter().GetCurrentForkID(StaticHead())
	digest := s.enrManager.GetCLFilter().GetCurrentForkDigest()

	return v5NodeWithForkFields(t, ip, forkID.Hash, forkID.Next,
		clconfig.EncodeETH2Field(digest, [4]byte{}, ^uint64(0)))
}

// assertServeInvariants checks the two sums the UI relies on: every request
// has exactly one outcome and every candidate exactly one fate.
func assertServeInvariants(t *testing.T, st ServeStats) {
	t.Helper()

	if outcomes := st.Answered + st.EmptyNoMatch + st.EmptyWithheld + st.RefusedLayer; outcomes != st.Requests {
		t.Errorf("request outcomes sum to %d, want Requests = %d (%+v)", outcomes, st.Requests, st)
	}

	fates := st.NodesReturned + st.NodesTruncated + st.WithheldProtocol + st.WithheldNoAddress +
		st.WithheldNonRoutable + st.WithheldDuplicate
	if fates != st.Candidates {
		t.Errorf("candidate fates sum to %d, want Candidates = %d (%+v)", fates, st.Candidates, st)
	}
}

func TestServeStatsV5Outcomes(t *testing.T) {
	s := newDualLayerService(t)
	if !s.checkAndAddNode(dualLayerNodeAt(t, s, net.IPv4(9, 9, 9, 9))) {
		t.Fatal("table node was not admitted")
	}

	id := &identity{localNode: mustV5Node(t), servesEL: true, servesCL: true}
	all := &v5protocol.FindNode{Distances: []uint{256}}

	// A requester of unknown layer draws on both tables, which both hold the
	// node: one is returned, the other is a duplicate.
	if got := s.onFindNodeV5(id, all, nil, wanRequester); len(got) != 1 {
		t.Fatalf("unknown requester got %d nodes, want 1", len(got))
	}

	st := s.GetStats().ServeV5
	want := ServeStats{Requests: 1, FromEL: 1, FromCL: 1, Answered: 1, Candidates: 2, NodesReturned: 1, WithheldDuplicate: 1}
	if st != want {
		t.Fatalf("after one answered request:\n got %+v\nwant %+v", st, want)
	}

	// A requester on another chain is refused without touching the tables.
	type forkEntry struct {
		Hash []byte
		Next uint64
	}

	foreign := requesterNode(t, map[string]interface{}{"eth": []forkEntry{{Hash: []byte{0xde, 0xad, 0xbe, 0xef}}}})
	if got := s.onFindNodeV5(id, all, foreign, wanRequester); len(got) != 0 {
		t.Fatalf("foreign requester got %d nodes, want 0", len(got))
	}

	// No node sits at distance 1 from a random ID.
	if got := s.onFindNodeV5(id, &v5protocol.FindNode{Distances: []uint{1}}, nil, wanRequester); len(got) != 0 {
		t.Fatalf("distance-1 request got %d nodes, want 0", len(got))
	}

	st = s.GetStats().ServeV5
	if st.Requests != 3 || st.RefusedLayer != 1 || st.EmptyNoMatch != 1 || st.Answered != 1 || st.EmptyWithheld != 0 {
		t.Errorf("outcomes = %+v, want 3 requests: 1 answered, 1 refused, 1 without match", st)
	}
	if st.FromEL != 2 || st.FromCL != 2 {
		t.Errorf("FromEL/FromCL = %d/%d, want 2/2: a refused request draws on no table", st.FromEL, st.FromCL)
	}

	assertServeInvariants(t, st)

	if v4 := s.GetStats().ServeV4; v4 != (ServeStats{}) {
		t.Errorf("discv5 requests moved the discv4 counters: %+v", v4)
	}
}

// The outage this counter exists for: the tables are populated, yet a public
// requester gets nothing because every node advertises a private address.
func TestServeStatsV5EmptyWithheld(t *testing.T) {
	s := newDualLayerService(t)
	if !s.checkAndAddNode(dualLayerNodeAt(t, s, net.IPv4(10, 0, 0, 5))) {
		t.Fatal("table node was not admitted")
	}

	id := &identity{localNode: mustV5Node(t), servesEL: true, servesCL: true}
	all := &v5protocol.FindNode{Distances: []uint{256}}

	if got := s.onFindNodeV5(id, all, nil, wanRequester); len(got) != 0 {
		t.Fatalf("public requester got %d private nodes, want 0", len(got))
	}

	st := s.GetStats().ServeV5
	if st.EmptyWithheld != 1 || st.EmptyNoMatch != 0 || st.WithheldNonRoutable != 2 || st.NodesReturned != 0 {
		t.Fatalf("public requester: %+v, want 1 empty-withheld response and 2 non-routable candidates", st)
	}

	if got := s.onFindNodeV5(id, all, nil, lanRequester); len(got) != 1 {
		t.Fatalf("LAN requester got %d nodes, want 1", len(got))
	}

	st = s.GetStats().ServeV5
	if st.Answered != 1 || st.NodesReturned != 1 || st.WithheldNonRoutable != 2 {
		t.Errorf("LAN requester: %+v, want it answered without further non-routable withholding", st)
	}

	assertServeInvariants(t, st)
}

func TestServeStatsV4(t *testing.T) {
	s := newDualLayerService(t)
	if !s.checkAndAddNode(dualLayerNodeAt(t, s, net.IPv4(9, 9, 9, 9))) {
		t.Fatal("table node was not admitted")
	}

	// The table node is only known over discv5, so discv4 has nothing to give.
	var target [32]byte
	if got := s.onFindNodeV4(nil, target[:], wanRequester); len(got) != 0 {
		t.Fatalf("got %d nodes, want 0", len(got))
	}

	st := s.GetStats().ServeV4
	want := ServeStats{Requests: 1, FromEL: 1, EmptyWithheld: 1, Candidates: 1, WithheldProtocol: 1}
	if st != want {
		t.Fatalf("\n got %+v\nwant %+v", st, want)
	}

	assertServeInvariants(t, st)
}

func TestServeCountersResponseLimit(t *testing.T) {
	var c serveCounters

	c.requests.Add(1)
	c.countFiltered(20, &[withholdReasons]int{})
	c.countResponse(20, 20, v5protocol.MaxNodesPerResponse)

	st := c.snapshot()
	if st.NodesReturned != v5protocol.MaxNodesPerResponse || st.NodesTruncated != 20-v5protocol.MaxNodesPerResponse {
		t.Fatalf("returned/truncated = %d/%d, want %d/%d",
			st.NodesReturned, st.NodesTruncated, v5protocol.MaxNodesPerResponse, 20-v5protocol.MaxNodesPerResponse)
	}

	assertServeInvariants(t, st)
}

func TestServableReasons(t *testing.T) {
	s := newServeAllTestService(t, true)
	global6 := net.ParseIP("2001:4860:4860::8888")

	tests := []struct {
		name           string
		fields         map[string]interface{}
		requesterIsLAN bool
		needsV5        bool
		want           withhold
	}{
		{"public node, public requester", map[string]interface{}{"ip": net.IPv4(8, 8, 4, 4).To4()}, false, true, withholdNone},
		{"v5-only node asked over discv4", map[string]interface{}{"ip": net.IPv4(8, 8, 4, 4).To4()}, false, false, withholdProtocol},
		{"private node, public requester", map[string]interface{}{"ip": net.IPv4(10, 0, 0, 5).To4()}, false, true, withholdNonRoutable},
		{"private node, LAN requester", map[string]interface{}{"ip": net.IPv4(10, 0, 0, 5).To4()}, true, true, withholdNone},
		{"loopback ip4 with global ip6", map[string]interface{}{"ip": net.IPv4(127, 0, 0, 1).To4(), "ip6": global6}, false, true, withholdNone},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := nodes.NewFromV5(recordNode(t, tt.fields), s.elNodeDB)
			if got := servable(n, tt.requesterIsLAN, tt.needsV5); got != tt.want {
				t.Errorf("servable = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestPoolStats(t *testing.T) {
	s := newServeAllTestService(t, true)
	now := time.Now()

	mk := func(fields map[string]interface{}, lastSeen time.Time, failures int) *nodes.Node {
		n := nodes.NewFromV5(recordNode(t, fields), s.elNodeDB)
		n.SetLastSeen(lastSeen)
		n.SetFailureCount(failures)

		return n
	}

	pool := []*nodes.Node{
		// Live, public, IPv4 only, heard from just now.
		mk(map[string]interface{}{"ip": net.IPv4(8, 8, 4, 4).To4()}, now, 0),
		// Live, public through its IPv6 address, dual stack, heard from an hour ago.
		mk(map[string]interface{}{"ip": net.IPv4(127, 0, 0, 1).To4(), "ip6": net.ParseIP("2001:4860:4860::8888")}, now.Add(-time.Hour), 0),
		// Live, private only.
		mk(map[string]interface{}{"ip6": net.ParseIP("fd00::5")}, now, 0),
		// Not live: too many failed pings.
		mk(map[string]interface{}{"ip": net.IPv4(8, 8, 8, 8).To4()}, now, 3),
		// Not live: not heard from within the maximum age.
		mk(map[string]interface{}{"ip": net.IPv4(1, 1, 1, 1).To4()}, now.Add(-48*time.Hour), 0),
	}

	got := poolStats(pool, 24*time.Hour, 3, 5*time.Minute)
	want := PoolStats{
		Active: 5, Live: 3, RecentlySeen: 3,
		SpeaksV5: 3, SpeaksV4: 0,
		ServableV5: 2, ServableV4: 0, ServableV5LAN: 3, ServableV4LAN: 0,
		Routable: 2, NonRoutable: 1, NoAddress: 0,
		IPv4Only: 1, IPv6Only: 1, DualStack: 1,
	}

	if got != want {
		t.Fatalf("\n got %+v\nwant %+v", got, want)
	}

	// The servable count must match what a FINDNODE actually returns.
	live := pool[:3]
	if served := len(s.filterNodesForRequester(live, wanRequester, true)); served != got.ServableV5 {
		t.Errorf("a public requester is served %d nodes but ServableV5 = %d", served, got.ServableV5)
	}
	if served := len(s.filterNodesForRequester(live, lanRequester, true)); served != got.ServableV5LAN {
		t.Errorf("a LAN requester is served %d nodes but ServableV5LAN = %d", served, got.ServableV5LAN)
	}
}

func TestPoolStatsDisabledLayer(t *testing.T) {
	s := newServeAllTestService(t, true)

	if got := s.PoolStats(db.LayerCL, time.Minute); got != (PoolStats{}) {
		t.Fatalf("CL is disabled but PoolStats = %+v", got)
	}
}

func TestLivenessCounters(t *testing.T) {
	var c livenessCounters

	c.count(map[[32]byte]bool{{1}: true, {2}: false, {3}: true})
	c.count(map[[32]byte]bool{})
	c.count(map[[32]byte]bool{{4}: false})

	if got := c.snapshot(); got != (LivenessStats{Pinged: 4, Answered: 2}) {
		t.Fatalf("liveness = %+v, want 4 pinged, 2 answered", got)
	}
}

func TestHistoryRing(t *testing.T) {
	var h history

	if got := h.snapshot(); len(got) != 0 {
		t.Fatalf("empty history has %d points", len(got))
	}

	start := time.Unix(1_700_000_000, 0)
	for i := range 3 {
		h.add(HistoryPoint{Time: start.Add(time.Duration(i) * HistoryInterval), RequestsV5: uint64(i)})
	}

	got := h.snapshot()
	if len(got) != 3 || got[0].RequestsV5 != 0 || got[2].RequestsV5 != 2 {
		t.Fatalf("partial ring = %+v, want 3 points oldest first", got)
	}

	// Overfill: the oldest points are dropped, order is kept.
	for i := 3; i < historyPoints+50; i++ {
		h.add(HistoryPoint{Time: start.Add(time.Duration(i) * HistoryInterval), RequestsV5: uint64(i)})
	}

	got = h.snapshot()
	if len(got) != historyPoints {
		t.Fatalf("full ring has %d points, want %d", len(got), historyPoints)
	}

	for i, p := range got {
		if want := uint64(50 + i); p.RequestsV5 != want {
			t.Fatalf("point %d = %d, want %d (oldest first, contiguous)", i, p.RequestsV5, want)
		}
	}
}

func TestBadNodeCounts(t *testing.T) {
	s := newDualLayerService(t)
	database := s.config.Database

	store := func(id byte, layer db.NodeLayer, reason string) {
		t.Helper()

		if err := database.StoreBadNode([]byte{id}, layer, reason); err != nil {
			t.Fatalf("StoreBadNode: %v", err)
		}
	}

	store(1, db.LayerEL, "not_el")
	store(2, db.LayerEL, "not_el")
	store(3, db.LayerEL, "invalid_fork_id")
	store(4, db.LayerCL, "invalid_fork_digest")

	got := s.BadNodeCounts()
	if got[db.LayerEL]["not_el"] != 2 || got[db.LayerEL]["invalid_fork_id"] != 1 || got[db.LayerCL]["invalid_fork_digest"] != 1 {
		t.Fatalf("counts = %v", got)
	}

	// Served from the cache: a caller mutating its copy, or a new mark, does
	// not show until the cache expires.
	got[db.LayerEL]["not_el"] = 99
	store(5, db.LayerEL, "not_el")

	if again := s.BadNodeCounts(); again[db.LayerEL]["not_el"] != 2 {
		t.Errorf("cached count = %d, want 2", again[db.LayerEL]["not_el"])
	}

	s.badNodes.at = time.Now().Add(-2 * badNodeCacheTTL)

	if fresh := s.BadNodeCounts(); fresh[db.LayerEL]["not_el"] != 3 {
		t.Errorf("count after expiry = %d, want 3", fresh[db.LayerEL]["not_el"])
	}
}
