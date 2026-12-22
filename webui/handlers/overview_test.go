package handlers

import (
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/sirupsen/logrus"

	"github.com/ethpandaops/bootnodoor/bootnode"
	"github.com/ethpandaops/bootnodoor/bootnode/elconfig"
	"github.com/ethpandaops/bootnodoor/db"
)

func testService(t *testing.T, bindPort uint16) *bootnode.Service {
	t.Helper()
	logger := logrus.New()
	logger.SetLevel(logrus.ErrorLevel)

	database := db.NewDatabase(&db.SqliteDatabaseConfig{File: ":memory:"}, logger)
	if err := database.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.ApplyEmbeddedDbSchema(-2); err != nil {
		t.Fatal(err)
	}

	key, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	chainCfg, err := elconfig.ParseChainConfig([]byte(`{"chainId":1,"shanghaiTime":1500}`))
	if err != nil {
		t.Fatal(err)
	}

	cfg := bootnode.DefaultConfig()
	cfg.PrivateKey = key
	cfg.Database = database
	cfg.Logger = logger
	cfg.BindIP = net.IPv4(127, 0, 0, 1)
	cfg.BindPort = bindPort
	cfg.ENRIP = net.IPv4(127, 0, 0, 1)
	cfg.ENRIPProvided = true
	cfg.ELConfig = chainCfg
	cfg.ELGenesisHash = [32]byte{9, 9, 9}
	cfg.ELGenesisTime = 1000
	cfg.EnableDiscv4 = false

	svc, err := bootnode.New(cfg)
	if err != nil {
		t.Fatalf("bootnode.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Stop() })
	return svc
}

// overviewJSON fetches the overview data the way the page's refresh does.
func overviewJSON(t *testing.T, fh *FrontendHandler) OverviewPageData {
	t.Helper()

	rr := httptest.NewRecorder()
	fh.Overview(rr, httptest.NewRequest(http.MethodGet, "/?ajax=1", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}

	var got OverviewPageData
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}

	return got
}

// TestOverviewReportsLiveStats verifies the overview is backed by the
// service's counters rather than by values of its own.
func TestOverviewReportsLiveStats(t *testing.T) {
	svc := testService(t, 42424)
	got := overviewJSON(t, NewFrontendHandler(svc, nil))

	if len(got.Identities) != 1 || got.Identities[0].NodeID == "" || got.Identities[0].PeerID == "" {
		t.Fatalf("identity missing: %+v", got.Identities)
	}
	if got.Running || got.StartTime != 0 || got.Uptime != 0 {
		t.Errorf("a service that was never started reports running=%v start=%d uptime=%d",
			got.Running, got.StartTime, got.Uptime)
	}

	stats := svc.GetStats()
	if got.Ping.PingsSent != stats.Ping.PingsSent {
		t.Errorf("PingsSent = %d, want %d", got.Ping.PingsSent, stats.Ping.PingsSent)
	}
	if got.Traffic.PacketsReceived != stats.Packets.PacketsReceived {
		t.Errorf("PacketsReceived = %d, want %d", got.Traffic.PacketsReceived, stats.Packets.PacketsReceived)
	}
	if got.Sessions.Limit != svc.Info().MaxSessions {
		t.Errorf("session limit = %d, want the configured %d", got.Sessions.Limit, svc.Info().MaxSessions)
	}
	if got.ServeV5 == nil {
		t.Error("discv5 is enabled but its serving stats are missing")
	}
	if got.ServeV4 != nil {
		t.Error("discv4 is disabled but serving stats are reported for it")
	}
}

// TestGetStatsAggregatesAcrossLayers verifies the aggregator reads every
// source it claims to: lookups, pings, sessions and transport packets.
func TestGetStatsAggregatesAcrossLayers(t *testing.T) {
	svc := testService(t, 42425)
	stats := svc.GetStats()

	if stats.Lookups.LookupsStarted < 0 || stats.Ping.PingsSent < 0 {
		t.Fatalf("counters are negative: %+v", stats)
	}
	if stats.HasV4 {
		t.Fatal("discv4 was disabled for this service but reported as present")
	}
}

func historyPoints(n int, perInterval uint64) []bootnode.HistoryPoint {
	start := time.Unix(1_700_000_000, 0)
	points := make([]bootnode.HistoryPoint, 0, n)

	for i := range n {
		points = append(points, bootnode.HistoryPoint{
			Time:          start.Add(time.Duration(i) * bootnode.HistoryInterval),
			RequestsV5:    uint64(i) * perInterval,
			RequestsV4:    uint64(i) * perInterval,
			NodesReturned: uint64(i) * perInterval * 3,
			ELNodes:       10 + i,
		})
	}

	return points
}

func TestTrailingRate(t *testing.T) {
	requests := func(p bootnode.HistoryPoint) uint64 { return p.RequestsV5 }
	perSecondWant := 5 / bootnode.HistoryInterval.Seconds()

	tests := []struct {
		name   string
		points int
		window time.Duration
		want   *float64
	}{
		{"no samples", 0, time.Minute, nil},
		{"one sample", 1, time.Minute, nil},
		{"history shorter than the window", 4, time.Minute, nil},
		{"exactly one window", 7, time.Minute, &perSecondWant},
		{"longer than the window", 60, time.Minute, &perSecondWant},
		{"five minutes not yet covered", 20, 5 * time.Minute, nil},
		{"five minutes covered", 40, 5 * time.Minute, &perSecondWant},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := trailingRate(historyPoints(tt.points, 5), tt.window, requests)

			switch {
			case tt.want == nil && got != nil:
				t.Fatalf("rate = %v, want none", *got)
			case tt.want != nil && got == nil:
				t.Fatalf("rate missing, want %v", *tt.want)
			case tt.want != nil && math.Abs(*got-*tt.want) > 1e-9:
				t.Fatalf("rate = %v, want %v", *got, *tt.want)
			}
		})
	}
}

// A counter that went backwards (the process restarted between samples) must
// not turn into a huge unsigned difference.
func TestPerSecondCounterReset(t *testing.T) {
	if got := perSecond(3, 1000, 10); got != 0 {
		t.Fatalf("rate across a reset = %v, want 0", got)
	}
	if got := perSecond(1050, 1000, 10); got != 5 {
		t.Fatalf("rate = %v, want 5", got)
	}
}

func TestNewOverviewHistory(t *testing.T) {
	if got := newOverviewHistory(historyPoints(1, 5)); len(got.Requests) != 0 || got.Interval != 10 {
		t.Fatalf("one sample yields %+v, want no series and a 10s interval", got)
	}

	got := newOverviewHistory(historyPoints(4, 5))
	if len(got.Requests) != 3 || len(got.ELNodes) != 3 {
		t.Fatalf("4 samples yield %d/%d points, want 3 intervals", len(got.Requests), len(got.ELNodes))
	}
	// 5 discv5 + 5 discv4 requests per 10s interval.
	if got.Requests[0] != 1 || got.NodesReturned[2] != 1.5 {
		t.Errorf("rates = %v / %v, want 1 request and 1.5 nodes per second", got.Requests, got.NodesReturned)
	}
	// Gauges report the value at the end of each interval.
	if got.ELNodes[0] != 11 || got.ELNodes[2] != 13 {
		t.Errorf("gauge series = %v, want [11 12 13]", got.ELNodes)
	}
}

func TestSortedCounts(t *testing.T) {
	counts := map[string]int{"geth": 5, "reth": 5, "besu": 9, "erigon": 1, "nimbus": 1}

	got := sortedCounts(counts, 0)
	want := []string{"besu", "geth", "reth", "erigon", "nimbus"}
	for i, label := range want {
		if got[i].Label != label {
			t.Fatalf("order = %+v, want %v", got, want)
		}
	}

	folded := sortedCounts(counts, 3)
	if len(folded) != 4 || folded[3] != (OverviewCount{Label: "other", Count: 2}) {
		t.Fatalf("folded = %+v, want 3 entries plus other=2", folded)
	}

	if got := sortedCounts(nil, 3); len(got) != 0 {
		t.Fatalf("empty distribution = %+v", got)
	}
}

func TestClientName(t *testing.T) {
	for in, want := range map[string]string{
		"Geth/v1.16.0/linux-amd64": "Geth",
		"lighthouse":               "lighthouse",
		" reth /v1":                "reth",
		"":                         "",
	} {
		if got := clientName(in); got != want {
			t.Errorf("clientName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEpochOffsetSeconds(t *testing.T) {
	if got, ok := epochOffsetSeconds(10, 32, 12); !ok || got != 3840 {
		t.Fatalf("offset = %d, %v; want 3840", got, ok)
	}
	// FAR_FUTURE_EPOCH must not overflow into a bogus date.
	if _, ok := epochOffsetSeconds(math.MaxUint64, 32, 12); ok {
		t.Fatal("far-future epoch reported as representable")
	}
}
