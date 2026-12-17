package webui

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/sirupsen/logrus"

	"github.com/ethpandaops/bootnodoor/bootnode"
	"github.com/ethpandaops/bootnodoor/bootnode/clconfig"
	"github.com/ethpandaops/bootnodoor/bootnode/elconfig"
	"github.com/ethpandaops/bootnodoor/db"
	discv5node "github.com/ethpandaops/bootnodoor/discv5/node"
	"github.com/ethpandaops/bootnodoor/enr"
	"github.com/ethpandaops/bootnodoor/nodes"
	"github.com/ethpandaops/bootnodoor/webui/handlers"
	"github.com/ethpandaops/bootnodoor/webui/server"
	"github.com/ethpandaops/bootnodoor/webui/types"
)

// nodeListService builds a dual-layer service (never started) whose tables
// the tests fill by hand, and wires up the embedded templates.
func nodeListService(t *testing.T, bindPort uint16) *bootnode.Service {
	t.Helper()

	return nodeListServiceWith(t, bindPort, nil)
}

// nodeListServiceWith is nodeListService with the configuration adjusted by
// mutate before the service is created.
func nodeListServiceWith(t *testing.T, bindPort uint16, mutate func(*bootnode.Config)) *bootnode.Service {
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
	cfg.CLConfig = &clconfig.Config{}
	cfg.EnableDiscv4 = false

	if mutate != nil {
		mutate(cfg)
	}

	svc, err := bootnode.New(cfg)
	if err != nil {
		t.Fatalf("bootnode.New: %v", err)
	}

	t.Cleanup(func() { _ = svc.Stop() })

	if _, err := server.NewFrontend(&types.FrontendConfig{}, logger, staticEmbedFS, templateEmbedFS); err != nil {
		t.Fatalf("server.NewFrontend: %v", err)
	}

	return svc
}

// addListNode admits a node built from the given record entries to a table.
func addListNode(t *testing.T, table *nodes.FlatTable, ndb *nodes.NodeDB, entries ...any) *nodes.Node {
	t.Helper()

	key, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	record, err := enr.CreateSignedRecord(key, entries...)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}

	v5, err := discv5node.New(record)
	if err != nil {
		t.Fatalf("new v5 node: %v", err)
	}

	node := nodes.NewFromV5(v5, ndb)
	if !table.Add(node) {
		t.Fatalf("node %s not admitted", node.PeerID())
	}

	// A node that has never answered counts as dead; these have just been heard from.
	node.SetLastSeen(time.Now())

	return node
}

func eth2Entry(digest [4]byte, nextVersion [4]byte, nextEpoch uint64) []byte {
	entry := make([]byte, 16)
	copy(entry[0:4], digest[:])
	copy(entry[4:8], nextVersion[:])
	binary.LittleEndian.PutUint64(entry[8:16], nextEpoch)

	return entry
}

type elForkEntry struct {
	Hash []byte
	Next uint64
}

const longClientName = "Nethermind-with-a-remarkably-long-build-identifier"

// fillNodeLists adds the address shapes the lists must cope with: a
// dual-family node whose ip is loopback, an IPv6-only node and an IPv4-only
// node carrying a long client string.
func fillNodeLists(t *testing.T, svc *bootnode.Service) {
	t.Helper()

	elTable, elDB := svc.ELTable(), svc.ELNodeDB()
	fork := []elForkEntry{{Hash: []byte{0xde, 0xad, 0xbe, 0xef}, Next: 1746612311}}

	addListNode(t, elTable, elDB,
		"ip", net.IP{127, 0, 0, 1}, "udp", uint16(30303), "tcp", uint16(30303),
		"ip6", net.ParseIP("2001:db8::10"), "udp6", uint16(30303), "tcp6", uint16(30303),
		"eth", fork, "snap", []uint{},
	)
	addListNode(t, elTable, elDB,
		"ip6", net.ParseIP("2001:db8:aaaa:bbbb:cccc:dddd:eeee:1"), "udp6", uint16(30304),
		"eth", fork,
	)
	addListNode(t, elTable, elDB,
		"ip", net.IP{192, 0, 2, 44}, "udp", uint16(30305), "tcp", uint16(30306),
		"eth", fork, "client", []string{longClientName, "v1.31.6+4e68f8ee"},
	)

	clTable, clDB := svc.CLTable(), svc.CLNodeDB()
	eth2 := eth2Entry([4]byte{0xaa, 0xbb, 0xcc, 0xdd}, [4]byte{6, 0, 0, 0}, 364032)

	addListNode(t, clTable, clDB,
		"ip", net.IP{10, 0, 0, 7}, "udp", uint16(9000), "tcp", uint16(9000), "quic", uint16(9001),
		"ip6", net.ParseIP("2001:db8::20"), "udp6", uint16(9100),
		"eth2", eth2, "attnets", []byte{0xff, 0, 0, 0, 0, 0, 0, 0}, "syncnets", []byte{0x03},
		"cgc", uint64(8), "nfd", []byte{1, 2, 3, 4},
	)
	addListNode(t, clTable, clDB,
		"ip6", net.ParseIP("2001:db8::30"), "udp6", uint16(9000), "tcp6", uint16(9000),
		"eth2", eth2Entry([4]byte{0xaa, 0xbb, 0xcc, 0xdd}, [4]byte{}, math.MaxUint64),
	)
	addListNode(t, clTable, clDB,
		"ip", net.IP{192, 0, 2, 45}, "udp", uint16(9000), "tcp", uint16(9000),
		"eth2", eth2, "client", []string{longClientName, "v7.0.1"},
	)
}

func TestNodeListJSON(t *testing.T) {
	svc := nodeListService(t, 42430)
	fillNodeLists(t, svc)

	fh := handlers.NewFrontendHandler(svc, nil)

	tests := []struct {
		layer   string
		handler http.HandlerFunc
	}{
		{"el", fh.ELNodes},
		{"cl", fh.CLNodes},
	}

	for _, test := range tests {
		t.Run(test.layer, func(t *testing.T) {
			rr := httptest.NewRecorder()
			test.handler(rr, httptest.NewRequest(http.MethodGet, "/"+test.layer+"-nodes?ajax=1", nil))

			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
			}

			var got handlers.NodeListPageData
			if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode: %v", err)
			}

			if got.Layer != test.layer || len(got.Nodes) != 3 || got.ActiveNodes != 3 {
				t.Fatalf("layer=%q nodes=%d active=%d, want %q with 3 nodes",
					got.Layer, len(got.Nodes), got.ActiveNodes, test.layer)
			}

			if got.IPv6Nodes != 2 || got.NonRoutableNodes != 1 {
				t.Errorf("IPv6Nodes=%d NonRoutableNodes=%d, want 2 and 1", got.IPv6Nodes, got.NonRoutableNodes)
			}

			if got.AliveNodes != 3 || got.DeadNodes != 0 {
				t.Errorf("alive=%d dead=%d, want 3 and 0", got.AliveNodes, got.DeadNodes)
			}

			var dual, v6Only, longClient int

			for _, node := range got.Nodes {
				if !node.AddrAdvertised {
					t.Errorf("node %s: contact %s:%d is not one of its advertised endpoints",
						node.PeerID, node.IP, node.Port)
				}

				switch {
				case node.IP4 != nil && node.IP6 != nil:
					dual++

					if node.IP4.Routable || !node.IP6.Routable {
						t.Errorf("dual node scopes: ip4=%+v ip6=%+v", node.IP4, node.IP6)
					}
				case node.IP6 != nil:
					v6Only++

					if !node.IP6.Dial {
						t.Errorf("IPv6-only node is not contacted at its only endpoint: %+v", node.IP6)
					}
				}

				if strings.HasPrefix(node.Client, longClientName) {
					longClient++
				}
			}

			if dual != 1 || v6Only != 1 || longClient != 1 {
				t.Errorf("dual=%d v6Only=%d longClient=%d, want one of each", dual, v6Only, longClient)
			}
		})
	}
}

func TestNodeListPageRenders(t *testing.T) {
	svc := nodeListService(t, 42431)
	fillNodeLists(t, svc)

	fh := handlers.NewFrontendHandler(svc, nil)

	tests := []struct {
		layer   string
		handler http.HandlerFunc
		want    []string
		absent  []string
	}{
		{
			layer:   "el",
			handler: fh.ELNodes,
			want:    []string{"Execution Layer (EL) Nodes", ">Peer ID<", ">Caps<", ">Disc<", `"Layer":"el"`},
			absent:  []string{">QUIC<", ">CGC<"},
		},
		{
			layer:   "cl",
			handler: fh.CLNodes,
			want:    []string{"Consensus Layer (CL) Nodes", ">Peer ID<", ">QUIC<", ">CGC<", `"Layer":"cl"`},
			absent:  []string{">Caps<", ">Disc<"},
		},
	}

	for _, test := range tests {
		t.Run(test.layer, func(t *testing.T) {
			rr := httptest.NewRecorder()
			test.handler(rr, httptest.NewRequest(http.MethodGet, "/"+test.layer+"-nodes", nil))

			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
			}

			body := rr.Body.String()

			// Shared by both lists: both address families, and the embedded
			// initial data the table is rendered from.
			want := append([]string{">IPv4<", ">IPv6<", "2001:db8::", longClientName}, test.want...)
			for _, s := range want {
				if !strings.Contains(body, s) {
					t.Errorf("page is missing %q", s)
				}
			}

			for _, s := range test.absent {
				if strings.Contains(body, s) {
					t.Errorf("page unexpectedly contains %q", s)
				}
			}
		})
	}
}

// TestNodeListDeadNodes verifies a node not seen for a while is counted and
// reported as dead.
func TestNodeListDeadNodes(t *testing.T) {
	svc := nodeListService(t, 42432)

	node := addListNode(t, svc.ELTable(), svc.ELNodeDB(), "ip", net.IP{192, 0, 2, 50}, "udp", uint16(30303))
	node.SetLastSeen(time.Now().Add(-time.Hour))

	rr := httptest.NewRecorder()
	handlers.NewFrontendHandler(svc, nil).ELNodes(rr, httptest.NewRequest(http.MethodGet, "/el-nodes?ajax=1", nil))

	var got handlers.NodeListPageData
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if got.AliveNodes != 0 || got.DeadNodes != 1 || len(got.Nodes) != 1 || got.Nodes[0].IsAlive {
		t.Fatalf("alive=%d dead=%d nodes=%+v, want one dead node", got.AliveNodes, got.DeadNodes, got.Nodes)
	}
}
