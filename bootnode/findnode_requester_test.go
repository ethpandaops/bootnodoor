package bootnode

import (
	"net"
	"testing"

	"github.com/ethereum/go-ethereum/rlp"

	v5node "github.com/ethpandaops/bootnodoor/discv5/node"
	v5protocol "github.com/ethpandaops/bootnodoor/discv5/protocol"
	"github.com/ethpandaops/bootnodoor/enr"
)

// requesterNode builds a v5 node whose record carries the given extra entries
// on top of a routable endpoint.
func requesterNode(t *testing.T, fields map[string]interface{}) *v5node.Node {
	t.Helper()

	rec := enr.New()
	if err := rec.Set("ip", net.IPv4(8, 8, 4, 4).To4()); err != nil {
		t.Fatalf("set ip: %v", err)
	}
	if err := rec.Set("udp", uint16(30303)); err != nil {
		t.Fatalf("set udp: %v", err)
	}
	for k, v := range fields {
		if err := rec.Set(k, v); err != nil {
			t.Fatalf("set %s: %v", k, err)
		}
	}
	rec.SetSeq(1)
	if err := rec.Sign(mustKey(t)); err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Round-trip through the wire form so entries have the shape they arrive in.
	raw, err := rec.EncodeRLPBytes()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	decoded := &enr.Record{}
	if err := decoded.DecodeRLPBytes(raw); err != nil {
		t.Fatalf("decode: %v", err)
	}

	n, err := v5node.New(decoded)
	if err != nil {
		t.Fatalf("v5node.New: %v", err)
	}

	return n
}

// A shared identity scopes FINDNODE answers to the requester's layer. A
// requester on another chain gets nothing, but one whose record names no layer
// must still be served: a bootnode that answers it with empty NODES leaves it
// unable to find any peer.
func TestFindNodeV5RequesterClassification(t *testing.T) {
	s := newDualLayerService(t)

	served := dualLayerNode(t, s)
	if !s.checkAndAddNode(served) {
		t.Fatal("table node was not admitted")
	}

	type forkEntry struct {
		Hash []byte
		Next uint64
	}

	forkID := s.enrManager.GetELFilter().GetCurrentForkID(StaticHead())
	current := []forkEntry{{Hash: forkID.Hash[:], Next: forkID.Next}}
	wrapped, err := rlp.EncodeToBytes(current)
	if err != nil {
		t.Fatalf("encode fork list: %v", err)
	}

	tests := []struct {
		name      string
		requester *v5node.Node
		wantNodes bool
	}{
		{name: "unknown requester", requester: nil, wantNodes: true},
		{
			name:      "record names no layer",
			requester: requesterNode(t, nil),
			wantNodes: true,
		},
		{
			name:      "current fork id",
			requester: requesterNode(t, map[string]interface{}{"eth": current}),
			wantNodes: true,
		},
		{
			name:      "current fork id wrapped in a byte string",
			requester: requesterNode(t, map[string]interface{}{"eth": wrapped}),
			wantNodes: true,
		},
		{
			name: "fork id of another chain",
			requester: requesterNode(t, map[string]interface{}{
				"eth": []forkEntry{{Hash: []byte{0xde, 0xad, 0xbe, 0xef}}},
			}),
			wantNodes: false,
		},
	}

	id := &identity{localNode: mustV5Node(t), servesEL: true, servesCL: true}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := s.onFindNodeV5(
				id,
				&v5protocol.FindNode{Distances: []uint{256}},
				tt.requester,
				&net.UDPAddr{IP: net.IPv4(8, 8, 4, 4), Port: 30303},
			)
			if (len(got) > 0) != tt.wantNodes {
				t.Fatalf("got %d nodes, want nodes = %v", len(got), tt.wantNodes)
			}
		})
	}
}
