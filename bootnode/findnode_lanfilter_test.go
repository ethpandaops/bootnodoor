package bootnode

import (
	"net"
	"testing"

	v5node "github.com/ethpandaops/bootnodoor/discv5/node"
	"github.com/ethpandaops/bootnodoor/enr"
	"github.com/ethpandaops/bootnodoor/nodes"
)

// A record may carry an address per family and clients dial the most global
// one. geth with a static IPv6 and no known IPv4 advertises ip=127.0.0.1 next
// to a global ip6; such a peer must still be handed to WAN requesters, while a
// peer with no routable address at all must not.
func TestFilterNodesForRequesterAddressFamilies(t *testing.T) {
	s := newServeAllTestService(t, true)

	global6 := net.ParseIP("2001:4860:4860::8888")
	wan := &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 30303}
	lan := &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 30303}

	tests := []struct {
		name      string
		fields    map[string]interface{}
		requester *net.UDPAddr
		want      bool
	}{
		{"loopback ip4 with global ip6", map[string]interface{}{"ip": net.IPv4(127, 0, 0, 1).To4(), "ip6": global6}, wan, true},
		{"global ip6 only", map[string]interface{}{"ip6": global6}, wan, true},
		{"global ip4 with link-local ip6", map[string]interface{}{"ip": net.IPv4(8, 8, 4, 4).To4(), "ip6": net.ParseIP("fe80::1")}, wan, true},
		{"loopback ip4 only", map[string]interface{}{"ip": net.IPv4(127, 0, 0, 1).To4()}, wan, false},
		{"private ip4 with ula ip6", map[string]interface{}{"ip": net.IPv4(10, 0, 0, 5).To4(), "ip6": net.ParseIP("fd00::5")}, wan, false},
		{"loopback ip4 only, lan requester", map[string]interface{}{"ip": net.IPv4(127, 0, 0, 1).To4()}, lan, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := nodes.NewFromV5(recordNode(t, tt.fields), s.elNodeDB)

			got := len(s.filterNodesForRequester([]*nodes.Node{n}, tt.requester, true)) == 1
			if got != tt.want {
				t.Errorf("served = %v, want %v", got, tt.want)
			}
		})
	}
}

// recordNode builds a v5 node from exactly the given record entries plus a UDP
// port, round-tripped through the wire form.
func recordNode(t *testing.T, fields map[string]interface{}) *v5node.Node {
	t.Helper()

	rec := enr.New()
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
