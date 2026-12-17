package handlers

import (
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"reflect"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	discv5node "github.com/ethpandaops/bootnodoor/discv5/node"
	"github.com/ethpandaops/bootnodoor/enr"
	"github.com/ethpandaops/bootnodoor/nodes"
)

// signedRecord builds a signed record from key/value pairs and round-trips it
// through its text form, so entries are held the way they are for records
// received from peers (raw byte strings) rather than as typed Go values.
func signedRecord(t *testing.T, entries ...any) *enr.Record {
	t.Helper()

	key, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	record, err := enr.CreateSignedRecord(key, entries...)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}

	encoded, err := record.EncodeBase64()
	if err != nil {
		t.Fatalf("encode record: %v", err)
	}

	decoded, err := enr.DecodeBase64(encoded)
	if err != nil {
		t.Fatalf("decode record: %v", err)
	}

	return decoded
}

func TestAddressScope(t *testing.T) {
	tests := []struct {
		addr string
		want string
	}{
		{"8.8.8.8", scopeGlobal},
		{"2001:4860:4860::8888", scopeGlobal},
		{"127.0.0.1", scopeLoopback},
		{"::1", scopeLoopback},
		{"10.1.2.3", scopePrivate},
		{"172.16.0.1", scopePrivate},
		{"192.168.1.1", scopePrivate},
		{"fd00::1", scopePrivate},
		{"169.254.1.1", scopeLinkLocal},
		{"fe80::1", scopeLinkLocal},
		{"100.64.0.1", scopeCGNAT},
		{"0.0.0.0", scopeUnspecified},
		{"::", scopeUnspecified},
		{"224.0.0.1", scopeMulticast},
		{"::ffff:10.0.0.1", scopePrivate},
	}

	for _, test := range tests {
		t.Run(test.addr, func(t *testing.T) {
			if got := addressScope(netip.MustParseAddr(test.addr)); got != test.want {
				t.Errorf("addressScope(%s) = %q, want %q", test.addr, got, test.want)
			}
		})
	}

	if got := addressScope(netip.Addr{}); got != scopeInvalid {
		t.Errorf("addressScope(zero) = %q, want %q", got, scopeInvalid)
	}
}

func TestRecordEndpoints(t *testing.T) {
	global6 := net.ParseIP("2001:db8::10")

	tests := []struct {
		name    string
		entries []any
		want4   *NodeEndpoint
		want6   *NodeEndpoint
	}{
		{
			name: "dual family with a loopback ip and a global ip6",
			entries: []any{
				"ip", net.IP{127, 0, 0, 1}, "udp", uint16(30303), "tcp", uint16(30303),
				"ip6", global6, "udp6", uint16(30304), "tcp6", uint16(30305),
			},
			want4: &NodeEndpoint{IP: "127.0.0.1", UDP: 30303, TCP: 30303, Scope: scopeLoopback},
			want6: &NodeEndpoint{
				IP: "2001:db8::10", UDP: 30304, TCP: 30305, Scope: scopeGlobal, Routable: true,
			},
		},
		{
			name: "ipv6 only with family specific ports",
			entries: []any{
				"ip6", global6, "udp6", uint16(9000), "tcp6", uint16(9001), "quic6", uint16(9002),
			},
			want6: &NodeEndpoint{
				IP: "2001:db8::10", UDP: 9000, TCP: 9001, QUIC: 9002, Scope: scopeGlobal, Routable: true,
			},
		},
		{
			name: "ip6 shares the ipv4 ports when it has none of its own",
			entries: []any{
				"ip", net.IP{8, 8, 8, 8}, "udp", uint16(9000), "tcp", uint16(9001), "quic", uint16(9002),
				"ip6", global6,
			},
			want4: &NodeEndpoint{
				IP: "8.8.8.8", UDP: 9000, TCP: 9001, QUIC: 9002, Scope: scopeGlobal, Routable: true,
			},
			want6: &NodeEndpoint{
				IP: "2001:db8::10", UDP: 9000, TCP: 9001, QUIC: 9002, Scope: scopeGlobal, Routable: true,
			},
		},
		{
			name:    "ipv4 only without a tcp port",
			entries: []any{"ip", net.IP{192, 168, 1, 20}, "udp", uint16(30303)},
			want4:   &NodeEndpoint{IP: "192.168.1.20", UDP: 30303, Scope: scopePrivate},
		},
		{
			name:    "malformed addresses are kept and flagged",
			entries: []any{"ip", []byte{1, 2, 3}, "ip6", []byte{1, 2, 3, 4}, "udp", uint16(1)},
			want4:   &NodeEndpoint{IP: "0x010203", UDP: 1, Scope: scopeInvalid},
			want6:   &NodeEndpoint{IP: "0x01020304", UDP: 1, Scope: scopeInvalid},
		},
		{
			name:    "no address at all",
			entries: []any{"udp", uint16(30303)},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got4, got6 := recordEndpoints(signedRecord(t, test.entries...))
			if !reflect.DeepEqual(got4, test.want4) {
				t.Errorf("ip4 = %+v, want %+v", got4, test.want4)
			}

			if !reflect.DeepEqual(got6, test.want6) {
				t.Errorf("ip6 = %+v, want %+v", got6, test.want6)
			}
		})
	}
}

func TestRecordUint(t *testing.T) {
	record := signedRecord(t,
		"canonical", uint64(4096),
		"padded", []byte{0x00, 0x08},
		"zero", uint64(0),
		"toolong", []byte{1, 2, 3, 4, 5, 6, 7, 8, 9},
		"list", []uint64{1, 2},
	)

	tests := []struct {
		key    string
		want   uint64
		wantOK bool
	}{
		{"canonical", 4096, true},
		{"padded", 8, true},
		{"zero", 0, true},
		{"toolong", 0, false},
		{"list", 0, false},
		{"missing", 0, false},
	}

	for _, test := range tests {
		t.Run(test.key, func(t *testing.T) {
			got, ok := recordUint(record, test.key)
			if got != test.want || ok != test.wantOK {
				t.Errorf("recordUint(%q) = %d, %v; want %d, %v", test.key, got, ok, test.want, test.wantOK)
			}
		})
	}

	// A value that does not fit a port must not be truncated into one.
	if got := recordPort(signedRecord(t, "udp", uint64(70000)), "udp"); got != 0 {
		t.Errorf("recordPort(70000) = %d, want 0", got)
	}
}

func TestRecordClient(t *testing.T) {
	long := make([]byte, 130)
	for i := range long {
		long[i] = 'a'
	}

	tests := []struct {
		name    string
		entries []any
		want    string
	}{
		{"name and version", []any{"client", []string{"Nethermind", "v1.9.53"}}, "Nethermind/v1.9.53"},
		{"with build", []any{"client", []string{"reth", "v1.2.0", "abcdef"}}, "reth/v1.2.0/abcdef"},
		{"bare string", []any{"client", "besu"}, "besu"},
		{"control characters are dropped", []any{"client", []string{"a\x00b\n", "c\xff"}}, "ab/c"},
		{"absent", []any{"udp", uint16(1)}, ""},
		{"empty list", []any{"client", []string{}}, ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := recordClient(signedRecord(t, test.entries...)); got != test.want {
				t.Errorf("recordClient = %q, want %q", got, test.want)
			}
		})
	}

	got := recordClient(signedRecord(t, "client", []string{string(long)}))
	if len(got) != maxClientLabelLen {
		t.Errorf("long client label has %d characters, want it capped at %d", len(got), maxClientLabelLen)
	}
}

// newTestNode wraps a record in a discv5-backed node. The node is never
// pinged, so it needs no node database behind it.
func newTestNode(t *testing.T, record *enr.Record) *nodes.Node {
	t.Helper()

	v5, err := discv5node.New(record)
	if err != nil {
		t.Fatalf("new v5 node: %v", err)
	}

	return nodes.NewFromV5(v5, nil)
}

func TestNewNodeDataCL(t *testing.T) {
	eth2 := make([]byte, 16)
	copy(eth2[0:4], []byte{0xaa, 0xbb, 0xcc, 0xdd})
	copy(eth2[4:8], []byte{0x06, 0x00, 0x00, 0x00})
	binary.LittleEndian.PutUint64(eth2[8:16], 364032)

	record := signedRecord(t,
		"ip", net.IP{127, 0, 0, 1}, "udp", uint16(9000), "tcp", uint16(9000), "quic", uint16(9001),
		"ip6", net.ParseIP("2001:db8::10"), "udp6", uint16(9100),
		"eth2", eth2,
		"nfd", []byte{1, 2, 3, 4},
		"attnets", []byte{0x03, 0, 0, 0, 0, 0, 0, 0x80},
		"syncnets", []byte{0x01},
		"cgc", uint64(128),
		"client", []string{"Lighthouse", "v7.0.0"},
	)

	data := newNodeData(newTestNode(t, record), layerCL, "0xaabbccdd", nil)

	if data.NodeID == "" || data.PeerID == "" || data.ENR == "" {
		t.Fatalf("identity fields empty: %+v", data)
	}

	if data.Enode != "" {
		t.Errorf("Enode = %q, want it empty for a CL node", data.Enode)
	}

	if !data.HasForkData || data.ForkDigest != "0xaabbccdd" || !data.IsCurrentFork {
		t.Errorf("fork = %q (has=%v current=%v), want current 0xaabbccdd",
			data.ForkDigest, data.HasForkData, data.IsCurrentFork)
	}

	if data.ForkNext != 364032 || data.NextForkVersion != "0x06000000" || data.NextForkDigest != "0x01020304" {
		t.Errorf("next fork = %d / %q / %q", data.ForkNext, data.NextForkVersion, data.NextForkDigest)
	}

	if !data.HasAttnets || data.Attnets != 3 || !data.HasSyncnets || data.Syncnets != 1 {
		t.Errorf("attnets = %d (%v), syncnets = %d (%v), want 3 and 1",
			data.Attnets, data.HasAttnets, data.Syncnets, data.HasSyncnets)
	}

	if !data.HasCGC || data.CGC != 128 {
		t.Errorf("cgc = %d (%v), want 128", data.CGC, data.HasCGC)
	}

	if data.Client != "Lighthouse/v7.0.0" {
		t.Errorf("Client = %q", data.Client)
	}

	wantCaps := []string{"attnets", "cgc", "eth2", "nfd", "syncnets"}
	if !reflect.DeepEqual(data.Caps, wantCaps) {
		t.Errorf("Caps = %v, want %v", data.Caps, wantCaps)
	}

	if data.IP4 == nil || data.IP6 == nil {
		t.Fatalf("expected both families, got ip4=%+v ip6=%+v", data.IP4, data.IP6)
	}

	if data.IP4.Routable || data.IP4.Scope != scopeLoopback || !data.IP6.Routable {
		t.Errorf("scopes: ip4=%+v ip6=%+v", data.IP4, data.IP6)
	}

	if data.IP6.UDP != 9100 || data.IP6.TCP != 9000 || data.IP6.QUIC != 9001 {
		t.Errorf("ip6 ports = %+v, want udp6 9100 and the shared tcp/quic", data.IP6)
	}

	// Exactly the endpoint the node is contacted at carries the marker.
	if !data.AddrAdvertised || data.IP4.Dial == data.IP6.Dial {
		t.Errorf("contact %s:%d: advertised=%v ip4.Dial=%v ip6.Dial=%v",
			data.IP, data.Port, data.AddrAdvertised, data.IP4.Dial, data.IP6.Dial)
	}
}

func TestNewNodeDataCLWithoutNextFork(t *testing.T) {
	eth2 := make([]byte, 16)
	copy(eth2[0:4], []byte{0xaa, 0xbb, 0xcc, 0xdd})
	binary.LittleEndian.PutUint64(eth2[8:16], math.MaxUint64)

	record := signedRecord(t, "ip", net.IP{8, 8, 8, 8}, "udp", uint16(9000), "eth2", eth2)
	data := newNodeData(newTestNode(t, record), layerCL, "0x11223344", nil)

	if !data.HasForkData || data.IsCurrentFork {
		t.Errorf("fork has=%v current=%v, want a known but non-current fork",
			data.HasForkData, data.IsCurrentFork)
	}

	if data.ForkNext != 0 || data.NextForkVersion != "" {
		t.Errorf("next fork = %d / %q, want none for a far-future epoch",
			data.ForkNext, data.NextForkVersion)
	}

	if data.HasAttnets || data.HasSyncnets || data.HasCGC || data.Client != "" {
		t.Errorf("absent entries reported as present: %+v", data)
	}
}

func TestNewNodeDataEL(t *testing.T) {
	type forkID struct {
		Hash []byte
		Next uint64
	}

	record := signedRecord(t,
		"ip6", net.ParseIP("2001:db8::20"), "udp6", uint16(30303), "tcp6", uint16(30303),
		"eth", []forkID{{Hash: []byte{0xde, 0xad, 0xbe, 0xef}, Next: 1746612311}},
		"snap", []uint{},
	)

	data := newNodeData(newTestNode(t, record), layerEL, "0xdeadbeef", nil)

	if !data.HasForkData || data.ForkDigest != "0xdeadbeef" || !data.IsCurrentFork {
		t.Errorf("fork = %q (has=%v current=%v)", data.ForkDigest, data.HasForkData, data.IsCurrentFork)
	}

	if data.ForkNext != 1746612311 {
		t.Errorf("ForkNext = %d, want 1746612311", data.ForkNext)
	}

	if want := []string{"eth", "snap"}; !reflect.DeepEqual(data.Caps, want) {
		t.Errorf("Caps = %v, want %v", data.Caps, want)
	}

	if data.IP4 != nil || data.IP6 == nil || !data.IP6.Dial || data.IP6.TCP != 30303 {
		t.Errorf("endpoints: ip4=%+v ip6=%+v, want a dialed IPv6-only node", data.IP4, data.IP6)
	}

	if data.Enode == "" {
		t.Error("Enode is empty for an EL node")
	}

	if !data.HasV5 || data.HasV4 || data.ProtocolSupport != "v5" {
		t.Errorf("protocols: v4=%v v5=%v %q", data.HasV4, data.HasV5, data.ProtocolSupport)
	}
}

func TestFillContactAddr(t *testing.T) {
	advertised := func() NodeData {
		return NodeData{
			IP4: &NodeEndpoint{IP: "127.0.0.1", UDP: 30303},
			IP6: &NodeEndpoint{IP: "2001:db8::10", UDP: 30303},
		}
	}

	t.Run("matches the ipv6 endpoint", func(t *testing.T) {
		data := advertised()
		fillContactAddr(&data, &net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: 30303}, false, 0)

		if !data.AddrAdvertised || data.IP4.Dial || !data.IP6.Dial {
			t.Errorf("advertised=%v ip4.Dial=%v ip6.Dial=%v", data.AddrAdvertised, data.IP4.Dial, data.IP6.Dial)
		}
	})

	t.Run("ipv4 in its 16 byte form matches the ipv4 endpoint", func(t *testing.T) {
		data := advertised()
		fillContactAddr(&data, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 30303}, false, 0)

		if data.IP != "127.0.0.1" || !data.IP4.Dial || data.IP6.Dial {
			t.Errorf("IP=%q ip4.Dial=%v ip6.Dial=%v", data.IP, data.IP4.Dial, data.IP6.Dial)
		}
	})

	t.Run("address the record does not advertise", func(t *testing.T) {
		data := advertised()
		fillContactAddr(&data, &net.UDPAddr{IP: net.IP{203, 0, 113, 7}, Port: 40000}, false, 0)

		if data.AddrAdvertised || data.IP4.Dial || data.IP6.Dial {
			t.Errorf("advertised=%v ip4.Dial=%v ip6.Dial=%v", data.AddrAdvertised, data.IP4.Dial, data.IP6.Dial)
		}

		if data.IP != "203.0.113.7" || data.Port != 40000 {
			t.Errorf("contact = %s:%d", data.IP, data.Port)
		}
	})

	t.Run("same address on another port is not the advertised endpoint", func(t *testing.T) {
		data := advertised()
		fillContactAddr(&data, &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 30304}, false, 0)

		if data.AddrAdvertised || data.IP4.Dial {
			t.Errorf("advertised=%v ip4.Dial=%v", data.AddrAdvertised, data.IP4.Dial)
		}
	})

	t.Run("node without a record gets its contact address as endpoint", func(t *testing.T) {
		var data NodeData
		fillContactAddr(&data, &net.UDPAddr{IP: net.IP{10, 0, 0, 5}, Port: 30303}, true, 30304)

		want := &NodeEndpoint{IP: "10.0.0.5", UDP: 30303, TCP: 30304, Scope: scopePrivate, Dial: true}
		if !reflect.DeepEqual(data.IP4, want) || data.IP6 != nil || !data.AddrAdvertised {
			t.Errorf("ip4=%+v ip6=%+v advertised=%v", data.IP4, data.IP6, data.AddrAdvertised)
		}
	})

	t.Run("no address", func(t *testing.T) {
		data := advertised()
		fillContactAddr(&data, nil, false, 0)

		if data.IP != "" || data.AddrAdvertised {
			t.Errorf("IP=%q advertised=%v", data.IP, data.AddrAdvertised)
		}
	})
}
