package enr

import (
	"net"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

// endpointRecord builds a signed record from exactly the given entries,
// round-tripped through the wire form.
func endpointRecord(t *testing.T, fields map[string]interface{}) *Record {
	t.Helper()

	rec := New()
	for k, v := range fields {
		if err := rec.Set(k, v); err != nil {
			t.Fatalf("set %s: %v", k, err)
		}
	}
	rec.SetSeq(1)

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if err := rec.Sign(key); err != nil {
		t.Fatalf("sign: %v", err)
	}

	raw, err := rec.EncodeRLPBytes()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	decoded := &Record{}
	if err := decoded.DecodeRLPBytes(raw); err != nil {
		t.Fatalf("decode: %v", err)
	}

	return decoded
}

// A record may carry an address per family. The endpoint must be the most
// global one, with IPv4 winning a tie, and the port must stay paired with its
// family. go-ethereum with a static IPv6 and no known IPv4 publishes
// ip=127.0.0.1 next to a global ip6; picking ip there makes it unreachable.
func TestUDPEndpointPicksMostGlobalAddress(t *testing.T) {
	loop4 := net.IPv4(127, 0, 0, 1).To4()
	priv4 := net.IPv4(10, 0, 0, 5).To4()
	glob4 := net.IPv4(203, 0, 113, 7).To4()
	glob6 := net.ParseIP("2001:db8::7")
	ula6 := net.ParseIP("fd00::7")
	link6 := net.ParseIP("fe80::7")

	tests := []struct {
		name     string
		fields   map[string]interface{}
		wantIP   net.IP
		wantPort int
		wantWAN  bool
	}{
		{"ip4 only", map[string]interface{}{"ip": glob4, "udp": uint16(30303)}, glob4, 30303, true},
		{"ip6 only with udp6", map[string]interface{}{"ip6": glob6, "udp6": uint16(9001)}, glob6, 9001, true},
		{"ip6 only shares udp", map[string]interface{}{"ip6": glob6, "udp": uint16(30303)}, glob6, 30303, true},
		{"loopback ip4, global ip6", map[string]interface{}{"ip": loop4, "ip6": glob6, "udp": uint16(30303)}, glob6, 30303, true},
		{"private ip4, global ip6 with udp6", map[string]interface{}{"ip": priv4, "ip6": glob6, "udp": uint16(30303), "udp6": uint16(9001)}, glob6, 9001, true},
		{"global ip4, global ip6", map[string]interface{}{"ip": glob4, "ip6": glob6, "udp": uint16(30303), "udp6": uint16(9001)}, glob4, 30303, true},
		{"global ip4, link-local ip6", map[string]interface{}{"ip": glob4, "ip6": link6, "udp": uint16(30303)}, glob4, 30303, true},
		{"private ip4, ula ip6", map[string]interface{}{"ip": priv4, "ip6": ula6, "udp": uint16(30303)}, priv4, 30303, false},
		{"loopback ip4 only", map[string]interface{}{"ip": loop4, "udp": uint16(30303)}, loop4, 30303, false},
		{"no port", map[string]interface{}{"ip": glob4}, nil, 0, true},
		{"no address", map[string]interface{}{"udp": uint16(30303)}, nil, 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := endpointRecord(t, tt.fields)

			got := rec.UDPEndpoint()
			switch {
			case tt.wantIP == nil && got != nil:
				t.Errorf("UDPEndpoint() = %v, want nil", got)
			case tt.wantIP != nil && got == nil:
				t.Errorf("UDPEndpoint() = nil, want %v:%d", tt.wantIP, tt.wantPort)
			case tt.wantIP != nil && (!got.IP.Equal(tt.wantIP) || got.Port != tt.wantPort):
				t.Errorf("UDPEndpoint() = %v, want %v:%d", got, tt.wantIP, tt.wantPort)
			}

			if wan := rec.HasWANAddress(); wan != tt.wantWAN {
				t.Errorf("HasWANAddress() = %v, want %v", wan, tt.wantWAN)
			}
		})
	}
}

// The LAN filter must judge a record by its most global address, not by ip
// alone.
func TestLANAwareResponseFilterConsidersBothFamilies(t *testing.T) {
	filter := LANAwareResponseFilter()
	wan := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 30303}

	dual := endpointRecord(t, map[string]interface{}{
		"ip": net.IPv4(127, 0, 0, 1).To4(), "ip6": net.ParseIP("2001:db8::7"), "udp": uint16(30303),
	})
	if !filter(wan, dual) {
		t.Error("record with a global ip6 was withheld from a WAN requester")
	}

	local := endpointRecord(t, map[string]interface{}{
		"ip": net.IPv4(127, 0, 0, 1).To4(), "udp": uint16(30303),
	})
	if filter(wan, local) {
		t.Error("loopback-only record was served to a WAN requester")
	}
}
