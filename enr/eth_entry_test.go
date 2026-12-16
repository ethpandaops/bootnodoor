package enr

import (
	"crypto/ecdsa"
	"net"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

func ethRecord(t *testing.T, key *ecdsa.PrivateKey, eth interface{}) *Record {
	t.Helper()

	rec := New()
	if err := rec.Set("ip", net.IPv4(203, 0, 113, 1).To4()); err != nil {
		t.Fatalf("set ip: %v", err)
	}
	if err := rec.Set("udp", uint16(30303)); err != nil {
		t.Fatalf("set udp: %v", err)
	}
	if err := rec.Set("eth", eth); err != nil {
		t.Fatalf("set eth: %v", err)
	}
	rec.SetSeq(1)
	if err := rec.Sign(key); err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Round-trip through the wire form: decoded values are what Eth() sees for
	// records received from peers.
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

func TestEthEntryForms(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	type forkEntry struct {
		Hash []byte
		Next uint64
	}

	// RLP of [[0x4d993062, 0]].
	listRLP := []byte{0xc7, 0xc6, 0x84, 0x4d, 0x99, 0x30, 0x62, 0x80}

	tests := []struct {
		name   string
		eth    interface{}
		wantOK bool
	}{
		{
			name:   "fork list",
			eth:    []forkEntry{{Hash: []byte{0x4d, 0x99, 0x30, 0x62}}},
			wantOK: true,
		},
		{
			// reth publishes this after a fork transition updates its record.
			name:   "fork list wrapped in a byte string",
			eth:    listRLP,
			wantOK: true,
		},
		{name: "byte string that is not a fork list", eth: []byte{0x01, 0x02}},
		{name: "wrapped empty list", eth: []byte{0xc0}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			forks, ok := ethRecord(t, key, tt.eth).Eth()
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if got := forks[0].ForkID; got != [4]byte{0x4d, 0x99, 0x30, 0x62} {
				t.Fatalf("fork hash = %x, want 4d993062", got)
			}
			if forks[0].NextForkEpoch != 0 {
				t.Fatalf("fork next = %d, want 0", forks[0].NextForkEpoch)
			}
		})
	}
}
