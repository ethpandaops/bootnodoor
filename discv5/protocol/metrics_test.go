package protocol

import (
	"testing"
	"time"

	"github.com/ethpandaops/bootnodoor/discv5/node"
)

func TestPeerWindowsReturningPeer(t *testing.T) {
	start := time.Unix(0, 0)
	p := newPeerWindows(start)
	var a, b node.ID
	a[0], b[0] = 1, 2

	if returning, finished := p.observe(a, start); returning || finished != -1 {
		t.Fatalf("first sighting = (%v, %d), want (false, -1)", returning, finished)
	}
	if returning, _ := p.observe(a, start.Add(time.Hour)); !returning {
		t.Fatal("repeat in the same window is not returning")
	}
	p.observe(b, start.Add(time.Hour))

	returning, finished := p.observe(a, start.Add(peerWindow))
	if !returning || finished != 2 {
		t.Fatalf("next window = (%v, %d), want (true, 2)", returning, finished)
	}

	if returning, finished := p.observe(b, start.Add(peerWindow+time.Hour)); !returning || finished != -1 {
		t.Fatalf("peer from the previous window = (%v, %d), want (true, -1)", returning, finished)
	}
}

func TestPeerWindowsForgetsAfterIdleGap(t *testing.T) {
	start := time.Unix(0, 0)
	p := newPeerWindows(start)
	var a node.ID
	a[0] = 1
	p.observe(a, start)

	returning, finished := p.observe(a, start.Add(2*peerWindow))
	if returning || finished != 0 {
		t.Fatalf("after an empty window = (%v, %d), want (false, 0)", returning, finished)
	}
}

// Windows are fixed intervals: a late handshake does not start a new 6h window of its own.
func TestPeerWindowsStayAligned(t *testing.T) {
	start := time.Unix(0, 0)
	p := newPeerWindows(start)
	var a, b node.ID
	a[0], b[0] = 1, 2
	p.observe(a, start)
	p.observe(b, start.Add(peerWindow+5*time.Hour))

	if returning, finished := p.observe(a, start.Add(2*peerWindow+4*time.Hour)); returning || finished != 1 {
		t.Fatalf("peer from two windows back = (%v, %d), want (false, 1)", returning, finished)
	}
}

func TestPeerWindowsLimit(t *testing.T) {
	start := time.Unix(0, 0)
	p := newPeerWindows(start)
	for i := range peerWindowLimit + 10 {
		var id node.ID
		id[0], id[1], id[2] = byte(i), byte(i>>8), byte(i>>16)
		p.observe(id, start)
	}
	if got := len(p.current); got != peerWindowLimit {
		t.Fatalf("window size = %d, want %d", got, peerWindowLimit)
	}
}
