package session

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/ethpandaops/bootnodoor/discv5/node"
	"github.com/sirupsen/logrus"
)

func quietCache(t *testing.T, maxSessions int) *Cache {
	t.Helper()
	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	return NewCache(maxSessions, time.Hour, logger)
}

func testSession(id byte, addr *net.UDPAddr) *Session {
	var nodeID node.ID
	nodeID[0] = id
	keys := &SessionKeys{
		InitiatorKey: []byte("0123456789abcdef"),
		RecipientKey: []byte("fedcba9876543210"),
	}
	return NewSession(nodeID, addr, keys, false, time.Hour)
}

// Replacing an existing session frees no slot, so it must not evict anyone.
// Handshake recovery replaces a retained session by node ID; evicting on that
// path would drop an unrelated live peer and leave the cache below capacity.
func TestPutReplacingDoesNotEvict(t *testing.T) {
	cache := quietCache(t, 2)
	addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 30303}

	first := testSession(1, addr)
	second := testSession(2, addr)
	cache.Put(first)
	cache.Put(second)

	if cache.Count() != 2 {
		t.Fatalf("Count = %d after filling, want 2", cache.Count())
	}

	// Recovery touches the stale entry, then replaces it with fresh keys.
	cache.Get(first.RemoteID)
	cache.Put(testSession(1, addr))

	if cache.Count() != 2 {
		t.Errorf("Count = %d after replacing an existing session, want 2", cache.Count())
	}
	if cache.Get(second.RemoteID) == nil {
		t.Error("replacing one session evicted an unrelated peer")
	}
}

// Adding a genuinely new session at capacity must still evict, or the cache
// would grow without bound.
func TestPutNewAtCapacityEvicts(t *testing.T) {
	cache := quietCache(t, 2)
	addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 30303}

	cache.Put(testSession(1, addr))
	cache.Put(testSession(2, addr))
	cache.Put(testSession(3, addr))

	if cache.Count() > 2 {
		t.Fatalf("Count = %d, want the cache bounded at 2", cache.Count())
	}
}

func TestConfirmReplyOnlyOnceForInitiator(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 30303}
	initiator := NewSession(node.ID{1}, addr, &SessionKeys{}, true, time.Hour)
	if !initiator.ConfirmReply() {
		t.Fatal("first reply on an initiator session is not confirmed")
	}
	if initiator.ConfirmReply() {
		t.Fatal("second reply is confirmed again")
	}
	if testSession(2, addr).ConfirmReply() {
		t.Fatal("recipient session confirms a reply")
	}
}

// The address index must follow every way a session enters, moves or leaves the cache,
// or GetByAddr would return a session that no longer holds that address.
func TestGetByAddrFollowsIndex(t *testing.T) {
	cache := quietCache(t, 4)
	a := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 30303}
	b := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 30303}

	s1 := testSession(1, a)
	cache.Put(s1)
	if got := cache.GetByAddr(a); got != s1 {
		t.Fatal("session not found by its address")
	}

	cache.UpdateAddr(s1, b)
	if cache.GetByAddr(a) != nil {
		t.Fatal("old address still finds the moved session")
	}
	if got := cache.GetByAddr(b); got != s1 {
		t.Fatal("moved session not found by its new address")
	}

	s2 := testSession(2, b)
	cache.Put(s2)
	cache.Delete(s2.RemoteID)
	if got := cache.GetByAddr(b); got != s1 {
		t.Fatal("deleting one identity at a shared address hid the other")
	}
	s1.LastUsed = time.Now().Add(-time.Hour)
	cache.Put(s2)
	if got := cache.GetByAddr(b); got != s2 {
		t.Fatal("shared address did not return the most recently used session")
	}
	cache.Delete(s1.RemoteID)

	cache.Delete(s2.RemoteID)
	if cache.GetByAddr(b) != nil {
		t.Fatal("deleted session still found by address")
	}
}

func TestEvictionDropsAddressAndOldestSession(t *testing.T) {
	cache := quietCache(t, 2)
	addr := func(i byte) *net.UDPAddr { return &net.UDPAddr{IP: net.IPv4(198, 51, 100, i), Port: 30303} }

	old := testSession(1, addr(1))
	old.LastUsed = time.Now().Add(-time.Hour)
	cache.Put(old)
	cache.Put(testSession(2, addr(2)))
	cache.Put(testSession(3, addr(3)))

	if cache.Get(old.RemoteID) != nil {
		t.Fatal("eviction kept the least recently used session")
	}
	if cache.GetByAddr(addr(1)) != nil {
		t.Fatal("evicted session still found by address")
	}
	if cache.Count() != 2 {
		t.Fatalf("count = %d, want 2", cache.Count())
	}
}

func TestCleanupExpiredDropsAddress(t *testing.T) {
	cache := quietCache(t, 4)
	addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 30303}
	var id node.ID
	id[0] = 1
	cache.Put(NewSession(id, addr, &SessionKeys{}, false, -time.Second))

	if n := cache.CleanupExpired(); n != 1 {
		t.Fatalf("CleanupExpired = %d, want 1", n)
	}
	if len(cache.byAddr) != 0 {
		t.Fatal("expired session left an address index entry")
	}
}

// Two identities can share one address. A WHOAREYOU must reach the session that
// sent the nonce it quotes, even when the other one was used more recently.
func TestGetBySentNonceSharedAddress(t *testing.T) {
	cache := quietCache(t, 4)
	addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 30303}
	a, b := testSession(1, addr), testSession(2, addr)
	cache.Put(a)
	cache.Put(b)
	a.RecordSentNonce([]byte("nonce-for-a!"))
	b.RecordSentNonce([]byte("nonce-for-b!"))
	b.Touch()

	if got, _ := cache.GetBySentNonce(addr, []byte("nonce-for-a!")); got != a {
		t.Fatal("WHOAREYOU for a did not find a")
	}
	if got, atAddr := cache.GetBySentNonce(addr, []byte("never-sent!!")); got != nil || !atAddr {
		t.Fatalf("unknown nonce: got %v, atAddr %v; want nil, true", got, atAddr)
	}
	other := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 30303}
	if _, atAddr := cache.GetBySentNonce(other, []byte("nonce-for-a!")); atAddr {
		t.Fatal("address without sessions reported a session")
	}
}

// BenchmarkCache measures Put into a full cache, which evicts one session, and GetByAddr.
func BenchmarkCache(b *testing.B) {
	for _, n := range []int{1024, 32768} {
		fill := func() (*Cache, []*Session) {
			logger := logrus.New()
			logger.SetLevel(logrus.PanicLevel)
			cache := NewCache(n, time.Hour, logger)
			sessions := make([]*Session, 2*n)
			for i := range sessions {
				var id node.ID
				binary.BigEndian.PutUint32(id[:], uint32(i))
				addr := &net.UDPAddr{IP: net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)), Port: 30303}
				sessions[i] = NewSession(id, addr, &SessionKeys{}, false, time.Hour)
			}
			for _, s := range sessions[:n] {
				cache.Put(s)
			}
			return cache, sessions
		}
		b.Run(fmt.Sprintf("PutFull/n=%d", n), func(b *testing.B) {
			cache, _ := fill()
			addr := &net.UDPAddr{IP: net.IPv4(10, 255, 0, 1), Port: 30303}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				// A new node ID on every Put, so each one evicts. Building the session is
				// part of the measured time, before and after.
				var id node.ID
				binary.BigEndian.PutUint64(id[:], uint64(2*n+i))
				cache.Put(NewSession(id, addr, &SessionKeys{}, false, time.Hour))
			}
		})
		b.Run(fmt.Sprintf("GetByAddr/n=%d", n), func(b *testing.B) {
			cache, sessions := fill()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				cache.GetByAddr(sessions[i%n].Addr())
			}
		})
	}
}
