package protocol

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/ethpandaops/bootnodoor/discv5/node"
	"github.com/ethpandaops/bootnodoor/discv5/session"
)

// ipv4OnlyTransport is a capture transport whose socket only reaches IPv4.
type ipv4OnlyTransport struct {
	captureTransport
}

func (*ipv4OnlyTransport) SupportsAddr(addr *net.UDPAddr) bool {
	return addr != nil && addr.IP.To4() != nil
}

// A bootnode bound to IPv4 cannot send to a peer whose record only advertises
// a usable IPv6 endpoint. Requests to it must go to the address its session
// was authenticated at; otherwise every liveness and protocol probe fails and
// the peer is dropped although it is talking to us.
func TestRequestAddrFallsBackToSessionAddress(t *testing.T) {
	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)

	localKey := generateKey(t)
	local, err := node.New(signedRecord(t, localKey, 1, nil))
	if err != nil {
		t.Fatalf("local node: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sessions := session.NewCache(8, time.Minute, logger)
	h := NewHandler(ctx, HandlerConfig{
		LocalNode:      local,
		PrivateKey:     localKey,
		Sessions:       sessions,
		RequestTimeout: time.Second,
		Logger:         logger,
	})

	advertised6 := net.ParseIP("2001:db8::7")
	sessionAddr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 30303}

	// What go-ethereum publishes with a static IPv6 and no known IPv4.
	v6Peer, err := node.New(signedRecord(t, generateKey(t), 1, map[string]interface{}{
		"ip":  net.IPv4(127, 0, 0, 1),
		"ip6": advertised6,
	}))
	if err != nil {
		t.Fatalf("v6 peer: %v", err)
	}
	v4Peer, err := node.New(signedRecord(t, generateKey(t), 1, nil))
	if err != nil {
		t.Fatalf("v4 peer: %v", err)
	}

	if got := v6Peer.Addr(); !got.IP.Equal(advertised6) {
		t.Fatalf("v6 peer endpoint = %v, want the global ip6", got)
	}

	keys := &session.SessionKeys{InitiatorKey: make([]byte, 16), RecipientKey: make([]byte, 16)}
	withSession := func(n *node.Node) {
		sessions.Put(session.NewSession(n.ID(), sessionAddr, keys, false, time.Minute))
	}

	t.Run("dual-stack socket uses the advertised endpoint", func(t *testing.T) {
		h.SetTransport(&captureTransport{sent: make(chan *net.UDPAddr, 1)})
		withSession(v6Peer)

		if got := h.requestAddr(v6Peer); !got.IP.Equal(advertised6) {
			t.Errorf("requestAddr = %v, want advertised %v", got, advertised6)
		}
	})

	h.SetTransport(&ipv4OnlyTransport{captureTransport{sent: make(chan *net.UDPAddr, 1)}})

	t.Run("ipv4 socket falls back to the session address", func(t *testing.T) {
		withSession(v6Peer)

		if got := h.requestAddr(v6Peer); got.String() != sessionAddr.String() {
			t.Errorf("requestAddr = %v, want session address %v", got, sessionAddr)
		}
	})

	t.Run("ipv4 socket keeps a reachable advertised endpoint", func(t *testing.T) {
		withSession(v4Peer)

		if got, want := h.requestAddr(v4Peer), v4Peer.Addr(); got.String() != want.String() {
			t.Errorf("requestAddr = %v, want advertised %v", got, want)
		}
	})

	t.Run("no session leaves the advertised endpoint", func(t *testing.T) {
		sessions.Delete(v6Peer.ID())

		if got := h.requestAddr(v6Peer); !got.IP.Equal(advertised6) {
			t.Errorf("requestAddr = %v, want advertised %v", got, advertised6)
		}
	})

	t.Run("ping is sent to the session address", func(t *testing.T) {
		tr := &ipv4OnlyTransport{captureTransport{sent: make(chan *net.UDPAddr, 1)}}
		h.SetTransport(tr)
		withSession(v6Peer)

		if _, err := h.SendPing(v6Peer); err != nil {
			t.Fatalf("SendPing: %v", err)
		}

		select {
		case to := <-tr.sent:
			if to.String() != sessionAddr.String() {
				t.Errorf("PING sent to %v, want %v", to, sessionAddr)
			}
		case <-time.After(time.Second):
			t.Fatal("no PING was sent")
		}
	})

	// A dual-stack socket accepts the IPv6 endpoint, but the host may have no
	// working route to it. The timed-out PING must be repeated at the session
	// address before the peer is reported unreachable.
	t.Run("failed ping is repeated at the session address", func(t *testing.T) {
		tr := &captureTransport{sent: make(chan *net.UDPAddr, 2)}
		h.SetTransport(tr)
		withSession(v6Peer)

		respChan, err := h.SendPing(v6Peer)
		if err != nil {
			t.Fatalf("SendPing: %v", err)
		}

		want := []string{(&net.UDPAddr{IP: advertised6, Port: 30303}).String(), sessionAddr.String()}
		for i, w := range want {
			select {
			case to := <-tr.sent:
				if to.String() != w {
					t.Errorf("PING %d sent to %v, want %v", i+1, to, w)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("PING %d was not sent", i+1)
			}
		}

		select {
		case resp := <-respChan:
			if resp == nil || resp.Error == nil {
				t.Errorf("response = %+v, want the retry's timeout", resp)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no response was delivered")
		}
	})
}
