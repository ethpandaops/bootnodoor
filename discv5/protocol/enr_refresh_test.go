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

// captureTransport records where packets were sent.
type captureTransport struct {
	sent chan *net.UDPAddr
}

func (c *captureTransport) SendTo(_ []byte, to *net.UDPAddr) error {
	c.sent <- to
	return nil
}

func (c *captureTransport) Send(_ []byte, to *net.UDPAddr, _ *net.UDPAddr) error {
	c.sent <- to
	return nil
}

// A peer that has not learned its external address yet advertises one we cannot
// reach (go-ethereum and erigon start out on 127.0.0.1). The refresh that would
// replace that record must therefore go to the address the peer was just heard
// from, or the stale record is never replaced.
func TestRequestENRUpdateTargetsAuthenticatedSource(t *testing.T) {
	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)

	localKey := generateKey(t)
	local, err := node.New(signedRecord(t, localKey, 1, nil))
	if err != nil {
		t.Fatalf("local node: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tr := &captureTransport{sent: make(chan *net.UDPAddr, 1)}
	h := NewHandler(ctx, HandlerConfig{
		LocalNode:      local,
		PrivateKey:     localKey,
		Sessions:       session.NewCache(8, time.Minute, logger),
		RequestTimeout: time.Second,
		Logger:         logger,
	})
	h.SetTransport(tr)

	remote, err := node.New(signedRecord(t, generateKey(t), 1, map[string]interface{}{
		"ip": net.IPv4(127, 0, 0, 1),
	}))
	if err != nil {
		t.Fatalf("remote node: %v", err)
	}

	tests := []struct {
		name string
		from *net.UDPAddr
		want *net.UDPAddr
	}{
		{
			name: "source differs from advertised endpoint",
			from: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 30303},
			want: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 30303},
		},
		{
			name: "no source falls back to advertised endpoint",
			from: nil,
			want: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 30303},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h.requestENRUpdate(remote, tt.from)

			select {
			case got := <-tr.sent:
				if !got.IP.Equal(tt.want.IP) || got.Port != tt.want.Port {
					t.Fatalf("refresh sent to %v, want %v", got, tt.want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no refresh request was sent")
			}
		})
	}
}

func TestPongRecipientIPWidth(t *testing.T) {
	tests := []struct {
		name string
		ip   net.IP
		want int
	}{
		{name: "four byte ipv4", ip: net.IP{203, 0, 113, 9}, want: net.IPv4len},
		{name: "mapped ipv4 from the socket", ip: net.IPv4(203, 0, 113, 9), want: net.IPv4len},
		{name: "ipv6", ip: net.ParseIP("2001:db8::1"), want: net.IPv6len},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := pongRecipientIP(tt.ip)
			if len(got) != tt.want {
				t.Fatalf("len = %d, want %d", len(got), tt.want)
			}
			if !got.Equal(tt.ip) {
				t.Fatalf("address changed: got %v, want %v", got, tt.ip)
			}
		})
	}
}
