package transport

import (
	"net"
	"testing"

	"github.com/sirupsen/logrus"
)

// The socket's bind address decides which families it can send to; callers use
// this to avoid addressing a peer at an endpoint the socket has no route to.
func TestSupportsAddr(t *testing.T) {
	logger := logrus.New()
	logger.SetLevel(logrus.ErrorLevel)

	v4 := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 30303}
	v6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 30303}

	// "0.0.0.0" is deliberately absent: Go opens the IPv4 wildcard as a
	// dual-stack socket where the platform allows it, so its answer depends
	// on the host.
	tests := []struct {
		name   string
		listen string
		want4  bool
		want6  bool
	}{
		{"ipv4 address", "127.0.0.1:0", true, false},
		{"ipv6 wildcard", "[::]:0", true, true},
		{"ipv6 address", "[::1]:0", false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr, err := NewUDPTransport(&Config{ListenAddr: tt.listen, Logger: logger})
			if err != nil {
				t.Skipf("cannot listen on %s: %v", tt.listen, err)
			}
			defer tr.Close()

			if got := tr.SupportsAddr(v4); got != tt.want4 {
				t.Errorf("SupportsAddr(ipv4) = %v, want %v", got, tt.want4)
			}
			if got := tr.SupportsAddr(v6); got != tt.want6 {
				t.Errorf("SupportsAddr(ipv6) = %v, want %v", got, tt.want6)
			}
			if tr.SupportsAddr(nil) {
				t.Error("SupportsAddr(nil) = true")
			}
		})
	}
}
