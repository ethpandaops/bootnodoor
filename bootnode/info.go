package bootnode

import (
	"time"

	"github.com/ethpandaops/bootnodoor/transport"
)

// Socket describes one UDP socket the service listens on.
type Socket struct {
	// Addr is the local address the socket is bound to.
	Addr string
	// Family is "IPv4", "IPv6" or "IPv4 + IPv6" for a dual-stack socket.
	Family string
	// Layers names the identities using the socket: "EL", "CL" or "EL + CL".
	Layers string
}

// Info is the static configuration the web UI reports next to the live
// counters.
type Info struct {
	Sockets []Socket

	HasEL              bool
	HasCL              bool
	Discv4             bool
	Discv5             bool
	ServeAll           bool
	SeparateIdentities bool

	// IPDiscovery reports whether peer-reported addresses may update the
	// advertised endpoints; the Pinned flags mark a family whose address was
	// configured explicitly and is therefore never changed by discovery.
	IPDiscovery bool
	IPv4Pinned  bool
	IPv6Pinned  bool

	MaxActiveNodes  int
	MaxNodesPerIP   int
	MaxNodeAge      time.Duration
	MaxFailures     int
	PingInterval    time.Duration
	SessionLifetime time.Duration
	// MaxSessions is the session cache limit of each discv5 identity.
	MaxSessions int

	// ELGenesisTime is the configured EL genesis timestamp (0 if unknown).
	ELGenesisTime uint64
}

// Info returns the service's configuration as reported by the web UI.
func (s *Service) Info() Info {
	info := Info{
		HasEL:              s.config.HasEL(),
		HasCL:              s.config.HasCL(),
		Discv4:             s.config.EnableDiscv4,
		Discv5:             s.config.EnableDiscv5,
		ServeAll:           s.config.ServeAll,
		SeparateIdentities: s.HasSeparateIdentities(),
		IPDiscovery:        s.config.EnableIPDiscovery,
		IPv4Pinned:         s.config.ENRIPProvided,
		IPv6Pinned:         s.config.ENRIP6Provided,
		MaxActiveNodes:     s.config.MaxActiveNodes,
		MaxNodesPerIP:      s.config.MaxNodesPerIP,
		MaxNodeAge:         s.config.MaxNodeAge,
		MaxFailures:        s.config.MaxFailures,
		PingInterval:       s.config.PingInterval,
		SessionLifetime:    s.config.SessionLifetime,
		MaxSessions:        s.config.MaxSessions,
		ELGenesisTime:      s.config.ELGenesisTime,
	}

	seen := make(map[*transport.UDPTransport]int, len(s.identities))

	for _, id := range s.identities {
		if id.transport == nil {
			continue
		}

		layers := id.layerNames()

		if idx, ok := seen[id.transport]; ok {
			info.Sockets[idx].Layers += " + " + layers
			continue
		}

		seen[id.transport] = len(info.Sockets)
		local := id.transport.LocalAddr()

		// Mirrors UDPTransport.SupportsAddr: an IPv4 bind reaches IPv4 only, a
		// specific IPv6 bind IPv6 only, and the IPv6 wildcard is dual-stack.
		family := "IPv6"

		switch {
		case local.IP.To4() != nil:
			family = "IPv4"
		case local.IP == nil || local.IP.IsUnspecified():
			family = "IPv4 + IPv6"
		}

		info.Sockets = append(info.Sockets, Socket{
			Addr:   local.String(),
			Family: family,
			Layers: layers,
		})
	}

	return info
}

// layerNames names the layers an identity serves.
func (id *identity) layerNames() string {
	switch {
	case id.servesEL && id.servesCL:
		return "EL + CL"
	case id.servesCL:
		return "CL"
	default:
		return "EL"
	}
}
