package handlers

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/bits"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/ethpandaops/bootnodoor/enr"
	"github.com/ethpandaops/bootnodoor/nodes"
	"github.com/ethpandaops/bootnodoor/webui/server"
)

const (
	// nodeAliveWindow is how recently a node must have been seen to count as alive.
	nodeAliveWindow = 5 * time.Minute

	// maxClientLabelLen bounds the client string taken from a peer's record.
	maxClientLabelLen = 96

	layerEL = "el"
	layerCL = "cl"
)

// Address scopes reported for an advertised endpoint. Everything except
// scopeGlobal is unreachable from the public internet.
const (
	scopeGlobal      = "global"
	scopeLoopback    = "loopback"
	scopePrivate     = "private"
	scopeLinkLocal   = "link-local"
	scopeCGNAT       = "cgnat"
	scopeUnspecified = "unspecified"
	scopeMulticast   = "multicast"
	scopeInvalid     = "invalid"
)

// cgnatPrefix is the RFC 6598 shared address space used by carrier-grade NAT.
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// standardENRKeys are the identity and endpoint keys every record may carry;
// anything else is reported as a capability of the node.
var standardENRKeys = map[string]struct{}{
	"id": {}, "secp256k1": {},
	"ip": {}, "ip6": {},
	"udp": {}, "udp6": {},
	"tcp": {}, "tcp6": {},
	"quic": {}, "quic6": {},
}

// NodeEndpoint is one address family a node advertises in its record. Unset
// optional fields are left out of the JSON form to keep list refreshes small.
type NodeEndpoint struct {
	IP       string // Textual address ("0x.." hex when the entry is malformed)
	Name     string `json:",omitempty"` // Operator-configured display name for the IP (may be empty)
	UDP      int    // Discovery port for this family (0 if not advertised)
	TCP      int    `json:",omitempty"` // RLPx / libp2p TCP port for this family (0 if not advertised)
	QUIC     int    `json:",omitempty"` // libp2p QUIC port for this family (0 if not advertised)
	Scope    string // One of the scope* constants
	Routable bool   // True if the address is globally routable
	Dial     bool   // True if this is the endpoint the bootnode talks to
}

// NodeData is one row of the EL or CL node list.
type NodeData struct {
	NodeID string // Hex node ID (keccak256 of the public key)
	PeerID string // libp2p peer ID

	// IP, Name and Port describe the address the bootnode contacts the node
	// at. AddrAdvertised reports whether the record advertises that address.
	IP             string
	Name           string `json:",omitempty"`
	Port           int
	AddrAdvertised bool

	IP4 *NodeEndpoint // Advertised IPv4 endpoint (nil if none)
	IP6 *NodeEndpoint // Advertised IPv6 endpoint (nil if none)

	Enode   string   `json:",omitempty"` // enode:// URL (EL only)
	ENR     string   // Base64 record
	ENRSeq  uint64   // Record sequence number
	ENRKeys []string // All keys of the record, sorted
	Caps    []string `json:",omitempty"` // Record keys beyond identity and endpoints, sorted
	Client  string   `json:",omitempty"` // EIP-7636 client string, if the record carries one

	FirstSeen    time.Time
	LastSeen     time.Time
	SuccessCount int
	FailureCount int
	IsAlive      bool
	Score        float64
	AvgRTT       time.Duration

	ForkDigest      string // EL fork hash / CL fork digest
	HasForkData     bool
	IsCurrentFork   bool
	ForkNext        uint64 `json:",omitempty"` // EL: next fork block or time; CL: next fork epoch (0 = none)
	NextForkVersion string `json:",omitempty"` // CL: next fork version
	NextForkDigest  string `json:",omitempty"` // CL: next fork digest ("nfd")

	HasV4           bool   // Supports discv4 protocol
	HasV5           bool   // Supports discv5 protocol
	ProtocolSupport string // Human-readable protocol support string

	HasAttnets  bool   `json:",omitempty"`
	Attnets     int    `json:",omitempty"` // Number of attestation subnets subscribed
	HasSyncnets bool   `json:",omitempty"`
	Syncnets    int    `json:",omitempty"` // Number of sync committee subnets subscribed
	HasCGC      bool   `json:",omitempty"`
	CGC         uint64 `json:",omitempty"` // Custody group count
}

// NodeListPageData is the data for the EL and CL node list pages.
type NodeListPageData struct {
	Layer             string // layerEL or layerCL
	TotalNodes        int
	ActiveNodes       int
	InactiveNodes     int
	AliveNodes        int
	DeadNodes         int
	IPv6Nodes         int // Nodes advertising an IPv6 endpoint
	NonRoutableNodes  int // Nodes advertising at least one non-routable address
	CurrentForkDigest string
	Nodes             []NodeData
}

// newNodeListPageData converts the active nodes of a table into page data.
func (fh *FrontendHandler) newNodeListPageData(
	layer string,
	table *nodes.FlatTable,
	currentForkDigest string,
	forkScoringInfo *nodes.ForkScoringInfo,
) *NodeListPageData {
	stats := table.GetStats()
	activeNodes := table.GetActiveNodes()

	pageData := &NodeListPageData{
		Layer:             layer,
		TotalNodes:        stats.TotalNodes,
		ActiveNodes:       stats.ActiveNodes,
		InactiveNodes:     stats.InactiveNodes,
		CurrentForkDigest: currentForkDigest,
		Nodes:             make([]NodeData, 0, len(activeNodes)),
	}

	for _, node := range activeNodes {
		nd := newNodeData(node, layer, currentForkDigest, forkScoringInfo)
		fh.resolveNames(&nd)

		if nd.IsAlive {
			pageData.AliveNodes++
		} else {
			pageData.DeadNodes++
		}

		if nd.IP6 != nil {
			pageData.IPv6Nodes++
		}

		if (nd.IP4 != nil && !nd.IP4.Routable) || (nd.IP6 != nil && !nd.IP6.Routable) {
			pageData.NonRoutableNodes++
		}

		pageData.Nodes = append(pageData.Nodes, nd)
	}

	sort.Slice(pageData.Nodes, func(i, j int) bool {
		return pageData.Nodes[i].PeerID < pageData.Nodes[j].PeerID
	})

	return pageData
}

// resolveNames fills the operator-configured display names of a row.
func (fh *FrontendHandler) resolveNames(nd *NodeData) {
	nd.Name = fh.ipName(nd.IP)

	if nd.IP4 != nil {
		nd.IP4.Name = fh.ipName(nd.IP4.IP)
	}

	if nd.IP6 != nil {
		nd.IP6.Name = fh.ipName(nd.IP6.IP)
	}
}

// serveNodeList renders a node list page, or its JSON form for AJAX refreshes.
func (fh *FrontendHandler) serveNodeList(
	w http.ResponseWriter,
	r *http.Request,
	pageData *NodeListPageData,
	title string,
) {
	if r.URL.Query().Get("ajax") == "1" {
		w.Header().Set("Content-Type", "application/json")

		if err := json.NewEncoder(w).Encode(pageData); err != nil {
			http.Error(w, "failed to encode node list", http.StatusInternalServerError)
		}

		return
	}

	active := pageData.Layer + "-nodes"

	templateFiles := make([]string, 0, len(server.LayoutTemplateFiles)+1)
	templateFiles = append(templateFiles, server.LayoutTemplateFiles...)
	templateFiles = append(templateFiles, "nodes/node-list.html")
	pageTemplate := server.GetTemplate(templateFiles...)

	data := server.InitPageData(r, active, "/"+active, title, templateFiles)
	data.SetBootnodeStatus(fh.bootnodeService.ELTable() != nil, fh.bootnodeService.CLTable() != nil)
	data.Data = pageData

	w.Header().Set("Content-Type", "text/html")

	// HandleTemplateError writes the error page itself; nothing left to do here.
	_ = server.HandleTemplateError(
		w, r, "node-list.go", "serveNodeList", pageData.Layer,
		pageTemplate.ExecuteTemplate(w, "layout", data),
	)
}

// newNodeData converts a node into a list row. Everything is read from the
// in-memory node and its record; no I/O happens here.
func newNodeData(
	node *nodes.Node,
	layer string,
	currentForkDigest string,
	forkScoringInfo *nodes.ForkScoringInfo,
) NodeData {
	id := node.ID()
	data := NodeData{
		NodeID:       hex.EncodeToString(id[:]),
		PeerID:       node.PeerID(),
		FirstSeen:    node.FirstSeen(),
		LastSeen:     node.LastSeen(),
		SuccessCount: node.SuccessCount(),
		FailureCount: node.FailureCount(),
		AvgRTT:       node.AvgRTT(),
		Score:        node.CalculateScore(forkScoringInfo),
		HasV4:        node.HasV4(),
		HasV5:        node.HasV5(),
	}

	data.IsAlive = time.Since(data.LastSeen) < nodeAliveWindow
	data.ProtocolSupport = protocolSupport(data.HasV4, data.HasV5)

	var enodeTCP int

	if layer == layerEL {
		if en := node.Enode(); en != nil {
			data.Enode = en.String()
			enodeTCP = int(en.TCP)
		}
	}

	record := node.Record()
	if record != nil {
		if enrStr, err := record.EncodeBase64(); err == nil {
			data.ENR = enrStr
		}

		data.ENRSeq = record.Seq()
		data.ENRKeys, data.Caps = recordKeys(record)
		data.Client = recordClient(record)
		data.IP4, data.IP6 = recordEndpoints(record)

		if layer == layerEL {
			fillELRecordData(&data, record)
		} else {
			fillCLRecordData(&data, record)
		}

		data.IsCurrentFork = data.HasForkData && data.ForkDigest == currentForkDigest
	}

	fillContactAddr(&data, node.Addr(), record == nil, enodeTCP)

	return data
}

// fillContactAddr records the address the bootnode uses for a node and marks
// the advertised endpoint it corresponds to. A node without a record (plain
// discv4) has nothing advertised, so its contact address becomes its endpoint.
func fillContactAddr(data *NodeData, addr *net.UDPAddr, noRecord bool, tcpPort int) {
	if addr == nil || len(addr.IP) == 0 {
		return
	}

	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return
	}

	ip = ip.Unmap()
	data.IP = ip.String()
	data.Port = addr.Port

	if noRecord {
		ep := newEndpoint(addr.IP, ip.Is4(), addr.Port, tcpPort, 0)
		ep.Dial = true
		data.AddrAdvertised = true

		if ip.Is4() {
			data.IP4 = ep
		} else {
			data.IP6 = ep
		}

		return
	}

	for _, ep := range []*NodeEndpoint{data.IP4, data.IP6} {
		if ep != nil && ep.IP == data.IP && ep.UDP == data.Port {
			ep.Dial = true
			data.AddrAdvertised = true
		}
	}
}

// fillELRecordData extracts the execution layer fields of a record.
func fillELRecordData(data *NodeData, record *enr.Record) {
	forks, ok := record.Eth()
	if !ok {
		return
	}

	data.HasForkData = true
	data.ForkDigest = "0x" + hex.EncodeToString(forks[0].ForkID[:])
	data.ForkNext = forks[0].NextForkEpoch
}

// fillCLRecordData extracts the consensus layer fields of a record.
func fillCLRecordData(data *NodeData, record *enr.Record) {
	// eth2 is an SSZ ENRForkID: digest (4) | next version (4) | next epoch (8, LE).
	if eth2 := recordBytes(record, "eth2"); len(eth2) >= 4 {
		data.HasForkData = true
		data.ForkDigest = "0x" + hex.EncodeToString(eth2[:4])
	}

	if eth2, ok := record.Eth2(); ok && eth2.NextForkEpoch != math.MaxUint64 {
		data.ForkNext = eth2.NextForkEpoch
		data.NextForkVersion = "0x" + hex.EncodeToString(eth2.NextForkVersion[:])
	}

	if nfd := recordBytes(record, "nfd"); len(nfd) == 4 {
		data.NextForkDigest = "0x" + hex.EncodeToString(nfd)
	}

	if record.Has("attnets") {
		data.HasAttnets = true
		data.Attnets = popCount(recordBytes(record, "attnets"))
	}

	if record.Has("syncnets") {
		data.HasSyncnets = true
		data.Syncnets = popCount(recordBytes(record, "syncnets"))
	}

	if cgc, ok := recordUint(record, "cgc"); ok {
		data.HasCGC = true
		data.CGC = cgc
	}
}

// recordEndpoints returns the IPv4 and IPv6 endpoints a record advertises,
// each paired with the ports of its own family. Per EIP-778 the IPv6 ports
// fall back to the IPv4 ones when the record has no family-specific entry.
func recordEndpoints(record *enr.Record) (ip4, ip6 *NodeEndpoint) {
	udp := recordPort(record, "udp")
	tcp := recordPort(record, "tcp")
	quic := recordPort(record, "quic")

	if record.Has("ip") {
		ip4 = newEndpoint(record.IP(), true, udp, tcp, quic)
	}

	if record.Has("ip6") {
		ip6 = newEndpoint(
			record.IP6(), false,
			firstPort(recordPort(record, "udp6"), udp),
			firstPort(recordPort(record, "tcp6"), tcp),
			firstPort(recordPort(record, "quic6"), quic),
		)
	}

	return ip4, ip6
}

// newEndpoint builds an endpoint from raw address bytes. An entry that is not
// a well-formed address of the expected family is kept, flagged as invalid.
func newEndpoint(raw net.IP, wantV4 bool, udp, tcp, quic int) *NodeEndpoint {
	ep := &NodeEndpoint{UDP: udp, TCP: tcp, QUIC: quic, Scope: scopeInvalid}

	addr, ok := netip.AddrFromSlice(raw)
	if !ok || (wantV4 && !addr.Unmap().Is4()) || (!wantV4 && len(raw) != net.IPv6len) {
		ep.IP = "0x" + hex.EncodeToString(raw)

		return ep
	}

	if wantV4 {
		addr = addr.Unmap()
	}

	ep.IP = addr.String()
	ep.Scope = addressScope(addr)
	ep.Routable = ep.Scope == scopeGlobal

	return ep
}

// addressScope classifies an address by where it is reachable from.
func addressScope(addr netip.Addr) string {
	addr = addr.Unmap()

	switch {
	case !addr.IsValid():
		return scopeInvalid
	case addr.IsUnspecified():
		return scopeUnspecified
	case addr.IsLoopback():
		return scopeLoopback
	case addr.IsLinkLocalUnicast():
		return scopeLinkLocal
	case addr.IsMulticast():
		return scopeMulticast
	case addr.IsPrivate():
		return scopePrivate
	case cgnatPrefix.Contains(addr):
		return scopeCGNAT
	default:
		return scopeGlobal
	}
}

// recordKeys returns all keys of a record and the subset that is neither
// identity nor endpoint data, both sorted.
func recordKeys(record *enr.Record) (keys, caps []string) {
	keys = record.Keys()
	sort.Strings(keys)

	caps = make([]string, 0, len(keys))

	for _, key := range keys {
		if _, standard := standardENRKeys[key]; standard || key == "client" {
			continue
		}

		caps = append(caps, key)
	}

	return keys, caps
}

// recordClient returns the EIP-7636 client entry as "name/version[/build]".
// The value is peer-supplied, so it is reduced to printable characters and
// bounded in length.
func recordClient(record *enr.Record) string {
	var parts []string
	if err := record.Get("client", &parts); err != nil || len(parts) == 0 {
		// Tolerate a bare string in place of the list.
		raw := recordBytes(record, "client")
		if len(raw) == 0 {
			return ""
		}

		parts = []string{string(raw)}
	}

	label := strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return -1
		}

		return r
	}, strings.Join(parts, "/"))

	if runes := []rune(label); len(runes) > maxClientLabelLen {
		label = string(runes[:maxClientLabelLen])
	}

	return label
}

// recordPort reads a port entry, returning 0 if it is absent or malformed.
func recordPort(record *enr.Record, key string) int {
	port, ok := recordUint(record, key)
	if !ok || port > math.MaxUint16 {
		return 0
	}

	return int(port)
}

// recordUint reads an unsigned integer entry. Records decoded from the wire
// hold integers as big-endian byte strings; leading zeroes are tolerated.
func recordUint(record *enr.Record, key string) (uint64, bool) {
	var value uint64
	if err := record.Get(key, &value); err == nil {
		return value, true
	}

	raw := recordBytes(record, key)
	if len(raw) == 0 || len(raw) > 8 {
		return 0, false
	}

	for _, b := range raw {
		value = value<<8 | uint64(b)
	}

	return value, true
}

// recordBytes reads a byte string entry, returning nil if it is absent or not
// a byte string.
func recordBytes(record *enr.Record, key string) []byte {
	var value []byte
	if err := record.Get(key, &value); err != nil {
		return nil
	}

	return value
}

// firstPort returns port, or fallback if port is unset.
func firstPort(port, fallback int) int {
	if port != 0 {
		return port
	}

	return fallback
}

// popCount returns the number of set bits in a bitfield.
func popCount(bitfield []byte) int {
	count := 0
	for _, b := range bitfield {
		count += bits.OnesCount8(b)
	}

	return count
}

// protocolSupport describes which discovery protocols a node speaks.
func protocolSupport(hasV4, hasV5 bool) string {
	switch {
	case hasV4 && hasV5:
		return "v4+v5"
	case hasV5:
		return "v5"
	case hasV4:
		return "v4"
	default:
		return "none"
	}
}

// formatForkDigest renders a 4-byte fork hash or digest as 0x-prefixed hex.
func formatForkDigest(digest [4]byte) string {
	return fmt.Sprintf("0x%x", digest[:])
}
