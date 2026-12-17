package webui

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/ethpandaops/bootnodoor/bootnode"
	"github.com/ethpandaops/bootnodoor/webui/handlers"
)

func overviewData(t *testing.T, fh *handlers.FrontendHandler) handlers.OverviewPageData {
	t.Helper()

	rr := httptest.NewRecorder()
	fh.Overview(rr, httptest.NewRequest(http.MethodGet, "/?ajax=1", nil))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}

	var data handlers.OverviewPageData
	if err := json.Unmarshal(rr.Body.Bytes(), &data); err != nil {
		t.Fatalf("decode: %v", err)
	}

	return data
}

func recordLabels(id handlers.OverviewIdentity) string {
	labels := make([]string, 0, len(id.Records))
	for _, r := range id.Records {
		labels = append(labels, r.Label)
	}

	return strings.Join(labels, ", ")
}

// TestOverviewData verifies the overview assembles the identity, the records
// to hand out and the per-layer pool numbers from the service.
func TestOverviewData(t *testing.T) {
	svc := nodeListService(t, 42440)
	fillNodeLists(t, svc)

	data := overviewData(t, handlers.NewFrontendHandler(svc, nil))

	if len(data.Identities) != 1 {
		t.Fatalf("got %d identities, want 1 for a shared key", len(data.Identities))
	}

	id := data.Identities[0]
	if got, want := recordLabels(id), "Discoverable ENR, EL ENR, CL ENR, Generic ENR, Enode"; got != want {
		t.Errorf("records = %q, want %q", got, want)
	}

	for _, r := range id.Records {
		wantPrefix := "enr:"
		if r.Kind == "enode" {
			wantPrefix = "enode://"
		}

		if !strings.HasPrefix(r.Value, wantPrefix) || r.Path == "" || r.Hint == "" {
			t.Errorf("record %q = %+v", r.Label, r)
		}
	}

	if len(id.NodeID) != 64 || !strings.HasPrefix(id.PeerID, "16Uiu2") {
		t.Errorf("node id %q / peer id %q", id.NodeID, id.PeerID)
	}
	if id.IP4 == nil || id.IP4.IP != "127.0.0.1" || id.IP4.UDP != 42440 || id.IP4.Routable {
		t.Errorf("IPv4 endpoint = %+v, want the advertised loopback endpoint flagged non-routable", id.IP4)
	}
	if id.IP6 != nil {
		t.Errorf("IPv6 endpoint = %+v, want none", id.IP6)
	}
	if id.ForkID == "" || id.ForkDigest == "" {
		t.Errorf("fork id %q / fork digest %q missing from a dual-layer identity", id.ForkID, id.ForkDigest)
	}

	// The bind address is reported as such, not taken from the record.
	if len(data.Config.Sockets) != 1 || data.Config.Sockets[0].Addr != "127.0.0.1:42440" ||
		data.Config.Sockets[0].Family != "IPv4" || data.Config.Sockets[0].Layers != "EL + CL" {
		t.Errorf("sockets = %+v", data.Config.Sockets)
	}

	if len(data.Layers) != 2 || data.Layers[0].Layer != "el" || data.Layers[1].Layer != "cl" {
		t.Fatalf("layers = %+v", data.Layers)
	}

	// fillNodeLists: a loopback-ip4 + global-ip6 node, an IPv6-only node and an
	// IPv4-only node per layer, all just heard from and known over discv5.
	el := data.Layers[0]
	if el.Pool.Active != 3 || el.Pool.Live != 3 || el.Pool.RecentlySeen != 3 {
		t.Errorf("EL pool = %+v", el.Pool)
	}
	if el.Pool.IPv4Only != 1 || el.Pool.IPv6Only != 1 || el.Pool.DualStack != 1 {
		t.Errorf("EL address families = %+v", el.Pool)
	}
	if el.Pool.SpeaksV5 != 3 || el.Pool.ServableV5 != el.Pool.Routable || el.Pool.ServableV5LAN != 3 {
		t.Errorf("EL servable = %+v", el.Pool)
	}
	if el.MaxActive != 500 || el.ChainID != "1" || el.GenesisTime != 1000 {
		t.Errorf("EL chain/capacity = max %d, chain %q, genesis %d", el.MaxActive, el.ChainID, el.GenesisTime)
	}
	if len(el.Forks) != 1 || el.Forks[0].Label != "0xdeadbeef" || el.Forks[0].Count != 3 || el.Forks[0].Current {
		t.Errorf("EL fork distribution = %+v, want 3 nodes on a fork that is not ours", el.Forks)
	}
	if len(el.Clients) != 1 || el.Clients[0].Label != longClientName || el.Clients[0].Count != 1 {
		t.Errorf("EL clients = %+v", el.Clients)
	}
	if el.CurrentID != id.ForkID {
		t.Errorf("EL current fork id %q differs from the advertised %q", el.CurrentID, id.ForkID)
	}

	current := 0
	for _, fork := range el.Schedule {
		if fork.Current {
			current++
		}
	}
	if current != 1 {
		t.Errorf("EL schedule marks %d forks current, want 1: %+v", current, el.Schedule)
	}

	cl := data.Layers[1]
	if cl.Pool.Active != 3 || cl.CurrentID != id.ForkDigest {
		t.Errorf("CL pool %+v, digest %q (advertised %q)", cl.Pool, cl.CurrentID, id.ForkDigest)
	}

	// Never started: no history, hence no rates and no uptime.
	if data.Running || data.Rates.Requests1m != nil || len(data.History.Requests) != 0 {
		t.Errorf("unstarted service reports running=%v rates=%+v history=%+v", data.Running, data.Rates, data.History)
	}
}

// TestOverviewSeparateIdentities verifies each layer gets its own identity
// card when EL and CL run under distinct keys, and that only EL has an enode.
func TestOverviewSeparateIdentities(t *testing.T) {
	svc := nodeListServiceWith(t, 42441, func(cfg *bootnode.Config) {
		key, err := ethcrypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}

		cfg.CLPrivateKey = key
		cfg.CLBindPort = 42442
		cfg.ENRIP6 = net.ParseIP("2001:4860:4860::8888")
		cfg.ENRIP6Provided = true
	})

	data := overviewData(t, handlers.NewFrontendHandler(svc, nil))

	if len(data.Identities) != 2 {
		t.Fatalf("got %d identities, want 2", len(data.Identities))
	}

	el, cl := data.Identities[0], data.Identities[1]
	if el.Layer != "el" || cl.Layer != "cl" || el.NodeID == cl.NodeID {
		t.Fatalf("identities = %q/%q with node ids %q/%q", el.Layer, cl.Layer, el.NodeID, cl.NodeID)
	}
	if got, want := recordLabels(el), "ENR, Generic ENR, Enode"; got != want {
		t.Errorf("EL records = %q, want %q", got, want)
	}
	if got, want := recordLabels(cl), "ENR, Generic ENR"; got != want {
		t.Errorf("CL records = %q, want %q", got, want)
	}
	if el.ForkID == "" || el.ForkDigest != "" || cl.ForkDigest == "" || cl.ForkID != "" {
		t.Errorf("fork fields leak across identities: EL %q/%q, CL %q/%q", el.ForkID, el.ForkDigest, cl.ForkID, cl.ForkDigest)
	}
	if cl.IP4 == nil || cl.IP4.UDP != 42442 || cl.IP6 == nil || !cl.IP6.Routable {
		t.Errorf("CL endpoints = %+v / %+v", cl.IP4, cl.IP6)
	}

	if !data.Config.SeparateIdentities || len(data.Config.Sockets) != 2 ||
		data.Config.Sockets[0].Layers != "EL" || data.Config.Sockets[1].Layers != "CL" {
		t.Errorf("config = %+v", data.Config)
	}
	// One session cache per identity.
	if data.Sessions.Limit != 2*data.Config.MaxSessions {
		t.Errorf("session limit = %d, want %d", data.Sessions.Limit, 2*data.Config.MaxSessions)
	}
}

// TestOverviewPageRenders verifies the page renders with its data embedded and
// with the wide page frame shared by header, page and footer.
func TestOverviewPageRenders(t *testing.T) {
	svc := nodeListService(t, 42443)
	fillNodeLists(t, svc)

	fh := handlers.NewFrontendHandler(svc, nil)
	rr := httptest.NewRecorder()
	fh.Overview(rr, httptest.NewRequest(http.MethodGet, "/", nil))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}

	body := rr.Body.String()

	for _, s := range []string{
		"Bootnode Overview",
		`id="overview"`,
		"/js/overview.js",
		`"Label":"Discoverable ENR"`,
		`"Label":"Enode"`,
		`"Layers":[{"Layer":"el"`,
		`class="container-fluid page-wide d-flex"`, // header
		`<footer class="container-fluid page-wide">`,
	} {
		if !strings.Contains(body, s) {
			t.Errorf("page is missing %q", s)
		}
	}

	// html/template drops comments, so a containerless Knockout binding would
	// silently never run.
	if strings.Contains(body, "ko foreach") || strings.Contains(body, "ko if") {
		t.Error("page relies on a containerless Knockout binding")
	}
}
