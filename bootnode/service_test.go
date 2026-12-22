package bootnode

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethpandaops/bootnodoor/bootnode/clconfig"
	"github.com/ethpandaops/bootnodoor/bootnode/elconfig"
	"github.com/ethpandaops/bootnodoor/db"
	v4node "github.com/ethpandaops/bootnodoor/discv4/node"
	v5node "github.com/ethpandaops/bootnodoor/discv5/node"
	"github.com/ethpandaops/bootnodoor/enr"
	"github.com/ethpandaops/bootnodoor/nodes"
	"github.com/ethpandaops/bootnodoor/services"
	"github.com/sirupsen/logrus"
)

func quietLogger() *logrus.Logger {
	l := logrus.New()
	l.SetLevel(logrus.PanicLevel)
	return l
}

func newTestDatabase(t *testing.T) *db.Database {
	t.Helper()

	database := db.NewDatabase(&db.SqliteDatabaseConfig{File: filepath.Join(t.TempDir(), "test.db"), MaxOpenConns: 5, MaxIdleConns: 2}, quietLogger())
	if err := database.Init(); err != nil {
		t.Fatalf("db init: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.ApplyEmbeddedDbSchema(-2); err != nil {
		t.Fatalf("db schema: %v", err)
	}
	return database
}

// storedENRWith builds a signed ENR carrying the given extra fields, simulating
// a record persisted by an earlier (e.g. shared single-key) deployment.
func storedENRWith(t *testing.T, key *ecdsa.PrivateKey, fields map[string][]byte) *enr.Record {
	t.Helper()
	rec, err := buildENR(key, net.ParseIP("1.2.3.4"), nil, 9000)
	if err != nil {
		t.Fatalf("buildENR: %v", err)
	}
	for k, v := range fields {
		_ = rec.Set(k, v)
	}
	rec.SetSeq(rec.Seq() + 1)
	if err := rec.Sign(key); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return rec
}

// A reused shared ENR carries both eth and eth2; an EL-only identity must drop
// the inherited eth2 so peers don't classify it as serving CL.
func TestUpdateENR_ELOnlyDropsInheritedEth2(t *testing.T) {
	cfg := &Config{Logger: quietLogger(), ELConfig: &elconfig.ChainConfig{}, ELGenesisHash: [32]byte{1, 2, 3}, ELGenesisTime: 1000}
	key := mustKey(t)
	stored := storedENRWith(t, key, map[string][]byte{"eth2": {0xaa, 0xbb, 0xcc, 0xdd}})
	ln, err := createLocalNode(cfg, key, net.ParseIP("1.2.3.4"), nil, 9000, stored)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}

	if _, err := NewENRManager(cfg, key, ln, true, false).UpdateENR(0, 0); err != nil {
		t.Fatalf("UpdateENR: %v", err)
	}

	rec := ln.Record()
	if _, ok := rec.Eth(); !ok {
		t.Error("EL identity should advertise eth")
	}
	var eth2 []byte
	if err := rec.Get("eth2", &eth2); err == nil {
		t.Error("EL-only identity should not advertise eth2")
	}
}

// An identity that serves neither layer (no chain config) must drop both fields
// inherited from a reused record — covering the eth-removal branch.
func TestUpdateENR_DropsUnservedFields(t *testing.T) {
	cfg := &Config{Logger: quietLogger()}
	key := mustKey(t)
	stored := storedENRWith(t, key, map[string][]byte{"eth": {0x01, 0x02, 0x03, 0x04}, "eth2": {0xaa, 0xbb, 0xcc, 0xdd}})
	ln, err := createLocalNode(cfg, key, net.ParseIP("1.2.3.4"), nil, 9000, stored)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}

	if _, err := NewENRManager(cfg, key, ln, false, false).UpdateENR(0, 0); err != nil {
		t.Fatalf("UpdateENR: %v", err)
	}

	rec := ln.Record()
	var v []byte
	if err := rec.Get("eth", &v); err == nil {
		t.Error("unserved eth field should be removed")
	}
	if err := rec.Get("eth2", &v); err == nil {
		t.Error("unserved eth2 field should be removed")
	}
}

// A record without an eth entry is a consensus node, not a wrong-fork
// execution node, so it must not move the EL admission counters.
func TestAdmitELNode_SkipsRecordsWithoutEth(t *testing.T) {
	cfg := &Config{Logger: quietLogger(), ELConfig: &elconfig.ChainConfig{}, ELGenesisHash: [32]byte{1, 2, 3}, ELGenesisTime: 1000}
	key := mustKey(t)
	ln, err := createLocalNode(cfg, key, net.ParseIP("1.2.3.4"), nil, 9000, nil)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}
	m := NewENRManager(cfg, key, ln, true, false)

	clOnly := storedENRWith(t, key, map[string][]byte{"eth2": {0xaa, 0xbb, 0xcc, 0xdd}})
	m.AdmitELNode(clOnly)
	if got := m.GetELFilter().GetStats().TotalChecks; got != 0 {
		t.Fatalf("TotalChecks = %d after CL-only record, want 0", got)
	}

	elRec := storedENRWith(t, key, map[string][]byte{"eth": {0x01, 0x02, 0x03, 0x04}})
	m.AdmitELNode(elRec)
	stats := m.GetELFilter().GetStats()
	if stats.TotalChecks != 1 || stats.Rejected != 1 {
		t.Fatalf("stats = %+v after eth record, want 1 check / 1 rejection", stats)
	}

	// The pure path must stay silent on the same records.
	m.ClassifyELNode(elRec)
	if got := m.GetELFilter().GetStats().TotalChecks; got != 1 {
		t.Fatalf("TotalChecks = %d after ClassifyELNode, want 1 (unchanged)", got)
	}
}

// newTestService builds a minimal Service with the given identities and an
// in-memory database, enough to exercise updateENRWithDiscoveredIP.
func newTestService(t *testing.T, ids []*identity) *Service {
	t.Helper()

	logger := quietLogger()
	database := newTestDatabase(t)

	cfg := &Config{Logger: logger, Database: database}
	for _, id := range ids {
		ln, err := createLocalNode(cfg, id.key, net.ParseIP("1.2.3.4"), nil, id.enrPort, nil)
		if err != nil {
			t.Fatalf("createLocalNode: %v", err)
		}
		id.localNode = ln
		id.enrManager = NewENRManager(cfg, id.key, ln, id.servesEL, id.servesCL)
	}
	return &Service{config: cfg, identities: ids}
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

// updateENRWithDiscoveredIP should advertise the externally-observed port on
// every identity when they share one socket — the default dual-key migration
// path — so a NAT port remap is reflected in both ENRs.
func TestUpdateENRWithDiscoveredIP_SharedSocketDualKey(t *testing.T) {
	el := &identity{key: mustKey(t), servesEL: true, bindPort: 9000, enrPort: 9000, storeKey: "local_enr"}
	cl := &identity{key: mustKey(t), servesCL: true, bindPort: 9000, enrPort: 9000, storeKey: "local_enr_cl"}
	s := newTestService(t, []*identity{el, cl})

	s.updateENRWithDiscoveredIP(net.ParseIP("9.9.9.9"), 31000, false)

	for _, id := range s.identities {
		rec := id.localNode.Record()
		if ip := rec.IP(); ip == nil || !ip.Equal(net.ParseIP("9.9.9.9")) {
			t.Errorf("identity (EL=%v): ENR IP = %v, want 9.9.9.9", id.servesEL, rec.IP())
		}
		if rec.UDP() != 31000 {
			t.Errorf("identity (EL=%v): ENR udp = %d, want 31000 (discovered port)", id.servesEL, rec.UDP())
		}
	}
}

// With identities on separate bind ports the discovered port can't be
// attributed to a layer, so each identity keeps its configured port while still
// adopting the discovered IP.
func TestUpdateENRWithDiscoveredIP_SplitSocketKeepsConfiguredPort(t *testing.T) {
	el := &identity{key: mustKey(t), servesEL: true, bindPort: 30303, enrPort: 30303, storeKey: "local_enr"}
	cl := &identity{key: mustKey(t), servesCL: true, bindPort: 9000, enrPort: 9000, storeKey: "local_enr_cl"}
	s := newTestService(t, []*identity{el, cl})

	s.updateENRWithDiscoveredIP(net.ParseIP("9.9.9.9"), 31000, false)

	want := map[bool]uint16{true: 30303, false: 9000} // servesEL -> configured port
	for _, id := range s.identities {
		rec := id.localNode.Record()
		if ip := rec.IP(); ip == nil || !ip.Equal(net.ParseIP("9.9.9.9")) {
			t.Errorf("identity (EL=%v): ENR IP = %v, want 9.9.9.9", id.servesEL, rec.IP())
		}
		if rec.UDP() != want[id.servesEL] {
			t.Errorf("identity (EL=%v): ENR udp = %d, want %d (configured port, not discovered)", id.servesEL, rec.UDP(), want[id.servesEL])
		}
	}
}

func TestResolveIdentities_SharedKeyCollapses(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PrivateKey = mustKey(t)
	cfg.ELConfig = &elconfig.ChainConfig{}
	cfg.CLConfig = &clconfig.Config{}
	cfg.ApplyDefaults()

	ids := resolveIdentities(cfg)
	if len(ids) != 1 {
		t.Fatalf("shared key should collapse to 1 identity, got %d", len(ids))
	}
	if !ids[0].servesEL || !ids[0].servesCL {
		t.Errorf("shared identity should serve both layers, got EL=%v CL=%v", ids[0].servesEL, ids[0].servesCL)
	}
	if ids[0].storeKey != localENRKey {
		t.Errorf("shared identity storeKey = %q, want %q", ids[0].storeKey, localENRKey)
	}
}

func TestResolveIdentities_SeparateKeysSplit(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ELPrivateKey = mustKey(t)
	cfg.CLPrivateKey = mustKey(t)
	cfg.ELConfig = &elconfig.ChainConfig{}
	cfg.CLConfig = &clconfig.Config{}
	cfg.ApplyDefaults()

	ids := resolveIdentities(cfg)
	if len(ids) != 2 {
		t.Fatalf("distinct keys should yield 2 identities, got %d", len(ids))
	}
	var el, cl *identity
	for _, id := range ids {
		if id.servesEL {
			el = id
		}
		if id.servesCL {
			cl = id
		}
	}
	if el == nil || cl == nil || el == cl {
		t.Fatalf("expected one EL and one distinct CL identity")
	}
	if el.servesCL || cl.servesEL {
		t.Error("split identities should each serve a single layer")
	}
	if el.storeKey != localENRKey || cl.storeKey != localENRKey+"_cl" {
		t.Errorf("storeKeys: EL=%q CL=%q", el.storeKey, cl.storeKey)
	}
}

func TestResolveIdentities_CLOnlyKeepsLegacyStoreKey(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PrivateKey = mustKey(t)
	cfg.CLConfig = &clconfig.Config{} // no ELConfig
	cfg.ApplyDefaults()

	ids := resolveIdentities(cfg)
	if len(ids) != 1 || ids[0].servesEL || !ids[0].servesCL {
		t.Fatalf("CL-only should yield one CL identity, got %+v", ids)
	}
	if ids[0].storeKey != localENRKey {
		t.Errorf("CL-only storeKey = %q, want legacy %q", ids[0].storeKey, localENRKey)
	}
}

// validatableConfig returns a config that passes Validate, ready for a test to
// mutate one aspect. Database is a non-nil placeholder (Validate only nil-checks it).
func validatableConfig(t *testing.T) *Config {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Logger = quietLogger()
	cfg.Database = &db.Database{}
	cfg.ELConfig = &elconfig.ChainConfig{}
	cfg.ELGenesisHash = [32]byte{1}
	cfg.ELGenesisTime = 1
	cfg.CLConfig = &clconfig.Config{}
	cfg.ApplyDefaults()
	return cfg
}

func TestValidate_SameKeyDifferentPortRejected(t *testing.T) {
	cfg := validatableConfig(t)
	cfg.PrivateKey = mustKey(t) // both layers share this key
	cfg.ELBindPort = 30303
	cfg.CLBindPort = 9000
	if err := cfg.Validate(); err == nil {
		t.Fatal("same key with different ports should be rejected")
	}
}

func TestValidate_NegativeMaxSessionsRejected(t *testing.T) {
	cfg := validatableConfig(t)
	cfg.PrivateKey = mustKey(t)
	cfg.MaxSessions = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("negative max sessions should be rejected")
	}
}

func TestValidate_ZeroELGenesisTimeOK(t *testing.T) {
	cfg := validatableConfig(t)
	cfg.PrivateKey = mustKey(t)
	cfg.ELGenesisTime = 0 // mainnet
	if err := cfg.Validate(); err != nil {
		t.Fatalf("zero EL genesis time should validate: %v", err)
	}
}

func TestValidate_SharedKeyDefaultPortsOK(t *testing.T) {
	cfg := validatableConfig(t)
	cfg.PrivateKey = mustKey(t)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("shared key + default ports should validate: %v", err)
	}
}

func TestValidate_PerLayerKeysOK(t *testing.T) {
	cfg := validatableConfig(t)
	cfg.PrivateKey = nil
	cfg.ELPrivateKey = mustKey(t)
	cfg.CLPrivateKey = mustKey(t)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("distinct per-layer keys should validate: %v", err)
	}
}

func TestValidate_MissingKeyForEnabledLayerRejected(t *testing.T) {
	cfg := validatableConfig(t)
	cfg.PrivateKey = nil // no key for either layer
	if err := cfg.Validate(); err == nil {
		t.Fatal("an enabled layer without a key should be rejected")
	}
}

// ipDiscoveryService wires an IPDiscovery that signals the consensus port on a
// channel, plus a Service holding the given identities.
func ipDiscoveryService(t *testing.T, ids []*identity) (*Service, <-chan uint16) {
	t.Helper()
	consensus := make(chan uint16, 1)
	ipd := services.NewIPDiscovery(services.IPDiscoveryConfig{
		MinReports:     3,
		MinDistinctIPs: 3,
		Logger:         quietLogger(),
		OnConsensusReached: func(_ net.IP, port uint16, _ bool) {
			select {
			case consensus <- port:
			default:
			}
		},
	})
	return &Service{config: &Config{Logger: quietLogger()}, identities: ids, ipDiscovery: ipd}, consensus
}

// Split sockets observe different external ports; onPongReceived must bucket
// them so IP-discovery consensus is reachable.
func TestOnPongReceived_SplitSocketReachesConsensus(t *testing.T) {
	s, consensus := ipDiscoveryService(t, []*identity{
		{key: mustKey(t), servesEL: true, bindPort: 30303, enrPort: 30303},
		{key: mustKey(t), servesCL: true, bindPort: 9000, enrPort: 9000},
	})

	// Same external IP, different observed ports (one per socket), distinct reporters.
	s.onPongReceived([]byte("reporter-a-1"), net.ParseIP("10.0.0.1"), net.ParseIP("9.9.9.9"), 30303)
	s.onPongReceived([]byte("reporter-b-2"), net.ParseIP("10.0.0.2"), net.ParseIP("9.9.9.9"), 9000)
	s.onPongReceived([]byte("reporter-c-3"), net.ParseIP("10.0.0.3"), net.ParseIP("9.9.9.9"), 40404)

	select {
	case <-consensus:
	case <-time.After(2 * time.Second):
		t.Fatal("split-socket PONGs never reached IP-discovery consensus")
	}
}

// A single shared socket must keep the externally-observed port so a NAT port
// remap still self-corrects.
func TestOnPongReceived_SingleSocketKeepsObservedPort(t *testing.T) {
	s, consensus := ipDiscoveryService(t, []*identity{
		{key: mustKey(t), servesEL: true, servesCL: true, bindPort: 9000, enrPort: 9000},
	})

	for i, reporter := range []string{"reporter-a-1", "reporter-b-2", "reporter-c-3"} {
		s.onPongReceived([]byte(reporter), net.IPv4(10, 0, 0, byte(i+1)), net.ParseIP("9.9.9.9"), 31000)
	}

	select {
	case port := <-consensus:
		if port != 31000 {
			t.Errorf("single-socket consensus port = %d, want observed 31000", port)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("single-socket PONGs never reached IP-discovery consensus")
	}
}

// A bootnode serves discovery only, so it advertises udp/udp6 and never
// tcp/tcp6 (which would invite RLPx/libp2p dials it can't answer).
func TestBuildENR_AdvertisesUDPNotTCP(t *testing.T) {
	rec, err := buildENR(mustKey(t), net.ParseIP("203.0.113.1"), net.ParseIP("2001:db8::1"), 9000)
	if err != nil {
		t.Fatalf("buildENR: %v", err)
	}
	if rec.IP6() == nil || rec.UDP6() != 9000 {
		t.Errorf("v6 endpoint: ip6=%v udp6=%d, want set and 9000", rec.IP6(), rec.UDP6())
	}
	if rec.UDP() != 9000 {
		t.Errorf("udp = %d, want 9000", rec.UDP())
	}
	var p uint16
	if err := rec.Get("tcp", &p); err == nil {
		t.Error("tcp must not be advertised by a discovery-only bootnode")
	}
	if err := rec.Get("tcp6", &p); err == nil {
		t.Error("tcp6 must not be advertised by a discovery-only bootnode")
	}
}

// A v4-only node must not advertise any v6 fields.
func TestBuildENR_NoIPv6OmitsV6Fields(t *testing.T) {
	rec, err := buildENR(mustKey(t), net.ParseIP("203.0.113.1"), nil, 9000)
	if err != nil {
		t.Fatalf("buildENR: %v", err)
	}
	if rec.IP6() != nil {
		t.Error("ip6 should be absent for a v4-only node")
	}
	if rec.UDP6() != 0 {
		t.Errorf("udp6 = %d, want absent for a v4-only node", rec.UDP6())
	}
}

// An explicitly-configured --enr-ip/--enr-ip6 must take effect on restart even
// when a matching ENR is already persisted (and must add a missing v6 endpoint).
func TestCreateLocalNode_ExplicitIPWins(t *testing.T) {
	key := mustKey(t)
	stored := storedENRWith(t, key, nil) // advertises 1.2.3.4, no ip6
	cfg := &Config{Logger: quietLogger(), ENRIPProvided: true, ENRIP6Provided: true}

	ln, err := createLocalNode(cfg, key, net.ParseIP("5.6.7.8"), net.ParseIP("2001:db8::9"), 9000, stored)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}
	rec := ln.Record()
	if ip := rec.IP(); ip == nil || !ip.Equal(net.ParseIP("5.6.7.8")) {
		t.Errorf("ENR ip = %v, want explicit 5.6.7.8", ip)
	}
	if ip6 := rec.IP6(); ip6 == nil || !ip6.Equal(net.ParseIP("2001:db8::9")) {
		t.Errorf("ENR ip6 = %v, want explicit 2001:db8::9", ip6)
	}
	if rec.UDP6() != 9000 { // adding ip6 must add a usable udp6 too
		t.Errorf("ENR udp6 = %d, want 9000", rec.UDP6())
	}
}

// A stored IP is IP-discovery consensus (or a prior config): behind 1:1 NAT the
// auto-detected interface address is routable but not reachable, so it must not
// regress the record at every restart.
func TestCreateLocalNode_AutoDetectedRoutableIPPreservesStored(t *testing.T) {
	key := mustKey(t)
	stored := storedENRWith(t, key, nil)
	storedSeq := stored.Seq()
	cfg := &Config{Logger: quietLogger(), ENRIPProvided: false}

	ln, err := createLocalNode(cfg, key, net.ParseIP("5.6.7.8"), nil, 9000, stored)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}
	if ip := ln.Record().IP(); ip == nil || !ip.Equal(net.ParseIP("1.2.3.4")) {
		t.Errorf("ENR ip = %v, want preserved 1.2.3.4", ip)
	}
	if seq := ln.Record().Seq(); seq != storedSeq {
		t.Errorf("ENR sequence = %d, want unchanged %d", seq, storedSeq)
	}
}

func TestCreateLocalNode_AutoDetectedRoutableIPFillsEmptyStored(t *testing.T) {
	key := mustKey(t)
	stored, err := buildENR(key, nil, nil, 9000)
	if err != nil {
		t.Fatalf("buildENR: %v", err)
	}
	storedSeq := stored.Seq()
	cfg := &Config{Logger: quietLogger(), ENRIPProvided: false}

	ln, err := createLocalNode(cfg, key, net.ParseIP("5.6.7.8"), nil, 9000, stored)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}
	if ip := ln.Record().IP(); ip == nil || !ip.Equal(net.ParseIP("5.6.7.8")) {
		t.Errorf("ENR ip = %v, want detected 5.6.7.8 seeded into the empty record", ip)
	}
	if seq := ln.Record().Seq(); seq != storedSeq+1 {
		t.Errorf("ENR sequence = %d, want %d", seq, storedSeq+1)
	}
}

func TestCreateLocalNode_AutoDetectedPrivateIPPreservesStored(t *testing.T) {
	key := mustKey(t)
	stored := storedENRWith(t, key, nil)
	storedSeq := stored.Seq()
	cfg := &Config{Logger: quietLogger(), ENRIPProvided: false}

	ln, err := createLocalNode(cfg, key, net.ParseIP("10.0.0.5"), nil, 9000, stored)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}
	if ip := ln.Record().IP(); ip == nil || !ip.Equal(net.ParseIP("1.2.3.4")) {
		t.Errorf("ENR ip = %v, want preserved 1.2.3.4", ip)
	}
	if seq := ln.Record().Seq(); seq != storedSeq {
		t.Errorf("ENR sequence = %d, want unchanged %d", seq, storedSeq)
	}
}

// Dropping --enr-ip6 with discovery off must strip a stale stored ip6/udp6 so the
// bootnode stops advertising a v6 endpoint it no longer has a source for.
func TestCreateLocalNode_RemovedIPv6Stripped(t *testing.T) {
	key := mustKey(t)
	stored, err := buildENR(key, net.ParseIP("1.2.3.4"), net.ParseIP("2001:db8::9"), 9000)
	if err != nil {
		t.Fatalf("buildENR: %v", err)
	}
	cfg := &Config{Logger: quietLogger(), ENRIPProvided: false, ENRIP6Provided: false, EnableIPDiscovery: false}

	ln, err := createLocalNode(cfg, key, net.ParseIP("5.6.7.8"), nil, 9000, stored)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}
	rec := ln.Record()
	if ip6 := rec.IP6(); ip6 != nil {
		t.Errorf("ENR ip6 = %v, want nil after --enr-ip6 dropped", ip6)
	}
	if rec.UDP6() != 0 {
		t.Errorf("ENR udp6 = %d, want 0 after --enr-ip6 dropped", rec.UDP6())
	}
}

// GenericENR strips the fork fields (eth/eth2) so the record is usable in static
// bootnode lists, while keeping the node ID and endpoint.
func TestGenericENR_StripsForkFields(t *testing.T) {
	id := &identity{key: mustKey(t), servesEL: true, servesCL: true, bindPort: 9000, enrPort: 9000, storeKey: "local_enr"}
	s := newTestService(t, []*identity{id})

	// Simulate the live, fork-filtered record (as UpdateENR would produce).
	rec := id.localNode.Record()
	_ = rec.Set("eth", []byte{1, 2, 3, 4})
	_ = rec.Set("eth2", []byte{5, 6, 7, 8})
	rec.SetSeq(rec.Seq() + 1)
	if err := rec.Sign(id.key); err != nil {
		t.Fatalf("sign: %v", err)
	}

	genericStr, err := s.GenericENR(id.localNode)
	if err != nil {
		t.Fatalf("GenericENR: %v", err)
	}
	g, err := enr.DecodeBase64(genericStr)
	if err != nil {
		t.Fatalf("decode generic: %v", err)
	}

	if _, ok := g.Eth(); ok {
		t.Error("generic ENR should not carry eth")
	}
	var eth2 []byte
	if err := g.Get("eth2", &eth2); err == nil {
		t.Error("generic ENR should not carry eth2")
	}
	if g.IP() == nil || g.UDP() != 9000 {
		t.Errorf("generic ENR should keep the endpoint: ip=%v udp=%d", g.IP(), g.UDP())
	}
	if g.PublicKey() == nil {
		t.Error("generic ENR should keep the public key / node ID")
	}
}

// In shared-key mode the live record carries both fork fields; ELENR/CLENR each
// drop the other layer's field so single-layer clients that reject a foreign
// field still accept the record.
func TestLayerENR_StripsForeignForkField(t *testing.T) {
	id := &identity{key: mustKey(t), servesEL: true, servesCL: true, bindPort: 9000, enrPort: 9000, storeKey: "local_enr"}
	s := newTestService(t, []*identity{id})

	rec := id.localNode.Record()
	_ = rec.Set("eth", []byte{1, 2, 3, 4})
	_ = rec.Set("eth2", []byte{5, 6, 7, 8})
	rec.SetSeq(rec.Seq() + 1)
	if err := rec.Sign(id.key); err != nil {
		t.Fatalf("sign: %v", err)
	}

	elStr, err := s.ELENR()
	if err != nil {
		t.Fatalf("ELENR: %v", err)
	}
	el, err := enr.DecodeBase64(elStr)
	if err != nil {
		t.Fatalf("decode EL: %v", err)
	}
	var v []byte
	if err := el.Get("eth", &v); err != nil {
		t.Error("EL ENR should keep eth")
	}
	if err := el.Get("eth2", &v); err == nil {
		t.Error("EL ENR should not carry eth2")
	}

	clStr, err := s.CLENR()
	if err != nil {
		t.Fatalf("CLENR: %v", err)
	}
	cl, err := enr.DecodeBase64(clStr)
	if err != nil {
		t.Fatalf("decode CL: %v", err)
	}
	if err := cl.Get("eth2", &v); err != nil {
		t.Error("CL ENR should keep eth2")
	}
	if err := cl.Get("eth", &v); err == nil {
		t.Error("CL ENR should not carry eth")
	}
}

// The published eth entry must describe the current fork era, not the genesis
// era with an already-passed Next (which geth-family peers treat as stale).
func TestUpdateENR_PublishesCurrentEraForkID(t *testing.T) {
	const genesisTime = 1000
	passed := uint64(time.Now().Unix()) - 3600
	future := uint64(time.Now().Unix()) + 86400
	cfg := &Config{
		Logger:        quietLogger(),
		ELConfig:      mustChainConfig(t, fmt.Sprintf(`{"chainId":1,"shanghaiTime":%d,"cancunTime":%d}`, passed, future)),
		ELGenesisHash: [32]byte{1, 2, 3},
		ELGenesisTime: genesisTime,
	}
	key := mustKey(t)
	ln, err := createLocalNode(cfg, key, net.ParseIP("1.2.3.4"), nil, 9000, nil)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}

	mgr := NewENRManager(cfg, key, ln, true, false)
	headBlock, headTime := StaticHead()
	if _, err := mgr.UpdateENR(headBlock, headTime); err != nil {
		t.Fatalf("UpdateENR: %v", err)
	}

	eth, ok := ln.Record().Eth()
	if !ok || len(eth) == 0 {
		t.Fatal("EL identity did not advertise eth")
	}
	want := mgr.GetELFilter().GetCurrentForkID(headBlock, headTime)
	if eth[0].ForkID != want.Hash || eth[0].NextForkEpoch != want.Next {
		t.Fatalf("published eth = {%#x %d}, want current era {%#x %d}", eth[0].ForkID, eth[0].NextForkEpoch, want.Hash, want.Next)
	}
	if eth[0].NextForkEpoch != future {
		t.Fatalf("published Next = %d, want the upcoming fork %d", eth[0].NextForkEpoch, future)
	}
}

// The refresh tick calls UpdateENR every minute; an unchanged record must not
// bump the sequence number, because peers re-fetch on every bump.
func TestUpdateENR_NoSeqBumpWhenUnchanged(t *testing.T) {
	cfg := &Config{
		Logger:        quietLogger(),
		ELConfig:      mustChainConfig(t, `{"chainId":1,"shanghaiTime":1500}`),
		ELGenesisHash: [32]byte{4, 5, 6},
		ELGenesisTime: 1000,
	}
	key := mustKey(t)
	ln, err := createLocalNode(cfg, key, net.ParseIP("1.2.3.4"), nil, 9000, nil)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}

	mgr := NewENRManager(cfg, key, ln, true, false)
	headBlock, headTime := StaticHead()
	if _, err := mgr.UpdateENR(headBlock, headTime); err != nil {
		t.Fatalf("first UpdateENR: %v", err)
	}
	seq := ln.Record().Seq()

	for i := 0; i < 3; i++ {
		if _, err := mgr.UpdateENR(StaticHead()); err != nil {
			t.Fatalf("repeat UpdateENR: %v", err)
		}
	}
	if got := ln.Record().Seq(); got != seq {
		t.Fatalf("sequence advanced from %d to %d without a field change", seq, got)
	}
}

func mustChainConfig(t *testing.T, jsonCfg string) *elconfig.ChainConfig {
	t.Helper()
	cfg, err := elconfig.ParseChainConfig([]byte(jsonCfg))
	if err != nil {
		t.Fatalf("ParseChainConfig: %v", err)
	}
	return cfg
}

// newServeAllTestService builds a Service with an EL table and ENR manager,
// enough to exercise checkAndAddNode admission.
func newServeAllTestService(t *testing.T, serveAll bool) *Service {
	t.Helper()

	logger := quietLogger()
	database := newTestDatabase(t)

	cfg := &Config{
		Logger:        logger,
		Database:      database,
		ELConfig:      &elconfig.ChainConfig{},
		ELGenesisHash: [32]byte{1, 2, 3},
		ELGenesisTime: 1000,
		ServeAll:      serveAll,
	}

	key := mustKey(t)
	ln, err := createLocalNode(cfg, key, net.ParseIP("1.2.3.4"), nil, 9000, nil)
	if err != nil {
		t.Fatalf("createLocalNode: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	s := &Service{config: cfg, ctx: ctx, enrManager: NewENRManager(cfg, key, ln, true, false)}
	s.elNodeDB = nodes.NewNodeDB(ctx, database, db.LayerEL, logger)
	s.elTable, err = s.createTable(ln.ID(), s.elNodeDB, "EL")
	if err != nil {
		t.Fatalf("createTable: %v", err)
	}

	return s
}

// A node advertising neither eth nor eth2 is unclassifiable: rejected in the
// default classified mode, admitted under --serve-all.
func TestServeAll_AdmitsUnclassifiableNode(t *testing.T) {
	for _, tc := range []struct {
		name      string
		serveAll  bool
		wantAdded bool
	}{
		{name: "classified rejects", serveAll: false, wantAdded: false},
		{name: "serve-all admits", serveAll: true, wantAdded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newServeAllTestService(t, tc.serveAll)

			record := storedENRWith(t, mustKey(t), nil)
			n, err := v5node.New(record)
			if err != nil {
				t.Fatalf("v5node.New: %v", err)
			}

			if got := s.checkAndAddNode(n); got != tc.wantAdded {
				t.Fatalf("checkAndAddNode = %v, want %v", got, tc.wantAdded)
			}
		})
	}
}

// Serve-all makes no fork-based admission decision, so it must not move the EL
// admission counters.
func TestServeAll_LeavesAdmissionCountersUntouched(t *testing.T) {
	s := newServeAllTestService(t, true)

	record := storedENRWith(t, mustKey(t), map[string][]byte{"eth": {0x01, 0x02, 0x03, 0x04}})
	n, err := v5node.New(record)
	if err != nil {
		t.Fatalf("v5node.New: %v", err)
	}

	s.checkAndAddNode(n)

	if got := s.enrManager.GetELFilter().GetStats().TotalChecks; got != 0 {
		t.Fatalf("TotalChecks = %d under serve-all, want 0", got)
	}
}

// A node present in both tables must be served once, not once per table.
func TestFilterNodesForRequesterDedupes(t *testing.T) {
	s := newServeAllTestService(t, true)

	rec := storedENRWith(t, mustKey(t), nil)
	v5, err := v5node.New(rec)
	if err != nil {
		t.Fatalf("v5node.New: %v", err)
	}

	a := nodes.NewFromV5(v5, s.elNodeDB)
	b := nodes.NewFromV5(v5, s.elNodeDB)
	other := nodes.NewFromV5(mustV5Node(t), s.elNodeDB)

	requester := &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 30303}
	got := s.filterNodesForRequester([]*nodes.Node{a, b, other, a}, requester, true)
	if len(got) != 2 {
		t.Fatalf("filterNodesForRequester returned %d nodes, want 2", len(got))
	}
	if got[0].ID() != a.ID() || got[1].ID() != other.ID() {
		t.Errorf("filterNodesForRequester did not keep first occurrences in order")
	}
}

func TestOnNodeSeenV4UpdatesRestoredAddress(t *testing.T) {
	s := newServeAllTestService(t, true)
	record := storedENRWith(t, mustKey(t), nil)
	oldAddr := &net.UDPAddr{IP: net.ParseIP("5.6.7.8"), Port: 9000}
	oldNode, err := v4node.FromENR(record, oldAddr)
	if err != nil {
		t.Fatalf("old v4 node: %v", err)
	}

	stored := nodes.NewFromV4(oldNode, s.elNodeDB)
	stored.SetLastSeen(time.Now())
	if !s.elTable.Add(stored) {
		t.Fatal("old node was not admitted")
	}

	waitForRows(t, s.config.Database, 1)

	var localID [32]byte
	restoredTable, err := s.createTable(localID, s.elNodeDB, "EL")
	if err != nil {
		t.Fatalf("create restored table: %v", err)
	}
	if err := restoredTable.LoadInitialNodesFromDB(); err != nil {
		t.Fatalf("load restored table: %v", err)
	}
	s.elTable = restoredTable

	newAddr := &net.UDPAddr{IP: net.ParseIP("9.9.9.9"), Port: 9100}
	movedNode, err := v4node.FromENR(record, newAddr)
	if err != nil {
		t.Fatalf("moved v4 node: %v", err)
	}
	s.onNodeSeenV4(movedNode, time.Now())

	got := s.onFindNodeV4(nil, movedNode.IDBytes(), &net.UDPAddr{IP: net.ParseIP("8.8.4.4"), Port: 30303})
	if len(got) != 1 {
		t.Fatalf("FINDNODE returned %d nodes, want 1", len(got))
	}
	if addr := got[0].Addr(); !addr.IP.Equal(newAddr.IP) || addr.Port != newAddr.Port {
		t.Errorf("FINDNODE address = %v, want %v", addr, newAddr)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		reloaded, loadErr := s.elNodeDB.Load(movedNode.ID())
		if loadErr == nil && reloaded.Addr().IP.Equal(newAddr.IP) && reloaded.Addr().Port == newAddr.Port {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("persisted address did not move to %v", newAddr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestOnNodeSeenV4RestoresStoredRecord: the discv4 handler recreates an evicted
// node without a record. Taking the stored one keeps PONG-driven ENR refresh,
// which needs a known sequence, working for that peer.
func TestOnNodeSeenV4RestoresStoredRecord(t *testing.T) {
	s := newServeAllTestService(t, true)
	record := storedENRWith(t, mustKey(t), nil)
	addr := &net.UDPAddr{IP: net.ParseIP("5.6.7.8"), Port: 9000}
	oldNode, err := v4node.FromENR(record, addr)
	if err != nil {
		t.Fatalf("old v4 node: %v", err)
	}
	if !s.elTable.Add(nodes.NewFromV4(oldNode, s.elNodeDB)) {
		t.Fatal("old node was not admitted")
	}

	recreated := v4node.New(oldNode.PublicKey(), addr)
	s.onNodeSeenV4(recreated, time.Now())

	if got := recreated.ENR(); got == nil || got.Seq() != record.Seq() {
		t.Fatalf("recreated node record = %v, want the stored record", got)
	}
}

func mustV5Node(t *testing.T) *v5node.Node {
	t.Helper()
	n, err := v5node.New(storedENRWith(t, mustKey(t), nil))
	if err != nil {
		t.Fatalf("v5node.New: %v", err)
	}
	return n
}

// New binds the UDP socket, so Stop must release it even when Start never
// ran, or the port stays taken for the rest of the process.
func TestStopReleasesUnstartedService(t *testing.T) {
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	probe.Close()

	newService := func() *Service {
		t.Helper()
		cfg := DefaultConfig()
		cfg.PrivateKey = mustKey(t)
		cfg.Database = newTestDatabase(t)
		cfg.Logger = quietLogger()
		cfg.BindIP = net.IPv4(127, 0, 0, 1)
		cfg.BindPort = port
		cfg.ENRIP = net.IPv4(127, 0, 0, 1)
		cfg.ENRIPProvided = true
		cfg.ELConfig = &elconfig.ChainConfig{}
		cfg.ELGenesisHash = [32]byte{1}
		cfg.ELGenesisTime = 1
		svc, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return svc
	}

	svc := newService()
	if err := svc.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := svc.Stop(); err == nil {
		t.Error("second Stop should fail")
	}
	if err := svc.Start(); err == nil {
		t.Error("Start after Stop should fail")
	}

	if err := newService().Stop(); err != nil {
		t.Fatalf("Stop on the rebound service: %v", err)
	}
}
