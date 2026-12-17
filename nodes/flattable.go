package nodes

import (
	"fmt"
	"math/rand"
	"sort"
	"sync"
	"time"

	"github.com/ethpandaops/bootnodoor/discv5/node"
	"github.com/sirupsen/logrus"
)

// FlatTable configuration constants
const (
	// DefaultMaxActiveNodes is the maximum number of nodes to keep in the active state
	DefaultMaxActiveNodes = 500

	// DefaultSweepPercent is the percentage of active nodes to rotate during sweep
	DefaultSweepPercent = 10
)

// ForkScoringInfo contains fork digest information for node scoring.
type ForkScoringInfo struct {
	// CurrentForkDigest is the current expected fork digest
	CurrentForkDigest [4]byte

	// PreviousForkDigest is the previous fork digest (current - 1)
	PreviousForkDigest [4]byte

	// GenesisForkDigest is the genesis fork digest
	GenesisForkDigest [4]byte

	// GracePeriodEnd is when the grace period for the previous fork ends
	// If zero, there is no grace period active
	GracePeriodEnd time.Time
}

// FlatTable is a flat node storage with capped active nodes.
//
// Unlike the bucket-based Kademlia table, this maintains:
//   - All nodes in DB (active and inactive)
//   - Capped active nodes in memory (max 500)
//   - Distributed ping scheduling
//   - Periodic active/inactive rotation
type FlatTable struct {
	// localID is our node ID
	localID [32]byte

	// db is the primary node storage
	db *NodeDB

	// activeNodes maps node ID to node for quick lookups
	// Only contains nodes in active state (max maxActiveNodes)
	activeNodes map[[32]byte]*Node

	// maxActiveNodes is the cap for active nodes
	maxActiveNodes int

	// ipLimiter enforces per-IP node limits
	ipLimiter *IPLimiter

	// maxNodesPerIP is the maximum nodes allowed per IP
	maxNodesPerIP int

	// maxNodeAge is the maximum time since last seen
	maxNodeAge time.Duration

	// maxFailures is the maximum consecutive failures
	maxFailures int

	// sweepPercent is percentage of nodes to rotate during sweep
	sweepPercent int

	// nodeChangedCallback is called when nodes are added/updated
	nodeChangedCallback NodeChangedCallback

	// admitPersistedNode validates nodes before DB promotion
	admitPersistedNode func(*Node) bool

	// mu protects the active nodes map and stats
	mu sync.RWMutex

	// logger for debug messages
	logger logrus.FieldLogger

	// forkScoringInfo contains fork digest information for node scoring
	forkScoringInfo *ForkScoringInfo

	// Stats tracking
	admissionRejections int
	ipLimitRejections   int
	deadNodesRemoved    int
	nodesPromoted       int
	nodesDemoted        int
}

// FlatTableConfig contains configuration for the flat table.
type FlatTableConfig struct {
	// LocalID is our node ID
	LocalID [32]byte

	// DB is the primary node storage
	DB *NodeDB

	// MaxActiveNodes is the maximum number of active nodes (default 500)
	MaxActiveNodes int

	// MaxNodesPerIP is the maximum nodes allowed per IP address
	MaxNodesPerIP int

	// MaxNodeAge is the maximum time since last seen
	MaxNodeAge time.Duration

	// MaxFailures is the maximum consecutive failures
	MaxFailures int

	// SweepPercent is percentage of nodes to rotate during sweep (default 10%)
	SweepPercent int

	// NodeChangedCallback is called when a node is added or updated
	NodeChangedCallback NodeChangedCallback

	// AdmitPersistedNode validates a node before loading it from the DB
	AdmitPersistedNode func(*Node) bool

	// Logger for debug messages
	Logger logrus.FieldLogger
}

// NewFlatTable creates a new flat node table.
func NewFlatTable(cfg FlatTableConfig) (*FlatTable, error) {
	if cfg.DB == nil {
		return nil, fmt.Errorf("table: DB is required")
	}

	if cfg.MaxActiveNodes <= 0 {
		cfg.MaxActiveNodes = DefaultMaxActiveNodes
	}

	if cfg.MaxNodesPerIP <= 0 {
		cfg.MaxNodesPerIP = DefaultMaxNodesPerIP
	}

	if cfg.MaxNodeAge <= 0 {
		cfg.MaxNodeAge = DefaultMaxNodeAge
	}

	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = DefaultMaxFailures
	}

	if cfg.SweepPercent <= 0 || cfg.SweepPercent > 100 {
		cfg.SweepPercent = DefaultSweepPercent
	}

	t := &FlatTable{
		localID:             cfg.LocalID,
		db:                  cfg.DB,
		activeNodes:         make(map[[32]byte]*Node),
		maxActiveNodes:      cfg.MaxActiveNodes,
		ipLimiter:           NewIPLimiter(cfg.MaxNodesPerIP),
		maxNodesPerIP:       cfg.MaxNodesPerIP,
		maxNodeAge:          cfg.MaxNodeAge,
		maxFailures:         cfg.MaxFailures,
		sweepPercent:        cfg.SweepPercent,
		nodeChangedCallback: cfg.NodeChangedCallback,
		admitPersistedNode:  cfg.AdmitPersistedNode,
		logger:              cfg.Logger,
	}

	return t, nil
}

// LoadInitialNodesFromDB loads eligible nodes from DB into the active pool.
func (t *FlatTable) LoadInitialNodesFromDB() error {
	_, err := t.loadPersistedNodes(t.maxActiveNodes, false, func(visit func(*Node) bool) error {
		return t.db.VisitRandomNodes(t.maxNodeAge, t.maxFailures, visit)
	})
	if err != nil {
		return err
	}

	t.mu.RLock()
	count := len(t.activeNodes)
	t.mu.RUnlock()
	t.logger.WithField("count", count).Info("loaded nodes into active pool")
	return nil
}

func (t *FlatTable) loadPersistedNodes(target int, countPromotions bool, scan func(func(*Node) bool) error) (int, error) {
	loaded := 0
	err := scan(func(n *Node) bool {
		// The scan's SQL already applies the IsAlive criteria; only the
		// identity and membership checks remain, and both are cheaper than
		// the fork classification below.
		if n.ID() == t.localID {
			return true
		}
		t.mu.RLock()
		_, exists := t.activeNodes[n.ID()]
		t.mu.RUnlock()
		if exists {
			return true
		}
		if t.admitPersistedNode != nil && !t.admitPersistedNode(n) {
			return true
		}

		t.mu.Lock()
		if len(t.activeNodes) >= target {
			t.mu.Unlock()
			return false
		}
		if _, exists := t.activeNodes[n.ID()]; exists || !t.ipLimiter.Add(n) {
			t.mu.Unlock()
			return true
		}
		t.activeNodes[n.ID()] = n
		if countPromotions {
			t.nodesPromoted++
		}
		full := len(t.activeNodes) >= target
		t.mu.Unlock()

		n.SetLastActive(time.Now())
		if err := t.db.QueueUpdate(n); err != nil {
			t.logger.WithError(err).Warn("failed to mark node as active")
		}
		if t.nodeChangedCallback != nil {
			t.nodeChangedCallback(n)
		}
		loaded++
		return !full
	})
	return loaded, err
}

// Add adds a node to the active pool.
//
// This method handles adding nodes to the active in-memory pool with the following strategy:
// - For nodes that already exist in active pool: updates ENR if newer.
// - For new nodes: adds to active pool even if over capacity (up to hard limit).
// - Hard limit: 2x maxActiveNodes. If reached, triggers immediate sweep.
// - IP limiter is still enforced.
//
// This allows newly discovered nodes (which may not be working) to be added without
// rejecting them immediately. The next sweep will clean up excess nodes.
//
// DB writes must be handled by caller.
func (t *FlatTable) Add(n *Node) bool {
	if n == nil {
		return false
	}

	nodeID := n.ID()

	// Don't add self
	if nodeID == t.localID {
		return false
	}

	t.mu.Lock()
	currentSize := len(t.activeNodes)

	// Check if already in active pool
	if existing, exists := t.activeNodes[nodeID]; exists {
		t.mu.Unlock()

		// Adopt protocols the entry lacks. A peer found over discv4 can be admitted
		// as v5-only first if its handshake completes before the v4 admission lands;
		// keeping only the newer ENR would drop the v4 pointer and persist the peer
		// as v5-only.
		//
		// Only from a record at least as new as the entry's: senders use the adopted
		// protocol node's own address, so taking one from an older record would point
		// that protocol at an endpoint the peer has already moved off.
		adopted, advanced := existing.AdoptProtocolsFrom(n)

		// One limiter pass against the entry's final addr covers both a SetV4
		// move before this call and a record advance during adoption
		// (IPLimiter.Add migrates the count to the new IP).
		if !t.resyncIPOrEvict(existing) {
			return false
		}

		if adopted || advanced {
			if err := t.db.QueueUpdate(existing); err != nil {
				t.logger.WithError(err).WithField("peerID", existing.PeerID()).Debug("failed to queue node update")
			}

			if t.nodeChangedCallback != nil {
				t.nodeChangedCallback(existing)
			}
		}
		return true
	}

	// Check hard limit: 2x max capacity
	hardLimit := t.maxActiveNodes * 2
	if currentSize >= hardLimit {
		t.mu.Unlock()
		t.logger.WithFields(logrus.Fields{
			"currentSize": currentSize,
			"hardLimit":   hardLimit,
			"peerID":      n.PeerID(),
		}).Warn("hard limit reached, triggering immediate sweep")

		// Trigger immediate sweep to make room
		t.performImmediateSweep()

		// Try again after sweep
		t.mu.Lock()
		currentSize = len(t.activeNodes)
		if currentSize >= hardLimit {
			t.mu.Unlock()
			t.logger.WithField("peerID", n.PeerID()).Warn("still at hard limit after sweep, rejecting node")
			return false
		}
		// Continue with lock held
	}

	// Check IP limiter
	canAddIP := t.ipLimiter.CanAdd(n)
	if !canAddIP {
		t.ipLimitRejections++
		t.mu.Unlock()
		t.logger.WithField("peerID", n.PeerID()).Debug("IP limit reached, rejecting node")
		return false
	}

	// Add to active pool (even if over soft capacity)
	t.activeNodes[nodeID] = n
	t.ipLimiter.Add(n)
	t.nodesPromoted++

	overCapacity := currentSize >= t.maxActiveNodes
	t.mu.Unlock()

	if overCapacity {
		t.logger.WithFields(logrus.Fields{
			"peerID":      n.PeerID(),
			"addr":        n.Addr(),
			"currentSize": currentSize + 1,
			"maxActive":   t.maxActiveNodes,
		}).Debugf("added alive node to active pool (over capacity)")
	} else {
		t.logger.WithFields(logrus.Fields{
			"peerID": n.PeerID(),
			"addr":   n.Addr(),
		}).Debug("added node to active pool")
	}

	// Queue ENR update to DB and mark as active
	n.MarkDirty(DirtyENR)
	n.SetLastActive(time.Now())
	if err := t.db.QueueUpdate(n); err != nil {
		t.logger.WithError(err).WithField("peerID", n.PeerID()).Debug("failed to queue admitted node")
	}

	if t.nodeChangedCallback != nil {
		t.nodeChangedCallback(n)
	}

	return true
}

// Remove evicts a node from the active pool. It returns the removed node, or
// nil when the node was not active. The caller persists the node.
func (t *FlatTable) Remove(nodeID [32]byte) *Node {
	t.mu.Lock()
	defer t.mu.Unlock()

	n, active := t.activeNodes[nodeID]
	if !active {
		return nil
	}
	delete(t.activeNodes, nodeID)
	t.ipLimiter.Remove(nodeID)
	t.nodesDemoted++
	return n
}

// resyncIPOrEvict re-registers an active entry with the IP limiter under its
// current addr and reports whether it stays in the pool. On rejection the
// entry is evicted and queued for persistence.
func (t *FlatTable) resyncIPOrEvict(existing *Node) bool {
	nodeID := existing.ID()

	t.mu.Lock()
	if _, active := t.activeNodes[nodeID]; !active || t.ipLimiter.Add(existing) {
		t.mu.Unlock()
		return true
	}
	delete(t.activeNodes, nodeID)
	t.ipLimiter.Remove(nodeID)
	t.ipLimitRejections++
	t.nodesDemoted++
	t.mu.Unlock()

	existing.SetLastActive(time.Now())
	if err := t.db.QueueUpdate(existing); err != nil {
		t.logger.WithError(err).WithField("peerID", existing.PeerID()).Debug("failed to queue rejected node update")
	}
	return false
}

// CanAddNodeByIP checks if we can add a node based on IP limits.
// This checks against all nodes (active + inactive) in the DB.
func (t *FlatTable) CanAddNodeByIP(n *Node) bool {
	// Count nodes with same IP in DB
	allNodes := t.db.List()
	sameIPCount := 0
	nodeIP := n.Addr().IP.String()

	for _, existing := range allNodes {
		if existing.Addr().IP.String() == nodeIP {
			sameIPCount++
		}
	}

	return sameIPCount < t.maxNodesPerIP
}

// Get retrieves a node by ID.
// First checks active nodes, then falls back to DB.
func (t *FlatTable) Get(nodeID [32]byte) *Node {
	t.mu.RLock()
	// Check active nodes first
	if n, exists := t.activeNodes[nodeID]; exists {
		t.mu.RUnlock()
		return n
	}
	t.mu.RUnlock()

	// Fall back to DB
	n, err := t.db.Load(nodeID)
	if err != nil {
		return nil
	}
	return n
}

// GetActiveNodes returns a copy of all active nodes.
func (t *FlatTable) GetActiveNodes() []*Node {
	t.mu.RLock()
	defer t.mu.RUnlock()

	result := make([]*Node, 0, len(t.activeNodes))
	for _, n := range t.activeNodes {
		result = append(result, n)
	}
	return result
}

// GetRandomActiveNodes returns up to k random active nodes.
func (t *FlatTable) GetRandomActiveNodes(k int) []*Node {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if len(t.activeNodes) == 0 {
		return nil
	}

	// Collect all active nodes
	allActive := make([]*Node, 0, len(t.activeNodes))
	for _, n := range t.activeNodes {
		allActive = append(allActive, n)
	}

	// Shuffle and take first k
	rand.Shuffle(len(allActive), func(i, j int) {
		allActive[i], allActive[j] = allActive[j], allActive[i]
	})

	if k > len(allActive) {
		k = len(allActive)
	}

	return allActive[:k]
}

// FindClosestNodes finds the k closest active nodes to the target ID.
func (t *FlatTable) FindClosestNodes(target [32]byte, k int) []*Node {
	allActive := t.GetActiveNodes()
	activeNodes := make([]*Node, 0, len(allActive))
	for _, n := range allActive {
		if n.IsAlive(t.maxNodeAge, t.maxFailures) {
			activeNodes = append(activeNodes, n)
		}
	}

	if len(activeNodes) == 0 {
		return nil
	}

	// Get node IDs
	nodeIDs := nodesToIDs(activeNodes)

	// Convert [][32]byte to []node.ID for FindClosest
	nodeIDsForFind := make([]node.ID, len(nodeIDs))
	for i, id := range nodeIDs {
		nodeIDsForFind[i] = node.ID(id)
	}

	// Find k closest IDs using the discv5/node utility function
	closestIDs := node.FindClosest(node.ID(target), nodeIDsForFind, k)

	// Convert IDs back to nodes
	nodeMap := nodesMap(activeNodes)
	result := make([]*Node, 0, len(closestIDs))
	for _, id := range closestIDs {
		if n, exists := nodeMap[[32]byte(id)]; exists {
			result = append(result, n)
		}
	}

	return result
}

// PerformSweep rotates nodes between active and inactive pools.
//
// This should be called periodically (e.g., every 10 minutes).
// Only demotes nodes when over capacity. When at or under capacity, nodes are kept
// to allow newly discovered nodes to be tested before being demoted.
// Loads inactive nodes from DB and tries to promote them to fill available slots.
func (t *FlatTable) PerformSweep() {
	t.PruneDeadNodes()

	t.mu.Lock()
	activeCount := len(t.activeNodes)
	t.mu.Unlock()

	// Calculate how many nodes to demote
	var demoteCount int
	var reason string

	sweepMax := activeCount
	if sweepMax > t.maxActiveNodes {
		sweepMax = t.maxActiveNodes
	}
	sweepCount := int(float64(sweepMax) * float64(t.sweepPercent) / 100.0)

	if activeCount > t.maxActiveNodes {
		// Over capacity - remove excess only
		demoteCount = activeCount - t.maxActiveNodes
		reason = "demote excess"
	} else {
		// At or under capacity - don't demote any nodes
		// This allows newly discovered nodes to remain and be tested
		demoteCount = 0
		reason = "active sweep"
	}

	// Only process demotion if we need to demote nodes
	var demotedCount int
	var slotsAvailable int

	if demoteCount > 0 {
		// Get active nodes sorted by priority (worst first)
		// Priority: dead nodes first, then by lowest score
		activeNodes := t.GetActiveNodes()

		// Get fork scoring info for node ranking
		t.mu.RLock()
		forkInfo := t.forkScoringInfo
		t.mu.RUnlock()

		sort.Slice(activeNodes, func(i, j int) bool {
			// Dead nodes first
			iDead := !activeNodes[i].IsAlive(t.maxNodeAge, t.maxFailures)
			jDead := !activeNodes[j].IsAlive(t.maxNodeAge, t.maxFailures)
			if iDead != jDead {
				return iDead // Dead nodes come first
			}
			// Then by score (lowest first) - use fork-aware scoring
			return activeNodes[i].CalculateScore(forkInfo) < activeNodes[j].CalculateScore(forkInfo)
		})

		// Demote nodes from active pool
		nodesToDemote := activeNodes
		if len(nodesToDemote) > demoteCount {
			nodesToDemote = nodesToDemote[:demoteCount]
		}

		t.mu.Lock()
		for _, n := range nodesToDemote {
			nodeID := n.ID()
			delete(t.activeNodes, nodeID)
			t.ipLimiter.Remove(nodeID)
			t.nodesDemoted++

			// Do full update to store latest request stats & timestamps
			n.MarkDirty(DirtyFull)
		}
		demotedCount = len(nodesToDemote)
		slotsAvailable = t.maxActiveNodes - len(t.activeNodes)
		t.mu.Unlock()
	} else {
		// No demotion needed
		t.mu.Lock()
		slotsAvailable = t.maxActiveNodes - len(t.activeNodes)
		t.mu.Unlock()
	}

	// Add sweep count to promote inactive nodes
	slotsAvailable += sweepCount

	// Load inactive nodes from DB and try to promote them
	if slotsAvailable > 0 {
		promotedCount, err := t.loadPersistedNodes(t.maxActiveNodes+sweepCount, true, func(visit func(*Node) bool) error {
			return t.db.VisitInactiveNodes(t.maxNodeAge, t.maxFailures, visit)
		})
		if err != nil {
			t.logger.WithError(err).Warn("failed to load inactive nodes")
		}

		if promotedCount > 0 || demotedCount > 0 {
			t.logger.WithFields(logrus.Fields{
				"promoted": promotedCount,
				"demoted":  demotedCount,
				"reason":   reason,
				"slots":    slotsAvailable,
				"sweep":    sweepCount,
			}).Info("active pool sweep completed")
		}
	}
}

// PruneDeadNodes removes dead nodes from the active pool.
func (t *FlatTable) PruneDeadNodes() int {
	now := time.Now()
	var removed []*Node

	t.mu.Lock()
	for nodeID, n := range t.activeNodes {
		if n.IsAlive(t.maxNodeAge, t.maxFailures) {
			continue
		}
		delete(t.activeNodes, nodeID)
		t.ipLimiter.Remove(nodeID)
		removed = append(removed, n)
	}
	t.deadNodesRemoved += len(removed)
	t.nodesDemoted += len(removed)
	t.mu.Unlock()

	for _, n := range removed {
		n.SetLastActive(now)
		n.MarkDirty(DirtyStats)
		if err := t.db.QueueUpdate(n); err != nil {
			t.logger.WithError(err).WithField("peerID", n.PeerID()).Debug("failed to queue dead node update")
		}
	}

	return len(removed)
}

// performImmediateSweep performs an immediate sweep to reduce the active pool size.
// This is called when the hard limit (2x capacity) is reached.
// It aggressively demotes nodes to bring the pool back to the soft limit.
func (t *FlatTable) performImmediateSweep() {
	t.logger.Warn("performing immediate sweep due to hard limit")

	t.mu.Lock()
	activeCount := len(t.activeNodes)
	t.mu.Unlock()

	// Calculate how many nodes to demote - bring back to max capacity
	demoteCount := activeCount - t.maxActiveNodes
	if demoteCount <= 0 {
		t.logger.Debug("immediate sweep: already at or under capacity")
		return
	}

	// Get active nodes sorted by priority (worst first)
	// Priority: dead nodes first, then by lowest score
	activeNodes := t.GetActiveNodes()

	// Get fork scoring info for node ranking
	t.mu.RLock()
	forkInfo := t.forkScoringInfo
	t.mu.RUnlock()

	sort.Slice(activeNodes, func(i, j int) bool {
		// Dead nodes first
		iDead := !activeNodes[i].IsAlive(t.maxNodeAge, t.maxFailures)
		jDead := !activeNodes[j].IsAlive(t.maxNodeAge, t.maxFailures)
		if iDead != jDead {
			return iDead // Dead nodes come first
		}
		// Then by score (lowest first) - use fork-aware scoring
		return activeNodes[i].CalculateScore(forkInfo) < activeNodes[j].CalculateScore(forkInfo)
	})

	// Demote worst nodes from active pool
	nodesToDemote := activeNodes
	if len(nodesToDemote) > demoteCount {
		nodesToDemote = nodesToDemote[:demoteCount]
	}

	t.mu.Lock()
	for _, n := range nodesToDemote {
		nodeID := n.ID()
		delete(t.activeNodes, nodeID)
		t.ipLimiter.Remove(nodeID)
		t.nodesDemoted++

		// Update last_active to mark as inactive
		n.SetLastActive(time.Now())
		if err := t.db.QueueUpdate(n); err != nil {
			t.logger.WithError(err).Warn("failed to mark node as inactive")
		}
	}
	demotedCount := len(nodesToDemote)
	newSize := len(t.activeNodes)
	t.mu.Unlock()

	t.logger.WithFields(logrus.Fields{
		"demoted": demotedCount,
		"newSize": newSize,
		"target":  t.maxActiveNodes,
	}).Warn("immediate sweep complete")
}

// Size returns the total number of nodes (active + inactive).
func (t *FlatTable) Size() int {
	return t.db.Count()
}

// ActiveSize returns the number of active nodes.
func (t *FlatTable) ActiveSize() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.activeNodes)
}

// GetStats returns statistics about the table.
//
// Active comes from memory and persisted from the database, so the two are
// counted as sets rather than subtracted: an admission whose write has not
// landed yet would otherwise report more active than total.
func (t *FlatTable) GetStats() TableStats {
	persisted := t.db.PersistedIDs()

	t.mu.RLock()
	defer t.mu.RUnlock()

	activeCount := len(t.activeNodes)

	inactiveCount := 0
	totalCount := activeCount
	for _, id := range persisted {
		if _, active := t.activeNodes[id]; !active {
			inactiveCount++
			totalCount++
		}
	}

	return TableStats{
		TotalNodes:          totalCount,
		ActiveNodes:         activeCount,
		InactiveNodes:       inactiveCount,
		AdmissionRejections: t.admissionRejections,
		IPLimitRejections:   t.ipLimitRejections,
		DeadNodesRemoved:    t.deadNodesRemoved,
		IPStats:             t.ipLimiter.GetStats(),
	}
}

// GetBucketNodes is kept for compatibility but returns empty for flat table.
func (t *FlatTable) GetBucketNodes(bucketIndex int) []*Node {
	return nil
}

// SetForkScoringInfo updates the fork scoring information used for node ranking.
// This should be called periodically to reflect fork changes.
func (t *FlatTable) SetForkScoringInfo(info *ForkScoringInfo) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.forkScoringInfo = info
}

// GetNodesByDistance returns nodes at specific distances with score-weighted random selection.
//
// For each requested distance, it finds all matching nodes and selects up to k nodes
// with probability weighted by their score (RTT, success rate, fork compatibility).
//
// This ensures:
//   - Different results on each call (randomized)
//   - Better nodes are returned more frequently (score-weighted)
//   - Specific distances are respected
func (t *FlatTable) GetNodesByDistance(targetID [32]byte, distances []uint, k int) []*Node {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if len(t.activeNodes) == 0 {
		return nil
	}

	// Collect all live active nodes
	allNodes := make([]*Node, 0, len(t.activeNodes))
	for _, n := range t.activeNodes {
		if n.IsAlive(t.maxNodeAge, t.maxFailures) {
			allNodes = append(allNodes, n)
		}
	}

	// Filter by distance if not requesting all (256)
	var candidateNodes []*Node
	if len(distances) == 1 && distances[0] == 256 {
		// Special case: return all nodes
		candidateNodes = allNodes
	} else {
		// Filter by specific distances
		distanceMap := make(map[int]bool)
		for _, d := range distances {
			distanceMap[int(d)] = true
		}

		for _, n := range allNodes {
			dist := node.LogDistance(node.ID(targetID), node.ID(n.ID()))
			if distanceMap[dist] {
				candidateNodes = append(candidateNodes, n)
			}
		}
	}

	if len(candidateNodes) == 0 {
		return nil
	}

	// If we have fewer candidates than k, return all
	if len(candidateNodes) <= k {
		return candidateNodes
	}

	// Score-weighted random selection
	return t.selectByScore(candidateNodes, k)
}

// selectByScore performs score-weighted random selection of k nodes.
//
// Nodes with higher scores have higher probability of being selected.
// This ensures diversity while favoring better nodes.
func (t *FlatTable) selectByScore(nodes []*Node, k int) []*Node {
	if len(nodes) <= k {
		return nodes
	}

	// Calculate scores for all nodes
	type scoredNode struct {
		node  *Node
		score float64
	}

	scoredNodes := make([]scoredNode, len(nodes))
	totalScore := 0.0

	for i, n := range nodes {
		score := n.CalculateScore(t.forkScoringInfo)
		// Add small baseline to ensure all nodes have some probability
		score = score + 0.1
		scoredNodes[i] = scoredNode{node: n, score: score}
		totalScore += score
	}

	// If total score is zero (shouldn't happen with baseline), fall back to random
	if totalScore == 0 {
		rand.Shuffle(len(nodes), func(i, j int) {
			nodes[i], nodes[j] = nodes[j], nodes[i]
		})
		return nodes[:k]
	}

	// Weighted random selection without replacement
	selected := make([]*Node, 0, k)
	remaining := make([]scoredNode, len(scoredNodes))
	copy(remaining, scoredNodes)
	currentTotal := totalScore

	for i := 0; i < k && len(remaining) > 0; i++ {
		// Pick a random value in [0, currentTotal)
		r := rand.Float64() * currentTotal

		// Find the node corresponding to this value
		sum := 0.0
		selectedIdx := 0
		for idx, sn := range remaining {
			sum += sn.score
			if sum >= r {
				selectedIdx = idx
				break
			}
		}

		// Add selected node
		selected = append(selected, remaining[selectedIdx].node)

		// Remove from remaining and update total
		currentTotal -= remaining[selectedIdx].score
		remaining = append(remaining[:selectedIdx], remaining[selectedIdx+1:]...)
	}

	return selected
}
