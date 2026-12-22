package session

import (
	"net"
	"sync"
	"time"

	"github.com/ethpandaops/bootnodoor/discv5/node"
	"github.com/sirupsen/logrus"
)

// DefaultSessionLifetime is the default lifetime for sessions (30 minutes).
const DefaultSessionLifetime = 30 * time.Minute

// DefaultMaxSessions is the default maximum number of cached sessions.
const DefaultMaxSessions = 1000

// Cache manages active sessions with peers.
//
// The cache provides:
//   - Fast session lookup by node ID and address
//   - Automatic session expiration and cleanup
//   - LRU eviction when the cache is full
//   - Thread-safe concurrent access
type Cache struct {
	// sessions maps node ID to session
	sessions map[node.ID]*Session

	// byAddr maps an address string to the node IDs with a session at it, so an
	// unauthenticated packet cannot make GetByAddr scan every session. Several
	// identities can share one UDP socket.
	byAddr map[string]map[node.ID]struct{}

	// sessionLifetime is how long sessions remain valid
	sessionLifetime time.Duration

	// maxSessions is the maximum number of sessions to cache
	maxSessions int

	// mu protects the sessions map
	mu sync.RWMutex

	// logger for debug messages
	logger logrus.FieldLogger
}

// NewCache creates a new session cache.
//
// Parameters:
//   - maxSessions: Maximum number of sessions to cache (0 = unlimited)
//   - sessionLifetime: How long sessions remain valid (0 = default 30min)
//   - logger: Optional logger for debug messages
//
// Example:
//
//	cache := NewCache(1000, 30*time.Minute, logger)
//	defer cache.Close()
func NewCache(maxSessions int, sessionLifetime time.Duration, logger logrus.FieldLogger) *Cache {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}

	if sessionLifetime <= 0 {
		sessionLifetime = DefaultSessionLifetime
	}

	return &Cache{
		sessions:        make(map[node.ID]*Session),
		byAddr:          make(map[string]map[node.ID]struct{}),
		sessionLifetime: sessionLifetime,
		maxSessions:     maxSessions,
		logger:          logger,
	}
}

// Get retrieves a session by node ID.
//
// Returns nil if no session exists or if the session has expired.
//
// Example:
//
//	session := cache.Get(remoteNodeID)
//	if session != nil {
//	    // Use session for encryption
//	}
func (c *Cache) Get(nodeID node.ID) *Session {
	c.mu.RLock()
	defer c.mu.RUnlock()

	session, exists := c.sessions[nodeID]
	if !exists {
		return nil
	}

	// Check if expired
	if session.IsExpired() {
		return nil
	}

	// Update last used time
	session.Touch()

	return session
}

// Put stores a session in the cache.
//
// If the cache is full, the least recently used session is evicted.
// If a session already exists for this node ID, it is replaced.
//
// Example:
//
//	cache.Put(session)
func (c *Cache) Put(session *Session) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Replacing an existing key frees no slot, so only evict when this Put grows
	// the map. Handshake recovery replaces a retained session by node ID; without
	// this check it would evict an unrelated live peer and leave the map short.
	old, replacing := c.sessions[session.RemoteID]
	if replacing {
		c.unindexLocked(old)
	} else if len(c.sessions) >= c.maxSessions {
		// Find and remove the least recently used session
		c.evictLRU()
	}

	// Store the session
	c.sessions[session.RemoteID] = session
	c.indexLocked(session.RemoteID, session.Addr())

	c.logger.WithField("nodeID", session.RemoteID).WithField("addr", session.Addr()).WithField("lifetime", c.sessionLifetime).Trace("cached new session")
}

// Delete removes a session from the cache.
//
// Example:
//
//	cache.Delete(remoteNodeID)
func (c *Cache) Delete(nodeID node.ID) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if session, ok := c.sessions[nodeID]; ok {
		c.unindexLocked(session)
		delete(c.sessions, nodeID)
	}

	c.logger.WithField("nodeID", nodeID).Trace("deleted session")
}

// Count returns the number of cached sessions.
func (c *Cache) Count() int {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return len(c.sessions)
}

// CleanupExpired removes all expired sessions from the cache.
//
// This should be called periodically by a background goroutine.
//
// Returns the number of sessions removed.
//
// Example:
//
//	count := cache.CleanupExpired()
//	log.Printf("Removed %d expired sessions", count)
func (c *Cache) CleanupExpired() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	var toDelete []node.ID

	for id, session := range c.sessions {
		if session.IsExpired() {
			toDelete = append(toDelete, id)
		}
	}

	for _, id := range toDelete {
		c.unindexLocked(c.sessions[id])
		delete(c.sessions, id)
	}

	if len(toDelete) > 0 {
		c.logger.WithField("count", len(toDelete)).Info("cleaned up expired sessions")
	}

	return len(toDelete)
}

// evictSample is how many sessions evictLRU compares. An exact scan holds the write
// lock for the whole cache on every new peer once the cache is full; the oldest of a
// random sample is close to the least recently used one at any cache size.
const evictSample = 32

// evictLRU removes the least recently used of a random sample of sessions. Map
// iteration starts at a random position, which makes the sample random.
//
// Must be called with c.mu locked.
func (c *Cache) evictLRU() {
	if len(c.sessions) == 0 {
		return
	}

	var oldest *Session
	var oldestTime time.Time

	seen := 0
	for _, session := range c.sessions {
		session.mu.RLock()
		lastUsed := session.LastUsed
		session.mu.RUnlock()

		if oldest == nil || lastUsed.Before(oldestTime) {
			oldest = session
			oldestTime = lastUsed
		}
		if seen++; seen == evictSample {
			break
		}
	}

	c.unindexLocked(oldest)
	delete(c.sessions, oldest.RemoteID)

	c.logger.WithField("nodeID", oldest.RemoteID).WithField("lastUsed", time.Since(oldestTime)).Debug("evicted LRU session")
}

// Must be called with c.mu locked.
func (c *Cache) indexLocked(id node.ID, addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	key := addr.String()
	ids := c.byAddr[key]
	if ids == nil {
		ids = make(map[node.ID]struct{}, 1)
		c.byAddr[key] = ids
	}
	ids[id] = struct{}{}
}

// unindexLocked drops the address entry of a session that leaves the cache.
//
// Must be called with c.mu locked.
func (c *Cache) unindexLocked(session *Session) {
	addr := session.Addr()
	if addr == nil {
		return
	}
	key := addr.String()
	delete(c.byAddr[key], session.RemoteID)
	if len(c.byAddr[key]) == 0 {
		delete(c.byAddr, key)
	}
}

// UpdateAddr moves a cached session to a new address and keeps the address index
// in step with it.
func (c *Cache) UpdateAddr(session *Session, addr *net.UDPAddr) {
	c.mu.Lock()
	defer c.mu.Unlock()

	cached := c.sessions[session.RemoteID] == session
	if cached {
		c.unindexLocked(session)
	}
	session.UpdateAddr(addr)
	if cached {
		c.indexLocked(session.RemoteID, addr)
	}
}

// GetByAddr retrieves the most recently used live session at a network address.
func (c *Cache) GetByAddr(addr *net.UDPAddr) *Session {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var best *Session
	var bestUsed time.Time
	for id := range c.byAddr[addr.String()] {
		session := c.sessions[id]
		if session == nil || session.IsExpired() {
			continue
		}
		session.mu.RLock()
		lastUsed := session.LastUsed
		session.mu.RUnlock()
		if best == nil || lastUsed.After(bestUsed) {
			best, bestUsed = session, lastUsed
		}
	}
	if best != nil {
		best.Touch()
	}
	return best
}

// GetBySentNonce returns the live session at addr that sent nonce. Several
// identities can share one address, and only the one we sent the packet to can quote
// its nonce. atAddr reports whether any live session exists at addr.
func (c *Cache) GetBySentNonce(addr *net.UDPAddr, nonce []byte) (sess *Session, atAddr bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for id := range c.byAddr[addr.String()] {
		session := c.sessions[id]
		if session == nil || session.IsExpired() {
			continue
		}
		atAddr = true
		if session.SentNonce(nonce) {
			session.Touch()
			return session, true
		}
	}
	return nil, atAddr
}

// Stats returns statistics about the cache.
type Stats struct {
	Total   int
	Expired int
	Active  int
}

// GetStats returns statistics about cached sessions.
func (c *Cache) GetStats() Stats {
	c.mu.RLock()
	defer c.mu.RUnlock()

	stats := Stats{
		Total: len(c.sessions),
	}

	for _, session := range c.sessions {
		if session.IsExpired() {
			stats.Expired++
		} else {
			stats.Active++
		}
	}

	return stats
}

// GetNodeByID retrieves a node by ID from the session cache.
//
// Returns nil if no session exists or if the session has no node reference.
//
// This allows the session cache to act as a local node lookup table.
func (c *Cache) GetNodeByID(nodeID node.ID) *node.Node {
	session := c.Get(nodeID)
	if session == nil {
		return nil
	}

	return session.GetNode()
}

// Lifetime returns the configured session lifetime.
func (c *Cache) Lifetime() time.Duration {
	return c.sessionLifetime
}

// Close cleans up the cache and releases resources.
func (c *Cache) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.sessions = nil
	c.byAddr = nil

	return nil
}
