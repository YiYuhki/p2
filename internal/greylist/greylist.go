// Package greylist implements SMTP greylisting: the first delivery attempt for
// an unseen (client IP, sender, recipient) triplet is deferred with a temporary
// failure, and the triplet is accepted only when it is retried after a short
// delay. Legitimate MTAs retry and succeed; much spamware does not retry at
// all, so it never gets through.
//
// State is kept in memory, so it is per-instance and reset on restart (a
// restart just re-defers in-flight triplets, which legitimate senders retry).
package greylist

import (
	"container/list"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type entry struct {
	net    string    // client network key (see netKey)
	ip     string    // exact client address (see ipKey)
	first  time.Time // when the triplet was first seen
	last   time.Time // most recent attempt (passed entries only, for expiry)
	passed bool
	lru    *list.Element // position in the passed LRU (passed entries only)
}

const (
	// DefaultMaxEntries caps the number of tracked triplets. When the table
	// is full the oldest pending entry of the largest address of the network
	// with the most pending entries is evicted, so memory stays bounded under
	// a flood of distinct triplets and the gate never fails open.
	DefaultMaxEntries = 200000
	// passedShare is the share (in percent) of DefaultMaxEntries that passed
	// triplets may occupy; the least recently used one is evicted beyond it,
	// so room for new (pending) triplets is always available.
	passedShare = 80
	// DefaultMaxPendingPerIP caps the pending triplets of one client address.
	// Beyond it a new triplet of that address is deferred without being
	// recorded: a flooding address only hurts itself, and a large send
	// (more recipients than the cap, retried in order) drains over retries.
	DefaultMaxPendingPerIP = 200
	// DefaultMaxPendingPerNet caps the pending triplets of one client
	// network (/24, /64) in aggregate: one IPv6 /64 holds billions of
	// addresses, so the per-address quota alone would let a single
	// subscriber fill the whole table. At the cap the new triplet is still
	// recorded, after evicting the oldest pending entry of the network's
	// address with the most pending entries: the big contributor pays and a
	// neighbour with few entries is never shut out.
	DefaultMaxPendingPerNet = 1000
	// pendingTTL drops a pending triplet that was never retried long before
	// the general expiry: legitimate MTAs retry within minutes to an hour.
	pendingTTL = 4 * time.Hour
)

// counter tracks a pending count per key and finds a key with the largest
// count in amortised O(1).
type counter struct {
	n   map[string]int
	by  map[int]map[string]struct{}
	top int // upper bound of the largest count
}

func newCounter() *counter {
	return &counter{n: map[string]int{}, by: map[int]map[string]struct{}{}}
}

func (c *counter) add(k string, d int) {
	old := c.n[k]
	n := old + d
	if b := c.by[old]; old > 0 && b != nil {
		delete(b, k)
		if len(b) == 0 {
			delete(c.by, old)
		}
	}
	if n <= 0 {
		delete(c.n, k)
		return
	}
	c.n[k] = n
	b := c.by[n]
	if b == nil {
		b = map[string]struct{}{}
		c.by[n] = b
	}
	b[k] = struct{}{}
	c.top = max(c.top, n)
}

// largest returns a key with the largest count, or false if all are zero.
func (c *counter) largest() (string, bool) {
	for ; c.top > 0; c.top-- {
		for k := range c.by[c.top] {
			return k, true
		}
	}
	return "", false
}

// Greylist tracks triplets. The zero value is not usable; call New.
type Greylist struct {
	delay  time.Duration
	expiry time.Duration
	now    func() time.Time

	maxEntries    int
	maxPassed     int
	maxPendingIP  int
	maxPendingNet int

	mu   sync.Mutex
	seen map[string]*entry
	// ipQ holds each client address's pending triplet keys, oldest first.
	ipQ map[string][]string
	// nets counts pending triplets per network, netIPs per address within
	// each network: eviction takes from the largest of each.
	nets   *counter
	netIPs map[string]*counter
	// passed is the LRU of passed triplet keys, most recently used first.
	passed *list.List
}

// New returns a Greylist. delay is the minimum wait before a retry is accepted
// (default 1m); expiry is how long state is retained (default 36h).
func New(delay, expiry time.Duration) *Greylist {
	if delay <= 0 {
		delay = time.Minute
	}
	if expiry <= 0 {
		expiry = 36 * time.Hour
	}
	g := &Greylist{delay: delay, expiry: expiry, now: time.Now,
		maxPendingIP: DefaultMaxPendingPerIP, maxPendingNet: DefaultMaxPendingPerNet,
		seen: map[string]*entry{}, ipQ: map[string][]string{}, nets: newCounter(),
		netIPs: map[string]*counter{}, passed: list.New()}
	g.setMaxEntries(DefaultMaxEntries)
	return g
}

// setMaxEntries sets the table cap and the passed-entry cap derived from it.
func (g *Greylist) setMaxEntries(n int) {
	g.maxEntries = n
	g.maxPassed = max(1, n*passedShare/100)
}

// ipKey is the canonical form of one client address.
func ipKey(ip string) string {
	if a, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return strings.ToLower(strings.TrimSpace(ip))
}

// netKey groups client addresses the way retries arrive: legitimate senders
// often retry from another host of the same pool, and one subscriber owns a
// whole IPv6 /64. IPv4 is keyed by /24, IPv6 by /64.
func netKey(ip string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return strings.ToLower(ip)
	}
	a = a.Unmap().WithZone("")
	bits := 24
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

func key(network, from, to string) string {
	return strings.ToLower(network + "\x00" + from + "\x00" + to)
}

// Allow records a delivery attempt for the triplet and reports whether it may
// proceed now. The first attempt (and any retry sooner than delay) returns
// false — the caller should defer with a 4xx. Once the delay has elapsed the
// triplet passes and keeps passing until it expires or is evicted.
func (g *Greylist) Allow(ip, from, to string) bool {
	now := g.now()
	nk := netKey(ip)
	k := key(nk, from, to)
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.seen[k]
	if !ok {
		g.insertPending(k, nk, ipKey(ip), now)
		return false
	}
	if e.passed {
		e.last = now
		g.passed.MoveToFront(e.lru)
		return true
	}
	if now.Sub(e.first) >= g.delay {
		g.dropPending(e, k)
		e.passed, e.last = true, now
		e.lru = g.passed.PushFront(k)
		for g.passed.Len() > g.maxPassed {
			g.remove(g.passed.Back().Value.(string))
		}
		return true
	}
	// Still within the delay window; keep deferring without resetting first.
	return false
}

// insertPending records a new pending triplet within the caps (see
// DefaultMaxPendingPerIP and DefaultMaxPendingPerNet).
func (g *Greylist) insertPending(k, nk, ipk string, now time.Time) {
	if len(g.ipQ[ipk]) >= g.maxPendingIP {
		return
	}
	if g.nets.n[nk] >= g.maxPendingNet {
		g.evictFromNet(nk)
	}
	if len(g.seen) >= g.maxEntries {
		g.evictOne()
	}
	g.seen[k] = &entry{net: nk, ip: ipk, first: now, last: now}
	g.ipQ[ipk] = append(g.ipQ[ipk], k)
	g.nets.add(nk, 1)
	c := g.netIPs[nk]
	if c == nil {
		c = newCounter()
		g.netIPs[nk] = c
	}
	c.add(ipk, 1)
}

// evictFromNet removes the oldest pending entry of the address of network nk
// with the most pending entries.
func (g *Greylist) evictFromNet(nk string) {
	if c := g.netIPs[nk]; c != nil {
		if ipk, ok := c.largest(); ok {
			g.remove(g.ipQ[ipk][0])
		}
	}
}

// evictOne makes room in a full table: it evicts from the network with the
// most pending entries (taking from that network's largest address), so a
// flood only displaces its own or an equally large network's entries. Passed
// entries are capped below the table size, so this only falls back to the
// least recently used passed entry when nothing is pending (tiny tables).
func (g *Greylist) evictOne() {
	if nk, ok := g.nets.largest(); ok {
		g.evictFromNet(nk)
		return
	}
	if b := g.passed.Back(); b != nil {
		g.remove(b.Value.(string))
	}
}

// remove deletes triplet k and its index entries.
func (g *Greylist) remove(k string) {
	e, ok := g.seen[k]
	if !ok {
		return
	}
	if e.passed {
		g.passed.Remove(e.lru)
	} else {
		g.dropPending(e, k)
	}
	delete(g.seen, k)
}

// dropPending removes pending triplet k (entry e) from the pending indexes.
func (g *Greylist) dropPending(e *entry, k string) {
	q := g.ipQ[e.ip]
	for i, v := range q {
		if v == k {
			q = append(q[:i:i], q[i+1:]...)
			break
		}
	}
	if len(q) == 0 {
		delete(g.ipQ, e.ip)
	} else {
		g.ipQ[e.ip] = q
	}
	g.nets.add(e.net, -1)
	if c := g.netIPs[e.net]; c != nil {
		if c.add(e.ip, -1); len(c.n) == 0 {
			delete(g.netIPs, e.net)
		}
	}
}

// Sweep drops entries that have aged out: a passed triplet idle for longer than
// expiry, or a never-retried triplet older than max(4h, 4×delay) (at most
// expiry). Call it periodically.
func (g *Greylist) Sweep() {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, e := range g.seen {
		ref, ttl := e.first, min(g.expiry, max(pendingTTL, 4*g.delay))
		if e.passed {
			ref, ttl = e.last, g.expiry
		}
		if now.Sub(ref) > ttl {
			g.remove(k)
		}
	}
}

// Len reports the number of tracked triplets (for tests/metrics).
func (g *Greylist) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.seen)
}
