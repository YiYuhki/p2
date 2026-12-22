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
}

const (
	// DefaultMaxEntries caps the number of tracked triplets. At the cap a
	// pending (never passed) entry of the network with the most pending
	// entries is evicted to make room, so memory stays bounded under a flood
	// of distinct triplets and the gate never fails open.
	DefaultMaxEntries = 200000
	// DefaultMaxPendingPerIP caps the pending triplets of one client address
	// (exact IP: a neighbour in a shared cloud range must not be able to use
	// up a legitimate sender's quota).
	DefaultMaxPendingPerIP = 200
	// DefaultMaxPendingPerNet caps the pending triplets of one client
	// network (/24, /64) in aggregate: one IPv6 /64 holds billions of
	// addresses, so the per-address quota alone would let a single
	// subscriber fill the whole table.
	DefaultMaxPendingPerNet = 1000
	// pendingTTL drops a pending triplet that was never retried long before
	// the general expiry: legitimate MTAs retry within minutes to an hour.
	pendingTTL = 4 * time.Hour
)

// Greylist tracks triplets. The zero value is not usable; call New.
type Greylist struct {
	delay  time.Duration
	expiry time.Duration
	now    func() time.Time

	maxEntries    int
	maxPendingIP  int
	maxPendingNet int

	mu        sync.Mutex
	seen      map[string]*entry
	pendingIP map[string]int      // client address -> pending triplets
	pending   map[string][]string // client network -> pending triplet keys, oldest first
	// byCount indexes networks by their pending count so the largest one is
	// found in amortised O(1) for eviction; maxCount bounds the scan.
	byCount  map[int]map[string]struct{}
	maxCount int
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
		maxEntries: DefaultMaxEntries, maxPendingIP: DefaultMaxPendingPerIP, maxPendingNet: DefaultMaxPendingPerNet}
	g.resetPending()
	g.seen = make(map[string]*entry)
	return g
}

func (g *Greylist) resetPending() {
	g.pendingIP = make(map[string]int)
	g.pending = make(map[string][]string)
	g.byCount = make(map[int]map[string]struct{})
	g.maxCount = 0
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
// triplet passes and keeps passing until it expires.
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
		return true
	}
	if now.Sub(e.first) >= g.delay {
		e.passed, e.last = true, now
		g.dropPending(e, k)
		return true
	}
	// Still within the delay window; keep deferring without resetting first.
	return false
}

// insertPending adds a new pending triplet within the caps. A client address
// at its pending quota, or a network at its aggregate quota, is simply
// deferred without being recorded: evicting its oldest entry instead would
// let a large send (more recipients than the quota, retried in the same
// order) push out the triplets about to pass, so none ever would. Recorded
// triplets keep their place, pass on retry and free the slot.
func (g *Greylist) insertPending(k, nk, ipk string, now time.Time) {
	if g.pendingIP[ipk] >= g.maxPendingIP || len(g.pending[nk]) >= g.maxPendingNet {
		return
	}
	if len(g.seen) >= g.maxEntries {
		g.evictOne()
	}
	g.seen[k] = &entry{net: nk, ip: ipk, first: now, last: now}
	g.pendingIP[ipk]++
	old := len(g.pending[nk])
	g.pending[nk] = append(g.pending[nk], k)
	g.setCount(nk, old, old+1)
}

// setCount moves network nk from the old to the new pending-count bucket.
func (g *Greylist) setCount(nk string, old, n int) {
	if old > 0 {
		if b := g.byCount[old]; b != nil {
			delete(b, nk)
			if len(b) == 0 {
				delete(g.byCount, old)
			}
		}
	}
	if n > 0 {
		b := g.byCount[n]
		if b == nil {
			b = make(map[string]struct{})
			g.byCount[n] = b
		}
		b[nk] = struct{}{}
		g.maxCount = max(g.maxCount, n)
	}
}

// evictOne removes one entry: the oldest pending entry of the network with
// the most pending entries, so a flood only ever displaces its own (or an
// equally large network's) entries, never a small network's. A passed entry
// is removed only if nothing is pending.
func (g *Greylist) evictOne() {
	for ; g.maxCount > 0; g.maxCount-- {
		for nk := range g.byCount[g.maxCount] {
			k := g.pending[nk][0]
			g.dropPending(g.seen[k], k)
			delete(g.seen, k)
			return
		}
	}
	for k := range g.seen {
		delete(g.seen, k)
		return
	}
}

// dropPending removes pending triplet k (entry e) from the pending indexes.
func (g *Greylist) dropPending(e *entry, k string) {
	if n := g.pendingIP[e.ip]; n <= 1 {
		delete(g.pendingIP, e.ip)
	} else {
		g.pendingIP[e.ip] = n - 1
	}
	q := g.pending[e.net]
	old := len(q)
	for i, v := range q {
		if v == k {
			q = append(q[:i:i], q[i+1:]...)
			break
		}
	}
	if len(q) == 0 {
		delete(g.pending, e.net)
	} else {
		g.pending[e.net] = q
	}
	g.setCount(e.net, old, len(q))
}

// Sweep drops entries that have aged out: a passed triplet idle for longer than
// expiry, or a never-retried triplet older than expiry. Call it periodically.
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
			delete(g.seen, k)
		}
	}
	// Rebuild the pending indexes from the surviving entries, keeping
	// each network's oldest-first order.
	old := g.pending
	g.resetPending()
	for nk, q := range old {
		var kept []string
		for _, k := range q {
			if e, ok := g.seen[k]; ok && !e.passed {
				kept = append(kept, k)
				g.pendingIP[e.ip]++
			}
		}
		if len(kept) > 0 {
			g.pending[nk] = kept
			g.setCount(nk, 0, len(kept))
		}
	}
}

// Len reports the number of tracked triplets (for tests/metrics).
func (g *Greylist) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.seen)
}
