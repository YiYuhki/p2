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
	first  time.Time // when the triplet was first seen
	last   time.Time // most recent attempt (passed entries only, for expiry)
	passed bool
}

const (
	// DefaultMaxEntries caps the number of tracked triplets. At the cap a
	// pending (never passed) entry is evicted to make room, so memory stays
	// bounded under a flood of distinct triplets and the gate never fails open.
	DefaultMaxEntries = 200000
	// DefaultMaxPendingPerNet caps the pending triplets of one client network;
	// the oldest is evicted when a new one arrives, so one source cannot fill
	// the table and push everyone else's pending entries out.
	DefaultMaxPendingPerNet = 200
)

// Greylist tracks triplets. The zero value is not usable; call New.
type Greylist struct {
	delay  time.Duration
	expiry time.Duration
	now    func() time.Time

	maxEntries    int
	maxPendingNet int

	mu      sync.Mutex
	seen    map[string]*entry
	pending map[string][]string // network key -> pending triplet keys, oldest first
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
	return &Greylist{delay: delay, expiry: expiry, now: time.Now,
		maxEntries: DefaultMaxEntries, maxPendingNet: DefaultMaxPendingPerNet,
		seen: make(map[string]*entry), pending: make(map[string][]string)}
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
		g.insertPending(k, nk, now)
		return false
	}
	if e.passed {
		e.last = now
		return true
	}
	if now.Sub(e.first) >= g.delay {
		e.passed, e.last = true, now
		g.dropPending(nk, k)
		return true
	}
	// Still within the delay window; keep deferring without resetting first.
	return false
}

// insertPending adds a new pending triplet within the caps. A network at its
// pending quota is simply deferred without being recorded: evicting its oldest
// entry instead would let a large send (more recipients than the quota,
// retried in the same order) push out the triplets about to pass, so none ever
// would. Recorded triplets keep their place, pass on retry and free the slot.
func (g *Greylist) insertPending(k, nk string, now time.Time) {
	if len(g.pending[nk]) >= g.maxPendingNet {
		return
	}
	if len(g.seen) >= g.maxEntries {
		g.evictOne()
	}
	g.seen[k] = &entry{net: nk, first: now, last: now}
	g.pending[nk] = append(g.pending[nk], k)
}

// evictOne removes one entry, preferring the oldest pending entry of a
// network (map iteration starts at a random point, so this is O(1) and spreads
// evictions); a passed entry is removed only if nothing is pending.
func (g *Greylist) evictOne() {
	for nk, q := range g.pending {
		if len(q) == 0 {
			delete(g.pending, nk)
			continue
		}
		delete(g.seen, q[0])
		if len(q) == 1 {
			delete(g.pending, nk)
		} else {
			g.pending[nk] = q[1:]
		}
		return
	}
	for k := range g.seen {
		delete(g.seen, k)
		return
	}
}

func (g *Greylist) dropPending(nk, k string) {
	q := g.pending[nk]
	for i, v := range q {
		if v == k {
			q = append(q[:i:i], q[i+1:]...)
			break
		}
	}
	if len(q) == 0 {
		delete(g.pending, nk)
	} else {
		g.pending[nk] = q
	}
}

// Sweep drops entries that have aged out: a passed triplet idle for longer than
// expiry, or a never-retried triplet older than expiry. Call it periodically.
func (g *Greylist) Sweep() {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, e := range g.seen {
		ref := e.first
		if e.passed {
			ref = e.last
		}
		if now.Sub(ref) > g.expiry {
			delete(g.seen, k)
		}
	}
	for nk, q := range g.pending {
		kept := q[:0]
		for _, k := range q {
			if e, ok := g.seen[k]; ok && !e.passed {
				kept = append(kept, k)
			}
		}
		if len(kept) == 0 {
			delete(g.pending, nk)
		} else {
			g.pending[nk] = kept
		}
	}
}

// Len reports the number of tracked triplets (for tests/metrics).
func (g *Greylist) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.seen)
}
