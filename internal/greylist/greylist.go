// Package greylist implements SMTP greylisting: the first delivery attempt for
// an unseen (client IP, sender, recipient) triplet is deferred with a temporary
// failure, and the triplet is accepted only when it is retried after a short
// delay. Legitimate MTAs retry and succeed; much spamware does not retry at
// all, so it never gets through.
//
// Greylisting is a spam heuristic, not a security control: a sender defeats
// it simply by retrying. So the gate never evicts a pending triplet to make
// room for another one in a full table (every such policy can be gamed into
// evicting legitimate senders just before they retry); a new triplet that
// finds the table full is let through unrecorded instead (fail open).
//
// State is kept in memory, so it is per-instance and reset on restart (a
// restart just re-defers in-flight triplets, which legitimate senders retry).
package greylist

import (
	"hash/maphash"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/yiyuhki/p2/internal/metrics"
)

const (
	// DefaultMaxEntries caps the number of tracked triplets. When the table
	// is full (after dropping expired entries) a new triplet is allowed
	// through without being recorded: pending entries are never evicted to
	// make room (see the package comment).
	DefaultMaxEntries = 200000
	// passedShare is the share (in percent) of DefaultMaxEntries that passed
	// triplets may occupy; the least recently used one is evicted beyond it
	// (which only re-greylists that triplet), so room for new (pending)
	// triplets is normally available.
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
	// fullLogEvery rate-limits the "table full" warning.
	fullLogEvery = time.Minute
)

// tkey identifies a triplet: 128 bits of a per-process keyed hash of the
// lowercased network, sender and recipient. A fixed-size key keeps the
// memory per entry independent of the address lengths (a MAIL FROM can be
// close to 2 KB); the secret seed keeps collisions out of an attacker's reach.
type tkey [2]uint64

// link chains an entry into one intrusive doubly linked list.
type link struct{ prev, next *entry }

type entry struct {
	key tkey
	// t is when the triplet was first seen while pending, and its most
	// recent use once passed (UnixNano).
	t      int64
	ip     *ipState // owning address (pending entries only)
	passed bool
	ipl    link // position in ip's pending queue (pending only)
	gl     link // position in the pending FIFO or the passed LRU
}

// list is an intrusive list of entries threaded through the link sel picks.
type list struct {
	head, tail *entry
	n          int
	sel        func(*entry) *link
}

func ipLink(e *entry) *link     { return &e.ipl }
func globalLink(e *entry) *link { return &e.gl }

func (l *list) pushBack(e *entry) {
	ln := l.sel(e)
	ln.prev, ln.next = l.tail, nil
	if l.tail != nil {
		l.sel(l.tail).next = e
	} else {
		l.head = e
	}
	l.tail = e
	l.n++
}

func (l *list) remove(e *entry) {
	ln := l.sel(e)
	if ln.prev != nil {
		l.sel(ln.prev).next = ln.next
	} else {
		l.head = ln.next
	}
	if ln.next != nil {
		l.sel(ln.next).prev = ln.prev
	} else {
		l.tail = ln.prev
	}
	ln.prev, ln.next = nil, nil
	l.n--
}

// ipState is one client address's pending queue (oldest first).
type ipState struct {
	h   uint64 // hashed ipKey
	q   list
	net *netState
	idx int // position in net.ips
}

// netState tracks one client network's pending entries.
type netState struct {
	h   uint64 // hashed netKey
	n   int    // pending entries of the network
	ips []*ipState
}

// largest returns the network's address with the most pending entries. The
// scan is bounded by the per-network cap and only runs at that cap.
func (n *netState) largest() *ipState {
	var best *ipState
	for _, s := range n.ips {
		if best == nil || s.q.n > best.q.n {
			best = s
		}
	}
	return best
}

// Greylist tracks triplets. The zero value is not usable; call New.
type Greylist struct {
	delay  time.Duration
	expiry time.Duration
	now    func() time.Time
	seeds  [2]maphash.Seed

	maxEntries    int
	maxPassed     int
	maxPendingIP  int
	maxPendingNet int

	mu   sync.Mutex
	seen map[tkey]*entry
	ips  map[uint64]*ipState
	nets map[uint64]*netState
	// pending holds pending entries in insertion (first-seen) order;
	// passed is the LRU of passed entries, least recently used first.
	pending, passed list

	log         *slog.Logger
	full        uint64 // triplets let through unrecorded since the last log
	lastFullLog time.Time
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
		seeds:        [2]maphash.Seed{maphash.MakeSeed(), maphash.MakeSeed()},
		maxPendingIP: DefaultMaxPendingPerIP, maxPendingNet: DefaultMaxPendingPerNet,
		seen: map[tkey]*entry{}, ips: map[uint64]*ipState{}, nets: map[uint64]*netState{},
		pending: list{sel: globalLink}, passed: list{sel: globalLink},
		log: slog.Default()}
	g.setMaxEntries(DefaultMaxEntries)
	return g
}

// SetLogger sets the logger for the rate-limited "table full" warning.
func (g *Greylist) SetLogger(l *slog.Logger) {
	if l != nil {
		g.mu.Lock()
		g.log = l
		g.mu.Unlock()
	}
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

// key hashes the lowercased triplet into its fixed-size table key.
func (g *Greylist) key(network, from, to string) tkey {
	s := strings.ToLower(network + "\x00" + from + "\x00" + to)
	return tkey{maphash.String(g.seeds[0], s), maphash.String(g.seeds[1], s)}
}

func (g *Greylist) hash(s string) uint64 { return maphash.String(g.seeds[0], s) }

// pendingTTL is how long a never-retried triplet is kept.
func (g *Greylist) pendingTTL() time.Duration {
	return min(g.expiry, max(pendingTTL, 4*g.delay))
}

// Allow records a delivery attempt for the triplet and reports whether it may
// proceed now. The first attempt (and any retry sooner than delay) returns
// false — the caller should defer with a 4xx. Once the delay has elapsed the
// triplet passes and keeps passing until it expires or is evicted. A new
// triplet that finds the table full is allowed without being recorded.
func (g *Greylist) Allow(ip, from, to string) bool {
	now := g.now()
	nk := netKey(ip)
	k := g.key(nk, from, to)
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.seen[k]
	if !ok {
		return g.insertPending(k, g.hash(nk), g.hash(ipKey(ip)), now)
	}
	if e.passed {
		e.t = now.UnixNano()
		g.passed.remove(e)
		g.passed.pushBack(e)
		return true
	}
	if now.Sub(time.Unix(0, e.t)) >= g.delay {
		g.dropPending(e)
		e.passed, e.t = true, now.UnixNano()
		g.passed.pushBack(e)
		for g.passed.n > g.maxPassed {
			g.remove(g.passed.head)
		}
		return true
	}
	// Still within the delay window; keep deferring without resetting first.
	return false
}

// insertPending records a new pending triplet within the caps (see
// DefaultMaxPendingPerIP, DefaultMaxPendingPerNet and DefaultMaxEntries) and
// returns the verdict for it: false (defer), or true when the table is full
// and the triplet is let through unrecorded.
func (g *Greylist) insertPending(k tkey, nh, iph uint64, now time.Time) bool {
	s := g.ips[iph]
	if s != nil && s.q.n >= g.maxPendingIP {
		return false
	}
	if n := g.nets[nh]; n != nil && n.n >= g.maxPendingNet {
		// Local fairness: the network's biggest contributor makes room;
		// the table size does not grow.
		g.remove(n.largest().q.head)
		s = g.ips[iph] // the eviction may have dropped the address
	} else if len(g.seen) >= g.maxEntries {
		g.expire(now)
		if len(g.seen) >= g.maxEntries {
			g.tableFull(now)
			return true
		}
	}
	if s == nil {
		n := g.nets[nh]
		if n == nil {
			n = &netState{h: nh}
			g.nets[nh] = n
		}
		s = &ipState{h: iph, q: list{sel: ipLink}, net: n, idx: len(n.ips)}
		n.ips = append(n.ips, s)
		g.ips[iph] = s
	}
	e := &entry{key: k, t: now.UnixNano(), ip: s}
	g.seen[k] = e
	s.q.pushBack(e)
	s.net.n++
	g.pending.pushBack(e)
	return false
}

// tableFull counts a triplet let through because the table is full and
// logs it at most once per fullLogEvery.
func (g *Greylist) tableFull(now time.Time) {
	metrics.GreylistFull.Inc()
	g.full++
	if now.Sub(g.lastFullLog) >= fullLogEvery {
		g.log.Warn("greylist table full: new triplets allowed without greylisting",
			"entries", len(g.seen), "allowed_since_last_log", g.full)
		g.lastFullLog, g.full = now, 0
	}
}

// expire drops the pending and passed entries that have aged out. Both lists
// are ordered by their timestamps, so this only touches expired entries.
func (g *Greylist) expire(now time.Time) {
	ts := now.UnixNano()
	for e := g.pending.head; e != nil && ts-e.t > int64(g.pendingTTL()); e = g.pending.head {
		g.remove(e)
	}
	for e := g.passed.head; e != nil && ts-e.t > int64(g.expiry); e = g.passed.head {
		g.remove(e)
	}
}

// remove deletes entry e and its index entries.
func (g *Greylist) remove(e *entry) {
	if e.passed {
		g.passed.remove(e)
	} else {
		g.dropPending(e)
	}
	delete(g.seen, e.key)
}

// dropPending removes pending entry e from the pending indexes.
func (g *Greylist) dropPending(e *entry) {
	s := e.ip
	e.ip = nil
	g.pending.remove(e)
	s.q.remove(e)
	n := s.net
	n.n--
	if s.q.n == 0 {
		last := n.ips[len(n.ips)-1]
		n.ips[s.idx], last.idx = last, s.idx
		n.ips[len(n.ips)-1] = nil
		n.ips = n.ips[:len(n.ips)-1]
		delete(g.ips, s.h)
	}
	if n.n == 0 {
		delete(g.nets, n.h)
	}
}

// Sweep drops entries that have aged out: a passed triplet idle for longer than
// expiry, or a never-retried triplet older than max(4h, 4×delay) (at most
// expiry). Call it periodically.
func (g *Greylist) Sweep() {
	now := g.now().UnixNano()
	g.mu.Lock()
	defer g.mu.Unlock()
	pttl := int64(g.pendingTTL())
	for _, e := range g.seen {
		ttl := pttl
		if e.passed {
			ttl = int64(g.expiry)
		}
		if now-e.t > ttl {
			g.remove(e)
		}
	}
}

// Len reports the number of tracked triplets (for tests/metrics).
func (g *Greylist) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.seen)
}
