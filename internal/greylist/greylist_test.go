package greylist

import (
	"testing"
	"time"
)

func TestDeferThenAllowAfterDelay(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, time.Hour)
	g.now = func() time.Time { return now }

	// First attempt is deferred.
	if g.Allow("192.0.2.1", "a@ext", "b@us") {
		t.Fatal("first attempt should be deferred")
	}
	// A retry too soon is still deferred.
	now = now.Add(30 * time.Second)
	if g.Allow("192.0.2.1", "a@ext", "b@us") {
		t.Fatal("retry within delay should be deferred")
	}
	// A retry after the delay passes.
	now = now.Add(31 * time.Second) // 61s total >= 1m
	if !g.Allow("192.0.2.1", "a@ext", "b@us") {
		t.Fatal("retry after delay should pass")
	}
	// Once passed, subsequent attempts pass immediately.
	if !g.Allow("192.0.2.1", "a@ext", "b@us") {
		t.Fatal("passed triplet should keep passing")
	}
}

func TestTripletsAreIndependent(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, time.Hour)
	g.now = func() time.Time { return now }
	g.Allow("192.0.2.1", "a@ext", "b@us") // defer triplet 1
	// A different recipient is a different triplet: also deferred, not allowed
	// by triplet 1's prior sighting.
	if g.Allow("192.0.2.1", "a@ext", "c@us") {
		t.Fatal("different recipient must be its own triplet")
	}
	if g.Len() != 2 {
		t.Fatalf("want 2 triplets, got %d", g.Len())
	}
}

func TestSweepExpires(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, time.Hour)
	g.now = func() time.Time { return now }
	g.Allow("192.0.2.1", "a@ext", "b@us")
	now = now.Add(2 * time.Hour)
	g.Sweep()
	if g.Len() != 0 {
		t.Fatalf("expired triplet should be swept, len=%d", g.Len())
	}
}

// Regression: the triplet map was unbounded; it must stay within its caps and
// never fail open (a new triplet is still deferred while evicting).
func TestBoundedTable(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, time.Hour)
	g.now = func() time.Time { return now }
	g.maxEntries, g.maxPendingIP = 50, 5
	// One address floods: only maxPendingIP of its entries are kept.
	for i := 0; i < 100; i++ {
		if g.Allow("192.0.2.7", "a@ext", "u"+itoa(i)+"@us") {
			t.Fatal("new triplet must be deferred")
		}
	}
	if n := g.Len(); n != 5 {
		t.Fatalf("per-network cap: %d entries, want 5", n)
	}
	// Many networks: the global cap holds.
	for i := 0; i < 500; i++ {
		ip := "10." + itoa(i/256) + "." + itoa(i%256) + ".1"
		if g.Allow(ip, "a@ext", "b@us") {
			t.Fatal("new triplet must be deferred")
		}
	}
	if n := g.Len(); n > 50 {
		t.Fatalf("global cap exceeded: %d", n)
	}
}

// IPv4 retries from the same /24 and IPv6 from the same /64 count as one client.
func TestNetworkKeying(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, time.Hour)
	g.now = func() time.Time { return now }
	g.Allow("192.0.2.1", "a@ext", "b@us")
	g.Allow("2001:db8:1:2::1", "a@ext", "b@us")
	now = now.Add(2 * time.Minute)
	if !g.Allow("192.0.2.200", "a@ext", "b@us") {
		t.Fatal("retry from same /24 should pass")
	}
	if !g.Allow("2001:db8:1:2:ffff::9", "a@ext", "b@us") {
		t.Fatal("retry from same /64 should pass")
	}
	if g.Allow("192.0.3.1", "a@ext", "b@us") {
		t.Fatal("different /24 is a new triplet")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

// A send to more recipients than the per-network pending quota, retried in
// the same order, must drain over successive retries instead of livelocking.
func TestLargeSendDrainsOverRetries(t *testing.T) {
	now := time.Now()
	g := New(5*time.Minute, 24*time.Hour)
	g.now = func() time.Time { return now }
	g.maxPendingIP, g.maxPendingNet = 200, 1000
	const n = 1000
	passed := make([]bool, n)
	for round := 0; round < 30; round++ {
		for i := 0; i < n; i++ {
			if !passed[i] && g.Allow("198.51.100.9", "news@esp.example", "u"+itoa(i)+"@us") {
				passed[i] = true
			}
		}
		now = now.Add(15 * time.Minute)
	}
	for i, p := range passed {
		if !p {
			t.Fatalf("recipient %d never passed", i)
		}
	}
}

// A neighbour in the same /24 that floods never-retried triplets must not
// block a legitimate sender of that range, and its pending entries age out.
func TestNeighbourCannotStarveSameNetwork(t *testing.T) {
	now := time.Now()
	g := New(5*time.Minute, 36*time.Hour)
	g.now = func() time.Time { return now }
	for i := 0; i < 500; i++ {
		g.Allow("203.0.113.66", "x"+itoa(i)+"@spam.example", "ceo@us")
	}
	if g.Allow("203.0.113.10", "news@legit.example", "ceo@us") {
		t.Fatal("first attempt must be deferred")
	}
	now = now.Add(15 * time.Minute)
	if !g.Allow("203.0.113.10", "news@legit.example", "ceo@us") {
		t.Fatal("legitimate sender starved by a neighbour's pending flood")
	}
	// Never-retried pending entries expire after pendingTTL, not 36h.
	now = now.Add(pendingTTL + time.Minute)
	g.Sweep()
	if n := g.Len(); n != 1 { // only the passed triplet remains
		t.Fatalf("entries after pending TTL: %d, want 1", n)
	}
}

// ip6 returns address n of IPv6 /64 number net (2001:db8:<net>::/64).
func ip6(net, n int) string {
	return "2001:db8:" + itoa(net) + "::" + itoa(n+1)
}

// Regression: one IPv6 /64 (or a handful of them) owns enough addresses to
// fill the table within the per-address quota; random global eviction then
// pushed out legitimate pending triplets, so none ever passed. The per-network
// cap bounds each /64 and eviction only ever takes from the largest network.
func TestIPv6FloodDoesNotEvictLegitimateSenders(t *testing.T) {
	now := time.Now()
	g := New(5*time.Minute, 36*time.Hour)
	g.now = func() time.Time { return now }
	const legit = 100
	legitIP := func(i int) string { return "198.18." + itoa(i) + ".25" }
	for i := 0; i < legit; i++ {
		if g.Allow(legitIP(i), "news@legit"+itoa(i)+".example", "ceo@us") {
			t.Fatal("first attempt must be deferred")
		}
	}
	flood := func(nets int) {
		for n := 0; n < nets; n++ {
			for a := 0; a < 5000 && a < 2*g.maxPendingNet/g.maxPendingIP+5; a++ {
				for r := 0; r < g.maxPendingIP; r++ {
					g.Allow(ip6(n, a), "x@spam.example", "u"+itoa(a)+"-"+itoa(r)+"@us")
				}
			}
		}
	}
	// One /64 alone stays within its aggregate cap.
	flood(1)
	if got := len(g.pending[netKey(ip6(0, 0))]); got != DefaultMaxPendingPerNet {
		t.Fatalf("/64 pending = %d, want the per-network cap %d", got, DefaultMaxPendingPerNet)
	}
	// Enough /64s to overflow the whole table: eviction must hit them, not
	// the one-entry legitimate networks.
	flood(DefaultMaxEntries/DefaultMaxPendingPerNet + 20)
	if n := g.Len(); n > DefaultMaxEntries {
		t.Fatalf("global cap exceeded: %d", n)
	}
	now = now.Add(15 * time.Minute)
	for i := 0; i < legit; i++ {
		if !g.Allow(legitIP(i), "news@legit"+itoa(i)+".example", "ceo@us") {
			t.Fatalf("legitimate sender %d evicted by an IPv6 flood", i)
		}
	}
}

// The aggregate per-network cap is checked in addition to the per-address
// one: addresses of one /24 together cannot exceed it, but one address at its
// own quota does not block a neighbour.
func TestPerNetworkAggregateCap(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, time.Hour)
	g.now = func() time.Time { return now }
	g.maxPendingIP, g.maxPendingNet = 3, 7
	for a := 1; a <= 5; a++ {
		for r := 0; r < 10; r++ {
			g.Allow("192.0.2."+itoa(a), "a@ext", "u"+itoa(a)+"-"+itoa(r)+"@us")
		}
	}
	if n := g.Len(); n != 7 {
		t.Fatalf("entries = %d, want the network cap 7", n)
	}
	// Another network is unaffected.
	g.Allow("192.0.3.1", "a@ext", "b@us")
	if n := g.Len(); n != 8 {
		t.Fatalf("entries = %d, want 8", n)
	}
	// Passing frees network slots.
	now = now.Add(2 * time.Minute)
	if !g.Allow("192.0.2.1", "a@ext", "u1-0@us") {
		t.Fatal("recorded triplet should pass")
	}
	if g.Allow("192.0.2.9", "a@ext", "new@us") {
		t.Fatal("new triplet must be deferred")
	}
	if _, ok := g.seen[key(netKey("192.0.2.9"), "a@ext", "new@us")]; !ok {
		t.Fatal("a freed network slot should record a new triplet")
	}
}

// Eviction takes from the network with the most pending entries and keeps
// the indexes consistent.
func TestEvictsFromLargestNetwork(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, time.Hour)
	g.now = func() time.Time { return now }
	g.maxEntries, g.maxPendingIP, g.maxPendingNet = 10, 100, 100
	g.Allow("192.0.2.1", "a@ext", "small@us")
	g.Allow("192.0.3.1", "a@ext", "small@us")
	for r := 0; r < 20; r++ {
		g.Allow("203.0.113.5", "a@ext", "u"+itoa(r)+"@us")
	}
	if n := g.Len(); n != 10 {
		t.Fatalf("entries = %d, want 10", n)
	}
	for _, ip := range []string{"192.0.2.1", "192.0.3.1"} {
		if _, ok := g.seen[key(netKey(ip), "a@ext", "small@us")]; !ok {
			t.Fatalf("small network %s was evicted", ip)
		}
	}
	if got, want := len(g.pending[netKey("203.0.113.5")]), 8; got != want || g.pendingIP["203.0.113.5"] != want {
		t.Fatalf("flooding network pending = %d/%d, want %d", got, g.pendingIP["203.0.113.5"], want)
	}
	g.Sweep()
	if got := len(g.pending[netKey("203.0.113.5")]); got != 8 || g.maxCount < 8 || len(g.byCount[8]) != 1 {
		t.Fatalf("indexes after sweep: pending=%d maxCount=%d", got, g.maxCount)
	}
}
