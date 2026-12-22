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
	g.setMaxEntries(50)
	g.maxPendingIP = 5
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
	if got := g.nets.n[netKey(ip6(0, 0))]; got != DefaultMaxPendingPerNet {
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
// one. At the network cap a new triplet is still recorded: the oldest pending
// entry of the network's largest address is evicted for it.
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
	if n := g.Len(); n != 7 || g.nets.n[netKey("192.0.2.1")] != 7 {
		t.Fatalf("entries = %d, want the network cap 7", n)
	}
	for ip, q := range g.ipQ {
		if len(q) > 3 {
			t.Fatalf("%s holds %d pending, over the per-address cap", ip, len(q))
		}
	}
	// Address .5 came last and has entries recorded although the network
	// was at its cap.
	if len(g.ipQ["192.0.2.5"]) == 0 {
		t.Fatal("a neighbour arriving at the network cap was not recorded")
	}
	// Another network is unaffected.
	g.Allow("192.0.3.1", "a@ext", "b@us")
	if n := g.Len(); n != 8 {
		t.Fatalf("entries = %d, want 8", n)
	}
	// A newcomer address of the full network is recorded and passes.
	if g.Allow("192.0.2.9", "a@ext", "new@us") {
		t.Fatal("new triplet must be deferred")
	}
	now = now.Add(2 * time.Minute)
	if !g.Allow("192.0.2.9", "a@ext", "new@us") {
		t.Fatal("newcomer at the network cap should pass on retry")
	}
	if n := g.nets.n[netKey("192.0.2.9")]; n != 6 {
		t.Fatalf("network pending after pass = %d, want 6", n)
	}
}

// Neighbour scenario: two addresses fill their /24's pending cap with
// never-retried triplets; a legitimate sender on a third address of that /24
// is still recorded and passes on retry, at the flooders' expense.
func TestNeighboursFillingNetworkCap(t *testing.T) {
	now := time.Now()
	g := New(5*time.Minute, 36*time.Hour)
	g.now = func() time.Time { return now }
	g.maxPendingIP = 500 // so two addresses can fill the 1000 network cap
	for _, ip := range []string{"203.0.113.7", "203.0.113.8"} {
		for r := 0; r < 600; r++ {
			g.Allow(ip, "x@spam.example", ip+"-"+itoa(r)+"@us")
		}
	}
	nk := netKey("203.0.113.7")
	if g.nets.n[nk] != DefaultMaxPendingPerNet {
		t.Fatalf("network pending = %d, want the cap", g.nets.n[nk])
	}
	for i := 0; i < 20; i++ {
		if g.Allow("203.0.113.20", "news@legit.example", "u"+itoa(i)+"@us") {
			t.Fatal("first attempt must be deferred")
		}
	}
	if g.nets.n[nk] != DefaultMaxPendingPerNet || len(g.ipQ["203.0.113.7"])+len(g.ipQ["203.0.113.8"]) != DefaultMaxPendingPerNet-20 {
		t.Fatalf("flooders did not pay: net %d, .7 %d, .8 %d", g.nets.n[nk], len(g.ipQ["203.0.113.7"]), len(g.ipQ["203.0.113.8"]))
	}
	now = now.Add(10 * time.Minute)
	for i := 0; i < 20; i++ {
		if !g.Allow("203.0.113.20", "news@legit.example", "u"+itoa(i)+"@us") {
			t.Fatalf("legitimate neighbour %d starved", i)
		}
	}
}

// /64 flood: many addresses of one /64 each fill their per-address quota; a
// legitimate address in the same /64 is still recorded and passes.
func TestIPv6SubnetFloodNeighbourPasses(t *testing.T) {
	now := time.Now()
	g := New(5*time.Minute, 36*time.Hour)
	g.now = func() time.Time { return now }
	for a := 0; a < 50; a++ {
		for r := 0; r < g.maxPendingIP; r++ {
			g.Allow(ip6(7, a), "x@spam.example", "u"+itoa(a)+"-"+itoa(r)+"@us")
		}
	}
	if n := g.nets.n[netKey(ip6(7, 0))]; n != DefaultMaxPendingPerNet {
		t.Fatalf("/64 pending = %d, want the cap", n)
	}
	legit := ip6(7, 4000)
	if g.Allow(legit, "news@legit.example", "ceo@us") {
		t.Fatal("first attempt must be deferred")
	}
	now = now.Add(10 * time.Minute)
	if !g.Allow(legit, "news@legit.example", "ceo@us") {
		t.Fatal("legitimate address of a flooded /64 starved")
	}
}

// Regression: passed entries were evicted only when nothing was pending, so
// a table full of passed entries left about one pending slot and every
// first-time sender was greylisted forever. Passed entries are now capped
// below the table size.
func TestTableFullOfPassedEntries(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, 36*time.Hour)
	g.now = func() time.Time { return now }
	g.setMaxEntries(1000)
	g.maxPendingIP = 1000
	// Five busy senders (separate networks) pass 2000 triplets in all.
	for round := 0; round < 10; round++ {
		for a := 0; a < 5; a++ {
			for r := 0; r < 40; r++ {
				g.Allow("198.51."+itoa(a)+".1", "s@busy.example", "u"+itoa(round)+"-"+itoa(r)+"@us")
			}
		}
		now = now.Add(2 * time.Minute)
		for a := 0; a < 5; a++ {
			for r := 0; r < 40; r++ {
				if !g.Allow("198.51."+itoa(a)+".1", "s@busy.example", "u"+itoa(round)+"-"+itoa(r)+"@us") {
					t.Fatal("busy sender's retry should pass")
				}
			}
		}
	}
	if g.passed.Len() != 800 || g.Len() != 800 {
		t.Fatalf("passed = %d, table = %d, want 800 (80%% of 1000)", g.passed.Len(), g.Len())
	}
	const legit = 20
	ip := func(i int) string { return "192.0." + itoa(100+i) + ".25" }
	for i := 0; i < legit; i++ {
		if g.Allow(ip(i), "news@legit"+itoa(i)+".example", "ceo@us") {
			t.Fatal("first attempt must be deferred")
		}
	}
	now = now.Add(2 * time.Minute)
	for i := 0; i < legit; i++ {
		if !g.Allow(ip(i), "news@legit"+itoa(i)+".example", "ceo@us") {
			t.Fatalf("legitimate sender %d greylisted forever (%d/%d passed)", i, i, legit)
		}
	}
	if g.passed.Len() > 800 || g.Len() > 1000 {
		t.Fatalf("caps exceeded: passed %d, table %d", g.passed.Len(), g.Len())
	}
}

// Beyond the passed cap the least recently used passed entry goes.
func TestPassedLRUEviction(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, time.Hour)
	g.now = func() time.Time { return now }
	g.setMaxEntries(10) // 8 passed at most
	pass := func(i int) {
		t.Helper()
		g.Allow("192.0.2.1", "a@ext", "u"+itoa(i)+"@us")
		now = now.Add(2 * time.Minute)
		if !g.Allow("192.0.2.1", "a@ext", "u"+itoa(i)+"@us") {
			t.Fatalf("triplet %d should pass", i)
		}
	}
	has := func(i int) bool { _, ok := g.seen[key(netKey("192.0.2.1"), "a@ext", "u"+itoa(i)+"@us")]; return ok }
	for i := 0; i < 8; i++ {
		pass(i)
	}
	g.Allow("192.0.2.1", "a@ext", "u0@us") // touch 0: 1 is now the LRU
	pass(8)
	if !has(0) || has(1) || !has(8) || g.passed.Len() != 8 {
		t.Fatalf("LRU eviction wrong: 0=%v 1=%v 8=%v passed=%d", has(0), has(1), has(8), g.passed.Len())
	}
	pass(9) // evicts 2
	if has(2) || !has(3) {
		t.Fatalf("second eviction wrong: 2=%v 3=%v", has(2), has(3))
	}
	// Sweep keeps the LRU consistent.
	now = now.Add(2 * time.Hour)
	g.Sweep()
	if g.Len() != 0 || g.passed.Len() != 0 {
		t.Fatalf("after sweep: table %d, passed %d", g.Len(), g.passed.Len())
	}
}

// Eviction from a full table takes from the network with the most pending
// entries and keeps the indexes consistent.
func TestEvictsFromLargestNetwork(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, time.Hour)
	g.now = func() time.Time { return now }
	g.setMaxEntries(10)
	g.maxPendingIP, g.maxPendingNet = 100, 100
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
	nk := netKey("203.0.113.5")
	if got, want := g.nets.n[nk], 8; got != want || len(g.ipQ["203.0.113.5"]) != want || g.netIPs[nk].n["203.0.113.5"] != want {
		t.Fatalf("flooding network pending = %d/%d, want %d", got, len(g.ipQ["203.0.113.5"]), want)
	}
	// The survivors are the newest ones.
	if g.ipQ["203.0.113.5"][0] != key(nk, "a@ext", "u12@us") {
		t.Fatalf("oldest surviving entry %q", g.ipQ["203.0.113.5"][0])
	}
	now = now.Add(5 * time.Hour)
	g.Sweep()
	if g.Len() != 0 || len(g.ipQ) != 0 || len(g.nets.n) != 0 || len(g.netIPs) != 0 {
		t.Fatalf("indexes after sweep: %d %d %d %d", g.Len(), len(g.ipQ), len(g.nets.n), len(g.netIPs))
	}
}
