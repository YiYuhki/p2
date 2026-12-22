package greylist

import (
	"runtime"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/yiyuhki/p2/internal/metrics"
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

// Regression: the triplet map was unbounded; it must stay within its caps. A
// new triplet that finds the table full is let through unrecorded (fail
// open) and counted, instead of evicting someone's pending entry.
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
		t.Fatalf("per-address cap: %d entries, want 5", n)
	}
	// Many networks: the global cap holds; beyond it triplets pass.
	before := fullCount()
	allowed := 0
	for i := 0; i < 500; i++ {
		ip := "10." + itoa(i/256) + "." + itoa(i%256) + ".1"
		if g.Allow(ip, "a@ext", "b@us") {
			allowed++
		}
	}
	if n := g.Len(); n != 50 {
		t.Fatalf("table = %d, want the global cap 50", n)
	}
	if allowed != 455 {
		t.Fatalf("allowed through a full table: %d, want 455", allowed)
	}
	if d := fullCount() - before; d != 455 {
		t.Fatalf("secmail_greylist_full_total grew by %v, want 455", d)
	}
	checkIndexes(t, g)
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
	if got := g.netPending(ip6(0, 0)); got != DefaultMaxPendingPerNet {
		t.Fatalf("/64 pending = %d, want the per-network cap %d", got, DefaultMaxPendingPerNet)
	}
	// Enough /64s to overflow the whole table: the legitimate pending
	// entries are never evicted for them (the overflow is let through).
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
	if n := g.Len(); n != 7 || g.netPending("192.0.2.1") != 7 {
		t.Fatalf("entries = %d, want the network cap 7", n)
	}
	for _, st := range g.ips {
		if st.q.n > 3 {
			t.Fatalf("an address holds %d pending, over the per-address cap", st.q.n)
		}
	}
	// Address .5 came last and has entries recorded although the network
	// was at its cap.
	if g.ipPending("192.0.2.5") == 0 {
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
	if n := g.netPending("192.0.2.9"); n != 6 {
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
	if g.netPending("203.0.113.7") != DefaultMaxPendingPerNet {
		t.Fatalf("network pending = %d, want the cap", g.netPending("203.0.113.7"))
	}
	for i := 0; i < 20; i++ {
		if g.Allow("203.0.113.20", "news@legit.example", "u"+itoa(i)+"@us") {
			t.Fatal("first attempt must be deferred")
		}
	}
	if g.netPending("203.0.113.7") != DefaultMaxPendingPerNet || g.ipPending("203.0.113.7")+g.ipPending("203.0.113.8") != DefaultMaxPendingPerNet-20 {
		t.Fatalf("flooders did not pay: net %d, .7 %d, .8 %d", g.netPending("203.0.113.7"), g.ipPending("203.0.113.7"), g.ipPending("203.0.113.8"))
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
	if n := g.netPending(ip6(7, 0)); n != DefaultMaxPendingPerNet {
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
	if g.passed.n != 800 || g.Len() != 800 {
		t.Fatalf("passed = %d, table = %d, want 800 (80%% of 1000)", g.passed.n, g.Len())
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
	if g.passed.n > 800 || g.Len() > 1000 {
		t.Fatalf("caps exceeded: passed %d, table %d", g.passed.n, g.Len())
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
	has := func(i int) bool { return g.has("192.0.2.1", "a@ext", "u"+itoa(i)+"@us") }
	for i := 0; i < 8; i++ {
		pass(i)
	}
	g.Allow("192.0.2.1", "a@ext", "u0@us") // touch 0: 1 is now the LRU
	pass(8)
	if !has(0) || has(1) || !has(8) || g.passed.n != 8 {
		t.Fatalf("LRU eviction wrong: 0=%v 1=%v 8=%v passed=%d", has(0), has(1), has(8), g.passed.n)
	}
	pass(9) // evicts 2
	if has(2) || !has(3) {
		t.Fatalf("second eviction wrong: 2=%v 3=%v", has(2), has(3))
	}
	// Sweep keeps the LRU consistent.
	now = now.Add(2 * time.Hour)
	g.Sweep()
	if g.Len() != 0 || g.passed.n != 0 {
		t.Fatalf("after sweep: table %d, passed %d", g.Len(), g.passed.n)
	}
}

// A full table never evicts pending entries: the newcomer is let through
// unrecorded, the recorded entries (small networks and the flood alike) stay,
// and the indexes stay consistent. Expired entries are dropped first.
func TestFullTableFailsOpen(t *testing.T) {
	now := time.Now()
	g := New(time.Minute, time.Hour)
	g.now = func() time.Time { return now }
	g.setMaxEntries(10)
	g.maxPendingIP, g.maxPendingNet = 100, 100
	g.Allow("192.0.2.1", "a@ext", "small@us")
	g.Allow("192.0.3.1", "a@ext", "small@us")
	before := fullCount()
	for r := 0; r < 20; r++ {
		got := g.Allow("203.0.113.5", "a@ext", "u"+itoa(r)+"@us")
		if want := r >= 8; got != want {
			t.Fatalf("triplet %d: allowed=%v, want %v", r, got, want)
		}
	}
	if n := g.Len(); n != 10 {
		t.Fatalf("entries = %d, want 10", n)
	}
	if d := fullCount() - before; d != 12 {
		t.Fatalf("secmail_greylist_full_total grew by %v, want 12", d)
	}
	for _, ip := range []string{"192.0.2.1", "192.0.3.1"} {
		if !g.has(ip, "a@ext", "small@us") {
			t.Fatalf("small network %s was evicted", ip)
		}
	}
	if got := g.ipPending("203.0.113.5"); got != 8 || g.netPending("203.0.113.5") != 8 {
		t.Fatalf("flooding network pending = %d, want 8", got)
	}
	// The recorded ones are the oldest: nothing was displaced.
	if !g.has("203.0.113.5", "a@ext", "u0@us") || g.has("203.0.113.5", "a@ext", "u8@us") {
		t.Fatal("full table displaced a pending entry")
	}
	checkIndexes(t, g)
	// Once the pending entries expire, a full table makes room by dropping
	// them and records the newcomer again.
	now = now.Add(pendingTTL + time.Minute)
	if g.Allow("198.51.100.1", "a@ext", "late@us") {
		t.Fatal("new triplet must be deferred once expired entries made room")
	}
	if n := g.Len(); n != 1 {
		t.Fatalf("entries after expiry = %d, want 1", n)
	}
	checkIndexes(t, g)
	now = now.Add(5 * time.Hour)
	g.Sweep()
	if g.Len() != 0 || len(g.ips) != 0 || len(g.nets) != 0 || g.pending.n != 0 || g.passed.n != 0 {
		t.Fatalf("indexes after sweep: %d %d %d %d %d", g.Len(), len(g.ips), len(g.nets), g.pending.n, g.passed.n)
	}
}

// Regression: under global exhaustion the oldest entries of the network with
// the most pending entries were evicted. An attacker spreading three triplets
// over each of ~67k IPv6 /64s made a busy legitimate /24 the largest network,
// so its oldest entries (the ones about to be retried) were evicted on every
// insert and none passed. A full table now lets newcomers through instead:
// every legitimate triplet is either recorded (and passes on retry) or
// allowed outright.
func TestManySmallNetworksFloodDoesNotEvictLegit(t *testing.T) {
	now := time.Now()
	g := New(5*time.Minute, 36*time.Hour)
	g.now = func() time.Time { return now }
	legitIP := func(i int) string { return "209.85.220." + itoa(40+i%10) }
	legitTo := func(i int) string { return "user" + itoa(i) + "@us" }
	const legit = 30
	allowed := make([]bool, legit)
	floodNet := 0
	flood := func(nets int) {
		for ; nets > 0; nets-- {
			for r := 0; r < 3; r++ {
				g.Allow(ip6(floodNet, r), "x@spam.example", "v"+itoa(r)+"@us")
			}
			floodNet++
		}
	}
	before := fullCount()
	for i := 0; i < legit; i++ {
		allowed[i] = g.Allow(legitIP(i), "alerts@gmail.example", legitTo(i))
		// The attacker keeps inserting between the legitimate attempts,
		// overflowing the table half way through.
		flood(DefaultMaxEntries / 3 / (legit / 2))
	}
	if n := g.Len(); n > DefaultMaxEntries {
		t.Fatalf("global cap exceeded: %d", n)
	}
	if fullCount() == before {
		t.Fatal("table never reported full")
	}
	now = now.Add(15 * time.Minute)
	flood(10000)
	for i := 0; i < legit; i++ {
		if !allowed[i] && !g.Allow(legitIP(i), "alerts@gmail.example", legitTo(i)) {
			t.Fatalf("legitimate triplet %d evicted by a many-network flood", i)
		}
	}
}

// Per-entry memory must not grow with the address lengths: the table keys
// are fixed-size hashes. 50k entries with 1900-byte senders stay well below
// 300 bytes each (the verbatim keys took ~2.5 KB each).
func TestEntryMemoryBounded(t *testing.T) {
	const n = 50000
	long := strings.Repeat("s", 1900)
	senders := make([]string, 64)
	for i := range senders {
		senders[i] = long[:1890] + itoa(i) + "@example.org"
	}
	g := New(time.Minute, time.Hour)
	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	before := ms.HeapAlloc
	for i := 0; i < n; i++ {
		ip := "10." + itoa(i/50000) + "." + itoa(i/200%256) + "." + itoa(i/200/256+1)
		if g.Allow(ip, senders[i%len(senders)], "rcpt"+itoa(i)+"@us") {
			t.Fatal("new triplet must be deferred")
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&ms)
	if g.Len() != n {
		t.Fatalf("entries = %d, want %d", g.Len(), n)
	}
	per := float64(int64(ms.HeapAlloc)-int64(before)) / n
	t.Logf("%.0f bytes per entry", per)
	if per > 300 {
		t.Fatalf("%.0f bytes per entry, want < 300", per)
	}
	runtime.KeepAlive(g)
	runtime.KeepAlive(senders)
}

// fullCount reads secmail_greylist_full_total.
func fullCount() float64 {
	var m dto.Metric
	if err := metrics.GreylistFull.Write(&m); err != nil {
		panic(err)
	}
	return m.GetCounter().GetValue()
}

func (g *Greylist) netPending(ip string) int {
	if n := g.nets[g.hash(netKey(ip))]; n != nil {
		return n.n
	}
	return 0
}

func (g *Greylist) ipPending(ip string) int {
	if s := g.ips[g.hash(ipKey(ip))]; s != nil {
		return s.q.n
	}
	return 0
}

func (g *Greylist) has(ip, from, to string) bool {
	_, ok := g.seen[g.key(netKey(ip), from, to)]
	return ok
}

// checkIndexes verifies that the table, the lists and the per-address and
// per-network counts agree.
func checkIndexes(t *testing.T, g *Greylist) {
	t.Helper()
	if len(g.seen) != g.pending.n+g.passed.n {
		t.Fatalf("table %d != pending %d + passed %d", len(g.seen), g.pending.n, g.passed.n)
	}
	sumIP, sumNet := 0, 0
	for h, s := range g.ips {
		if s.h != h || s.q.n == 0 || s.net.ips[s.idx] != s || g.nets[s.net.h] != s.net {
			t.Fatal("inconsistent address index")
		}
		c := 0
		for e := s.q.head; e != nil; e = e.ipl.next {
			if e.ip != s || e.passed || g.seen[e.key] != e {
				t.Fatal("inconsistent address queue")
			}
			c++
		}
		if c != s.q.n {
			t.Fatalf("address queue length %d != %d", c, s.q.n)
		}
		sumIP += c
	}
	for _, n := range g.nets {
		sumNet += n.n
	}
	if sumIP != g.pending.n || sumNet != g.pending.n {
		t.Fatalf("pending: addresses %d, networks %d, list %d", sumIP, sumNet, g.pending.n)
	}
}
