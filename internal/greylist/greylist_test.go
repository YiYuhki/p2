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
	g.maxEntries, g.maxPendingNet = 50, 5
	// One network floods: only maxPendingNet of its entries are kept.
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
	g.maxPendingNet = 200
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
