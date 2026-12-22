package dlp

import (
	"context"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// memBudget is a process-wide limit on the decompressed data held in memory
// by all scans together (weighted by size). The limits of one message
// (Limits) do not add up to one: twenty messages of 1 MB may each hold
// hundreds of MB.
//
// A scan takes memory piece by piece as it unpacks (nested archives), so
// scans that each hold some and wait for more could wait for each other
// forever. One of the waiting scans is therefore let through whatever is in
// use (the elder); it finishes, and the next one takes its place. The memory
// in use is thus at most the budget and what one message may take.
type memBudget struct {
	mu      sync.Mutex
	size    int64
	used    int64
	elder   *memLease
	waiting []*memWaiter
}

type memWaiter struct {
	l     *memLease
	n     int64
	ready chan struct{} // closed once granted
}

// memLease is what one scan holds of a memBudget. The nil lease holds
// nothing and is always granted.
type memLease struct {
	b    *memBudget
	held int64
}

func newMemBudget(size int64) *memBudget { return &memBudget{size: max(size, 1)} }

func (b *memBudget) lease() *memLease { return &memLease{b: b} }

// acquire takes n bytes, waiting for them until ctx ends (false).
func (l *memLease) acquire(ctx context.Context, n int64) bool {
	if l == nil || n <= 0 {
		return true
	}
	b := l.b
	b.mu.Lock()
	// A scan that holds memory goes before those that hold none: it has to
	// finish to give it back.
	if b.used+n <= b.size && (l.held > 0 || len(b.waiting) == 0) || b.promote(l) {
		b.grant(l, n)
		b.mu.Unlock()
		return true
	}
	w := &memWaiter{l: l, n: n, ready: make(chan struct{})}
	b.waiting = append(b.waiting, w)
	b.mu.Unlock()
	select {
	case <-w.ready:
		return true
	case <-ctx.Done():
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if i := slices.Index(b.waiting, w); i >= 0 {
		b.waiting = slices.Delete(b.waiting, i, i+1)
		b.wake()
		return false
	}
	return true // granted meanwhile
}

// promote makes l the elder if there is none; it reports whether l is.
func (b *memBudget) promote(l *memLease) bool {
	if b.elder == nil {
		b.elder = l
	}
	return b.elder == l
}

func (b *memBudget) grant(l *memLease, n int64) {
	l.held += n
	b.used += n
}

// wake grants what waits and fits, in order.
func (b *memBudget) wake() {
	for len(b.waiting) > 0 {
		w := b.waiting[0]
		if b.used+w.n > b.size && !b.promote(w.l) {
			return
		}
		b.waiting = b.waiting[1:]
		b.grant(w.l, w.n)
		close(w.ready)
	}
}

// release gives n bytes back.
func (l *memLease) release(n int64) {
	if l == nil || n <= 0 {
		return
	}
	l.b.mu.Lock()
	defer l.b.mu.Unlock()
	n = min(n, l.held)
	l.held -= n
	l.b.used -= n
	l.b.wake()
}

// close gives everything back; the lease must not be used any more.
func (l *memLease) close() {
	if l == nil {
		return
	}
	l.b.mu.Lock()
	defer l.b.mu.Unlock()
	l.b.used -= l.held
	l.held = 0
	if l.b.elder == l {
		l.b.elder = nil
	}
	l.b.wake()
}

type leaseKey struct{}

// withLease hands the lease of a scan to the OCR engine.
func withLease(ctx context.Context, l *memLease) context.Context {
	return context.WithValue(ctx, leaseKey{}, l)
}

func leaseFrom(ctx context.Context) *memLease {
	l, _ := ctx.Value(leaseKey{}).(*memLease)
	return l
}

var scanMemory = newMemBudget(DefaultScanMemory(SystemMemory()))

// SetScanMemory sets the memory (bytes) all scans together may hold in
// decompressed data; 0 is DefaultScanMemory. Call once at startup before
// serving. It returns the budget in effect.
func SetScanMemory(bytes int64) int64 {
	if bytes <= 0 {
		bytes = DefaultScanMemory(SystemMemory())
	}
	scanMemory = newMemBudget(bytes)
	return bytes
}

// DefaultScanMemory is a quarter of the memory available to the process (at
// least 256 MiB, at most 8 GiB).
func DefaultScanMemory(system int64) int64 {
	return min(max(system/4, 256<<20), 8<<30)
}

// SystemMemory is the memory available to the process: that of the machine
// or, if lower, the limit of its cgroup (container). 2 GiB when unknown.
func SystemMemory() int64 { return systemMemory(os.ReadFile) }

func systemMemory(read func(string) ([]byte, error)) int64 {
	total := int64(0)
	lower := func(n int64, err error) {
		if err == nil && n > 0 && (total == 0 || n < total) {
			total = n
		}
	}
	if b, err := read("/proc/meminfo"); err == nil {
		for line := range strings.Lines(string(b)) {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
				kb, err := strconv.ParseInt(f[1], 10, 64)
				lower(kb<<10, err)
			}
		}
	}
	limit := func(file string) {
		if b, err := read(file); err == nil {
			// "max" (none) does not parse; cgroup v1 says a huge number.
			lower(strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64))
		}
	}
	limit("/sys/fs/cgroup/memory.max")
	limit("/sys/fs/cgroup/memory/memory.limit_in_bytes")
	// Outside a container the process is in a cgroup further down.
	if b, err := read("/proc/self/cgroup"); err == nil {
		for line := range strings.Lines(string(b)) {
			f := strings.SplitN(strings.TrimSpace(line), ":", 3)
			if len(f) != 3 || !strings.HasPrefix(f[2], "/") {
				continue
			}
			root, file := "", ""
			switch {
			case f[0] == "0" && f[1] == "":
				root, file = "/sys/fs/cgroup", "memory.max"
			case slices.Contains(strings.Split(f[1], ","), "memory"):
				root, file = "/sys/fs/cgroup/memory", "memory.limit_in_bytes"
			default:
				continue
			}
			for dir := path.Clean(f[2]); dir != "/"; dir = path.Dir(dir) {
				limit(path.Join(root, dir, file))
			}
		}
	}
	if total == 0 {
		return 2 << 30
	}
	return total
}
