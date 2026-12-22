package notify

import (
	"context"
	"sync/atomic"
	"time"
)

// Pending counts notices sent in the background, so that shutdown can wait
// for them. The zero value is ready to use.
type Pending struct{ n atomic.Int64 }

// Go runs send in its own goroutine.
func (p *Pending) Go(send func()) {
	p.n.Add(1)
	go func() {
		defer p.n.Add(-1)
		send()
	}()
}

// Wait returns once no notice is left, or false when ctx ends first.
func (p *Pending) Wait(ctx context.Context) bool {
	for p.n.Load() > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
	return true
}
