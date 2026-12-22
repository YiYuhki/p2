// Package testproxy is a TCP proxy for tests whose open connections can be
// made to die silently.
package testproxy

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

type Proxy struct {
	Addr string

	mu     sync.Mutex
	frozen []*atomic.Bool // one per connection made so far
	marker []byte
}

// Start forwards connections to upstream until the test ends.
func Start(t testing.TB, upstream string) *Proxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	p := &Proxy{Addr: l.Addr().String()}
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", upstream)
			if err != nil {
				client.Close()
				continue
			}
			f := new(atomic.Bool)
			p.mu.Lock()
			p.frozen = append(p.frozen, f)
			p.mu.Unlock()
			go func() {
				defer server.Close()
				forward(server, client, func(b []byte) bool {
					p.mu.Lock()
					defer p.mu.Unlock()
					if p.marker != nil && bytes.Contains(b, p.marker) {
						p.marker = nil
						f.Store(true)
					}
					return true
				})
			}()
			go func() {
				defer client.Close()
				// Read and dropped once frozen: the server notices nothing.
				forward(client, server, func([]byte) bool { return !f.Load() })
			}()
		}
	}()
	return p
}

func forward(dst io.Writer, src io.Reader, pass func([]byte) bool) {
	b := make([]byte, 16<<10)
	for {
		n, err := src.Read(b)
		if n > 0 && pass(b[:n]) {
			if _, err := dst.Write(b[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// Freeze lets nothing the server sends on the connections open now reach the
// client; they stay open, and new ones work.
func (p *Proxy) Freeze() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.frozen {
		f.Store(true)
	}
}

// FreezeOn freezes the connection on which the client next sends text, which
// still reaches the server.
func (p *Proxy) FreezeOn(text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.marker = []byte(text)
}
