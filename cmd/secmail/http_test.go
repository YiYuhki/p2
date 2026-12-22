package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yiyuhki/p2/internal/config"
)

// The production timeouts bound a slow request body (ReadTimeout covers the
// body in net/http) to at most 30s.
func TestHTTPServerTimeouts(t *testing.T) {
	srv := newHTTPServer(http.NotFoundHandler(), httpReadTimeout)
	if srv.ReadTimeout <= 0 || srv.ReadTimeout > 30*time.Second {
		t.Fatalf("ReadTimeout = %v, want (0, 30s]", srv.ReadTimeout)
	}
	if srv.ReadHeaderTimeout <= 0 || srv.ReadHeaderTimeout > srv.ReadTimeout {
		t.Fatalf("ReadHeaderTimeout = %v, want (0, ReadTimeout]", srv.ReadHeaderTimeout)
	}
	if srv.IdleTimeout <= 0 {
		t.Fatalf("IdleTimeout unset")
	}
}

// startTestHTTP serves h like serveHTTP does (same server construction and
// listener cap of perIP) on a loopback port, with the given ReadTimeout.
func startTestHTTP(t *testing.T, h http.Handler, readTimeout time.Duration, perIP int, exempt []netip.Prefix) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPServer(h, readTimeout)
	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	serveHTTPOn(&wg, errCh, quietLog(), "test", srv, limitHTTPListener(ln, quietLog(), perIP, exempt))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = srv.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

// formHandler reads the body the way the portal does (ParseForm).
var formHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	_, _ = io.WriteString(w, "ok")
})

// A client that sends headers and Content-Length: 10 and then never sends
// the body loses the connection once ReadTimeout passes.
func TestHTTPSlowBodyCutOff(t *testing.T) {
	addr := startTestHTTP(t, formHandler, 300*time.Millisecond, config.DefaultPortalMaxConnsPerIP, nil)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 10\r\n\r\n")
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadAll(c) // until the server closes the connection
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("connection still open after %v: slow body not cut off", time.Since(start))
		}
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("connection closed only after %v", d)
	}
}

// One client gets at most the configured number of concurrent connections
// (portal.max_connections_per_ip, default 64); a slot freed by closing one is
// reusable, and exempt networks are not capped.
func TestHTTPPerIPConnectionCap(t *testing.T) {
	for _, limit := range []int{config.DefaultPortalMaxConnsPerIP, 3} {
		testPerIPCap(t, limit)
	}
}

func testPerIPCap(t *testing.T, httpMaxConnsPerIP int) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	addr := startTestHTTP(t, ok, 30*time.Second, httpMaxConnsPerIP, nil)

	// get sends a request on a new connection and reports whether it was
	// answered (a refused connection is closed without a reply).
	get := func() bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.HasPrefix(line, "HTTP/1.1 200")
	}

	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range httpMaxConnsPerIP {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	// Each held connection is accepted (served or still in the accept
	// backlog); once all are, the next one is refused.
	deadline := time.Now().Add(3 * time.Second)
	for get() {
		if time.Now().After(deadline) {
			t.Fatalf("connection %d from one IP was served: no per-IP cap", httpMaxConnsPerIP+1)
		}
		time.Sleep(20 * time.Millisecond)
	}
	held[0].Close()
	held = held[1:]
	deadline = time.Now().Add(3 * time.Second)
	for !get() {
		if time.Now().After(deadline) {
			t.Fatal("slot not released after a connection closed")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Exempt networks (trusted reverse proxies) are not capped.
	exemptAddr := startTestHTTP(t, ok, 30*time.Second, httpMaxConnsPerIP, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	var many []net.Conn
	defer func() {
		for _, c := range many {
			c.Close()
		}
	}()
	for range httpMaxConnsPerIP + 4 {
		c, err := net.Dial("tcp", exemptAddr)
		if err != nil {
			t.Fatal(err)
		}
		many = append(many, c)
	}
	c, err := net.Dial("tcp", exemptAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if line, _ := bufio.NewReader(c).ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("exempt client refused past the per-IP cap: %q", line)
	}
}

// max_connections_per_ip: 0 (the internal API's default) is unlimited: one
// address (a service mesh sidecar, SNAT) may hold more connections than the
// portal's default cap.
func TestHTTPPerIPConnectionCapUnlimited(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	addr := startTestHTTP(t, ok, 30*time.Second, 0, nil)
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range config.DefaultPortalMaxConnsPerIP + 8 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	// Every held connection is served.
	for i, c := range held {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatalf("connection %d: %v", i+1, err)
		}
		if line, _ := bufio.NewReader(c).ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.1 200") {
			t.Fatalf("connection %d from one IP refused with no cap: %q", i+1, line)
		}
	}
}
