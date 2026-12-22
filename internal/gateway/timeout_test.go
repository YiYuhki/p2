package gateway

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
)

type passProc struct{}

func (passProc) Process(_ context.Context, _ Envelope, raw []byte) ([]byte, error) { return raw, nil }

// A client trickling the message body must be cut off after DataTimeout even
// though it is never idle for a full read timeout.
func TestDataTimeout(t *testing.T) {
	up := &upstream{}
	upAddr := serve(t, up)
	be := NewBackend(passProc{}, BackendOptions{
		Upstream:    UpstreamOptions{Addr: upAddr, Timeout: 5 * time.Second},
		DataTimeout: 300 * time.Millisecond,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	addr := serve(t, be)

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	expect := func(prefix string) {
		t.Helper()
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatalf("waiting for %s: %v", prefix, err)
			}
			if strings.HasPrefix(line, prefix+" ") {
				return
			}
			if !strings.HasPrefix(line, prefix+"-") {
				t.Fatalf("want %s, got %q", prefix, line)
			}
		}
	}
	expect("220")
	fmt.Fprintf(c, "EHLO client\r\n")
	expect("250")
	fmt.Fprintf(c, "MAIL FROM:<a@ext.org>\r\n")
	expect("250")
	fmt.Fprintf(c, "RCPT TO:<u@example.com>\r\n")
	expect("250")
	fmt.Fprintf(c, "DATA\r\n")
	expect("354")

	start := time.Now()
	errc := make(chan error, 1)
	go func() {
		for i := 0; i < 200; i++ {
			if _, err := fmt.Fprintf(c, "line %d\r\n", i); err != nil {
				errc <- err
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		errc <- nil
	}()
	// The server must answer (with an error) or drop us well before the
	// client finishes trickling (~5s).
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	line, _ := r.ReadString('\n')
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("DATA not cut off after %v (got %q)", d, line)
	}
	if strings.HasPrefix(line, "250") {
		t.Fatalf("slow DATA accepted: %q", line)
	}
}

// Regression (Rust parity): the upstream session opened at MAIL sat idle
// while a slow client sent DATA; an upstream that drops idle connections then
// failed the relay with 451 on every attempt, so slow or large mail was never
// delivered. The gateway re-dials before DATA (never after the body went out)
// and replays the envelope; delivery happens exactly once. A connection that
// went idle between two transactions is re-dialled at MAIL.
func TestUpstreamIdleDropRedialsBeforeData(t *testing.T) {
	up := &upstream{}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(up)
	srv.Domain = "localhost"
	srv.ReadTimeout = time.Second // the upstream's idle timeout
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })

	be := NewBackend(passProc{}, BackendOptions{
		Upstream: UpstreamOptions{Addr: l.Addr().String(), Timeout: 5 * time.Second},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	addr := serve(t, be)

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(c)
	expect := func(prefix string) {
		t.Helper()
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatalf("waiting for %s: %v", prefix, err)
			}
			if strings.HasPrefix(line, prefix+" ") {
				return
			}
			if !strings.HasPrefix(line, prefix+"-") {
				t.Fatalf("want %s, got %q", prefix, line)
			}
		}
	}
	count := func() int { up.mu.Lock(); defer up.mu.Unlock(); return len(up.msgs) }
	expect("220")
	fmt.Fprintf(c, "EHLO client\r\n")
	expect("250")
	for i, rcpts := range [][]string{{"u@example.com", "v@example.com"}, {"w@example.com"}} {
		fmt.Fprintf(c, "MAIL FROM:<a@ext.org>\r\n")
		expect("250")
		for _, rc := range rcpts {
			fmt.Fprintf(c, "RCPT TO:<%s>\r\n", rc)
			expect("250")
		}
		fmt.Fprintf(c, "DATA\r\n")
		expect("354")
		// A slow client: the upstream connection idles past its timeout.
		fmt.Fprintf(c, "Subject: slow %d\r\n\r\nfirst half\r\n", i)
		time.Sleep(1500 * time.Millisecond)
		fmt.Fprintf(c, "second half\r\n.\r\n")
		expect("250")
		if n := count(); n != i+1 {
			t.Fatalf("after message %d: upstream got %d messages, want %d", i, n, i+1)
		}
		m := up.last(t)
		if m.from != "a@ext.org" || strings.Join(m.to, ",") != strings.Join(rcpts, ",") ||
			!strings.Contains(string(m.data), "second half") {
			t.Fatalf("message %d relayed as %+v", i, m)
		}
		// Idle between transactions too (re-dial at MAIL).
		time.Sleep(1500 * time.Millisecond)
	}
}
