package gateway

import (
	"bufio"
	"context"
	"errors"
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

// lossUpstream answers RCPT busy@ with 421 and closes the connection on RCPT
// drop@ (a transport error); everything else is accepted.
type lossUpstream struct{ upstream }

type lossSession struct {
	upSession
	c *smtp.Conn
}

func (u *lossUpstream) NewSession(c *smtp.Conn) (smtp.Session, error) {
	return &lossSession{upSession: upSession{u: &u.upstream}, c: c}, nil
}

func (s *lossSession) Rcpt(to string, o *smtp.RcptOptions) error {
	switch {
	case strings.HasPrefix(to, "busy@"):
		return &smtp.SMTPError{Code: 421, EnhancedCode: smtp.EnhancedCode{4, 3, 2}, Message: "Too busy, closing"}
	case strings.HasPrefix(to, "drop@"):
		s.c.Conn().Close()
		return nil
	}
	return s.upSession.Rcpt(to, o)
}

// Regression (M1): when the upstream was lost mid-transaction (421 or a
// transport error on RCPT), the session dropped its envelope, so the next
// RCPT got 503 "Need MAIL" and DATA (after 354) 503 "Need RCPT": sending MTAs
// bounced recipients that had already been accepted. The transaction is now
// kept but broken: RCPT and the end of DATA are tempfailed (451 4.4.1), and
// after RSET a new transaction re-dials and is delivered.
func TestUpstreamLostMidTransactionTempfails(t *testing.T) {
	for _, lost := range []string{"busy@example.com", "drop@example.com"} {
		t.Run(lost, func(t *testing.T) {
			up := &lossUpstream{}
			be := NewBackend(passProc{}, BackendOptions{
				Upstream: UpstreamOptions{Addr: serve(t, up), Timeout: 5 * time.Second},
			}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			c, err := smtp.Dial(serve(t, be))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			want451 := func(what string, err error) {
				t.Helper()
				var se *smtp.SMTPError
				if !errors.As(err, &se) || se.Code != 451 || se.EnhancedCode != (smtp.EnhancedCode{4, 4, 1}) {
					t.Fatalf("%s: want 451 4.4.1, got %v", what, err)
				}
			}
			if err := c.Mail("a@ext.org", nil); err != nil {
				t.Fatal(err)
			}
			if err := c.Rcpt("u@example.com", nil); err != nil {
				t.Fatal(err)
			}
			want451("RCPT "+lost, c.Rcpt(lost, nil))
			want451("RCPT after loss", c.Rcpt("v@example.com", nil))
			w, err := c.Data()
			if err != nil {
				t.Fatalf("DATA: %v", err)
			}
			io.WriteString(w, "Subject: x\r\n\r\nbody\r\n")
			want451("end of DATA", w.Close())
			up.mu.Lock()
			n := len(up.msgs)
			up.mu.Unlock()
			if n != 0 {
				t.Fatalf("upstream got %d messages from the broken transaction", n)
			}

			if err := c.Reset(); err != nil {
				t.Fatal(err)
			}
			if err := c.Mail("a@ext.org", nil); err != nil {
				t.Fatalf("MAIL after RSET: %v", err)
			}
			for _, r := range []string{"u@example.com", "v@example.com"} {
				if err := c.Rcpt(r, nil); err != nil {
					t.Fatalf("RCPT %s after RSET: %v", r, err)
				}
			}
			w, err = c.Data()
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(w, "Subject: y\r\n\r\nbody\r\n")
			if err := w.Close(); err != nil {
				t.Fatalf("new transaction: %v", err)
			}
			m := up.last(t)
			if m.from != "a@ext.org" || strings.Join(m.to, ",") != "u@example.com,v@example.com" {
				t.Fatalf("relayed as %+v", m)
			}
		})
	}
}

// A lost upstream with no recipient accepted yet: RCPT keeps being
// tempfailed (not 503) until RSET.
func TestUpstreamLostOnFirstRcpt(t *testing.T) {
	up := &lossUpstream{}
	be := NewBackend(passProc{}, BackendOptions{
		Upstream: UpstreamOptions{Addr: serve(t, up), Timeout: 5 * time.Second},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s := &session{b: be, remote: "192.0.2.1:2525"}
	defer s.Logout()
	if err := s.Mail("a@ext.org", nil); err != nil {
		t.Fatal(err)
	}
	var se *smtp.SMTPError
	for _, r := range []string{"busy@example.com", "u@example.com"} {
		if err := s.Rcpt(r, nil); !errors.As(err, &se) || se.Code != 451 {
			t.Fatalf("RCPT %s: want 451, got %v", r, err)
		}
	}
	if err := s.Mail("b@ext.org", nil); !errors.As(err, &se) || se.Code != 503 {
		t.Fatalf("nested MAIL: want 503, got %v", err)
	}
	s.Reset()
	if err := s.Mail("a@ext.org", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Rcpt("u@example.com", nil); err != nil {
		t.Fatalf("RCPT after RSET: %v", err)
	}
}
