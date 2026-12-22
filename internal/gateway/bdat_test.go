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

	"github.com/yiyuhki/p2/internal/smtpclient"
)

// rawClient is a line-level SMTP client for driving commands go-smtp's
// client does not send (BDAT) or sequences it does not allow.
type rawClient struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dialRaw(t *testing.T, addr string) *rawClient {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(20 * time.Second))
	rc := &rawClient{t: t, c: c, r: bufio.NewReader(c)}
	rc.expect("220")
	return rc
}

// reply reads one (possibly multi-line) reply and returns its last line.
func (rc *rawClient) reply() string {
	rc.t.Helper()
	for {
		line, err := rc.r.ReadString('\n')
		if err != nil {
			rc.t.Fatalf("reading reply: %v", err)
		}
		if len(line) < 4 || line[3] != '-' {
			return line
		}
	}
}

func (rc *rawClient) expect(code string) {
	rc.t.Helper()
	if line := rc.reply(); !strings.HasPrefix(line, code+" ") {
		rc.t.Fatalf("want %s, got %q", code, line)
	}
}

func (rc *rawClient) cmd(code, format string, args ...any) {
	rc.t.Helper()
	fmt.Fprintf(rc.c, format+"\r\n", args...)
	rc.expect(code)
}

// Regression: go-smtp v0.26 always advertises CHUNKING (it has no option to
// turn it off), and during BDAT the session's Data runs in its own goroutine
// while RSET, EHLO or QUIT between chunks call Reset/Logout from the
// connection's goroutine: both used the upstream client (and its nil-ing)
// concurrently. The session state is now serialised; run with -race.
//
// Each connection aborts at most one BDAT sequence: starting a second one
// after an abort races inside go-smtp itself (its dataResult channel field),
// which the session cannot prevent.
func TestBDATResetBetweenChunks(t *testing.T) {
	up := &upstream{}
	be := NewBackend(passProc{}, BackendOptions{
		Upstream: UpstreamOptions{Addr: serve(t, up), Timeout: 5 * time.Second},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	addr := serve(t, be)
	count := func() int { up.mu.Lock(); defer up.mu.Unlock(); return len(up.msgs) }

	for _, abort := range []string{"RSET", "EHLO client"} {
		rc := dialRaw(t, addr)
		rc.cmd("250", "EHLO client")
		rc.cmd("250", "MAIL FROM:<a@ext.org>")
		rc.cmd("250", "RCPT TO:<u@example.com>")
		chunk := "Subject: chunk\r\n\r\n"
		fmt.Fprintf(rc.c, "BDAT %d\r\n%s", len(chunk), chunk)
		rc.expect("250")
		// Aborted mid-message: Data (blocked reading the next chunk) and
		// Reset run concurrently.
		rc.cmd("250", "%s", abort)
		// The session still works afterwards.
		rc.cmd("250", "MAIL FROM:<a@ext.org>")
		rc.cmd("250", "RCPT TO:<u@example.com>")
		rc.cmd("354", "DATA")
		rc.cmd("250", "Subject: after %s\r\n\r\nbody\r\n.", abort)
		rc.cmd("221", "QUIT")
	}
	// A complete BDAT message is relayed.
	rc := dialRaw(t, addr)
	rc.cmd("250", "EHLO client")
	rc.cmd("250", "MAIL FROM:<a@ext.org>")
	rc.cmd("250", "RCPT TO:<u@example.com>")
	for i, chunk := range []string{"Subject: ok\r\n\r\n", "first\r\n", "last\r\n"} {
		last := ""
		if i == 2 {
			last = " LAST"
		}
		fmt.Fprintf(rc.c, "BDAT %d%s\r\n%s", len(chunk), last, chunk)
		rc.expect("250")
	}
	rc.cmd("221", "QUIT")
	if n := count(); n != 3 {
		t.Fatalf("upstream got %d messages, want 3 (aborted ones must not be relayed)", n)
	}
	if m := up.last(t); !strings.Contains(string(m.data), "first\r\nlast\r\n") {
		t.Fatalf("relayed %q", m.data)
	}

	// QUIT and a dropped connection mid-BDAT: Logout
	// runs while Data is still in flight.
	for _, end := range []string{"QUIT", "drop"} {
		rc := dialRaw(t, addr)
		rc.cmd("250", "EHLO client")
		rc.cmd("250", "MAIL FROM:<a@ext.org>")
		rc.cmd("250", "RCPT TO:<u@example.com>")
		chunk := "Subject: cut\r\n\r\n"
		fmt.Fprintf(rc.c, "BDAT %d\r\n%s", len(chunk), chunk)
		rc.expect("250")
		if end == "QUIT" {
			rc.cmd("221", "QUIT")
		}
		rc.c.Close()
	}
	// The gateway must have let go of every processing slot.
	deadline := time.Now().Add(5 * time.Second)
	for len(be.dataSem) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(be.dataSem); n != 0 {
		t.Fatalf("%d processing slots still held", n)
	}
	if n := count(); n != 3 {
		t.Fatalf("upstream got %d messages, want 3", n)
	}
}

// Logout must not block on an in-flight Data (Server.Close calls it from
// another goroutine): it aborts the upstream connection instead, so the
// message is not relayed and the session ends.
func TestLogoutAbortsInFlightData(t *testing.T) {
	up := &upstream{}
	be := NewBackend(slowProc{d: 300 * time.Millisecond}, BackendOptions{
		Upstream: UpstreamOptions{Addr: serve(t, up), Timeout: 5 * time.Second},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s := &session{b: be, remote: "192.0.2.1:2525"}
	if err := s.Mail("a@ext.org", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Rcpt("u@example.com", nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Data(strings.NewReader("Subject: x\r\n\r\nbody\r\n")) }()
	time.Sleep(100 * time.Millisecond) // Data is in Process
	start := time.Now()
	s.Logout()
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("Logout blocked %v on an in-flight Data", d)
	}
	if err := <-done; err == nil {
		t.Fatal("Data relayed after Logout aborted the upstream")
	}
	up.mu.Lock()
	defer up.mu.Unlock()
	if len(up.msgs) != 0 {
		t.Fatalf("upstream got %d messages", len(up.msgs))
	}
}

type slowProc struct{ d time.Duration }

func (p slowProc) Process(_ context.Context, _ Envelope, raw []byte) ([]byte, error) {
	time.Sleep(p.d)
	return raw, nil
}

// stallUpstream accepts a transaction, answers DATA with 354 and then never
// reads the body.
func stallUpstream(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if tc, ok := c.(*net.TCPConn); ok {
					tc.SetReadBuffer(4096)
				}
				r := bufio.NewReader(c)
				fmt.Fprintf(c, "220 stall ready\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
						fmt.Fprintf(c, "250 stall\r\n")
					case cmd == "DATA":
						fmt.Fprintf(c, "354 go ahead\r\n")
						<-done // stop reading
						return
					default:
						fmt.Fprintf(c, "250 ok\r\n")
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}

// Regression: go-smtp clears its deadlines after the 354, so an internal
// server that stopped reading the body held the session and its processing
// slot forever. The body write is now bounded (BodyDeadline).
func TestUpstreamStallsDuringBody(t *testing.T) {
	oldMin, oldRate := smtpclient.BodyWriteMin, smtpclient.BodyWriteRate
	smtpclient.BodyWriteMin, smtpclient.BodyWriteRate = 500*time.Millisecond, 1<<40
	t.Cleanup(func() { smtpclient.BodyWriteMin, smtpclient.BodyWriteRate = oldMin, oldRate })

	be := NewBackend(passProc{}, BackendOptions{
		Upstream: UpstreamOptions{Addr: stallUpstream(t), Timeout: 5 * time.Second},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rc := dialRaw(t, serve(t, be))
	rc.cmd("250", "EHLO client")
	rc.cmd("250", "MAIL FROM:<a@ext.org>")
	rc.cmd("250", "RCPT TO:<u@example.com>")
	rc.cmd("354", "DATA")
	// Far more than the socket buffers hold.
	line := strings.Repeat("x", 998) + "\r\n"
	var b strings.Builder
	b.WriteString("Subject: big\r\n\r\n")
	for b.Len() < 9<<20 {
		b.WriteString(line)
	}
	b.WriteString(".\r\n")
	start := time.Now()
	if _, err := io.WriteString(rc.c, b.String()); err != nil {
		t.Fatal(err)
	}
	if got := rc.reply(); !strings.HasPrefix(got, "451 ") {
		t.Fatalf("want 451 after the upstream stalled, got %q", got)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("stalled upstream held the session for %v", d)
	}
	if n := len(be.dataSem); n != 0 {
		t.Fatalf("%d processing slots still held", n)
	}
	// The session stays usable (it re-dials for the next transaction).
	rc.cmd("250", "RSET")
	rc.cmd("250", "MAIL FROM:<a@ext.org>")
}

func TestBodyDeadline(t *testing.T) {
	if d := smtpclient.BodyDeadline(1000); d != smtpclient.BodyWriteMin {
		t.Fatalf("small body: %v", d)
	}
	if d := smtpclient.BodyDeadline(100 << 20); d != 10240*time.Second {
		t.Fatalf("100 MiB body: %v, want 10240s at 10 KiB/s", d)
	}
}
