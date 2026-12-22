package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestRetryThenSucceed(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable) // 503 -> retryable
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := NewWithOptions(srv.URL, "", Options{Timeout: time.Second, Retries: 3, Backoff: time.Millisecond}, quiet())
	n.sleep = func(time.Duration) {} // no real backoff in tests
	n.deliver(Event{Type: "t"}, []byte(`{"type":"t"}`))
	if got := atomic.LoadInt32(&hits); got != 3 {
		t.Fatalf("hits = %d, want 3 (2 failures + 1 success)", got)
	}
}

func TestExhaustedGoesToDeadLetter(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusBadGateway) // always 502
	}))
	defer srv.Close()

	dlq := &capDLQ{}
	n := NewWithOptions(srv.URL, "", Options{Timeout: time.Second, Retries: 2, Backoff: time.Millisecond, DeadLetter: dlq}, quiet())
	n.sleep = func(time.Duration) {}
	n.deliver(Event{Type: "t", Action: "block"}, []byte(`{"type":"t"}`))

	if got := atomic.LoadInt32(&hits); got != 3 {
		t.Fatalf("hits = %d, want 3 (1 + 2 retries)", got)
	}
	if dlq.n != 1 || dlq.last.Action != "block" {
		t.Fatalf("dead-letter = %d %+v, want 1 with the event", dlq.n, dlq.last)
	}
}

func TestClientErrorNotRetried(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusBadRequest) // 400 -> not retryable
	}))
	defer srv.Close()
	dlq := &capDLQ{}
	n := NewWithOptions(srv.URL, "", Options{Timeout: time.Second, Retries: 5, Backoff: time.Millisecond, DeadLetter: dlq}, quiet())
	n.sleep = func(time.Duration) {}
	n.deliver(Event{Type: "t"}, []byte(`{}`))
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("hits = %d, want 1 (4xx is terminal)", got)
	}
	if dlq.n != 1 {
		t.Fatalf("a terminal failure should still dead-letter, got %d", dlq.n)
	}
}

type capDLQ struct {
	n    int
	last Event
}

func (c *capDLQ) Fail(ev Event, _ []byte, _ string) { c.n++; c.last = ev }

func TestNilNotifierIsNoop(t *testing.T) {
	var n *Notifier
	n.Send(Event{Type: "dlp_outbound"}) // must not panic
	if New("", "", 0, slog.Default()) != nil {
		t.Fatal("empty URL should disable the notifier")
	}
}

func TestSendPostsSignedJSON(t *testing.T) {
	type got struct {
		body []byte
		sig  string
		ts   string
		ct   string
	}
	ch := make(chan got, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- got{body: b, sig: r.Header.Get("X-Secmail-Signature"), ts: r.Header.Get("X-Secmail-Timestamp"), ct: r.Header.Get("Content-Type")}
	}))
	defer srv.Close()

	n := New(srv.URL, "s3cr3t", 2*time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	n.Send(Event{Type: "dlp_outbound", Action: "block", Severity: "high", MailFrom: "a@x", Subject: "s"})

	select {
	case g := <-ch:
		if g.ct != "application/json" {
			t.Fatalf("content-type %q", g.ct)
		}
		var ev Event
		if err := json.Unmarshal(g.body, &ev); err != nil {
			t.Fatalf("payload not JSON: %v", err)
		}
		if ev.Action != "block" || ev.Severity != "high" || ev.At.IsZero() {
			t.Fatalf("payload fields: %+v", ev)
		}
		// The MAC covers "<timestamp>.<body>" so a captured request cannot be
		// replayed later with a fresh timestamp.
		if ts, err := strconv.ParseInt(g.ts, 10, 64); err != nil || time.Since(time.Unix(ts, 0)) > time.Minute {
			t.Fatalf("missing/stale X-Secmail-Timestamp %q", g.ts)
		}
		m := hmac.New(sha256.New, []byte("s3cr3t"))
		m.Write([]byte(g.ts + "."))
		m.Write(g.body)
		if want := "sha256=" + hex.EncodeToString(m.Sum(nil)); g.sig != want {
			t.Fatalf("signature %q, want %q", g.sig, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("webhook was not delivered")
	}
}

func TestSendNoSecretNoSignature(t *testing.T) {
	ch := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch <- r.Header.Get("X-Secmail-Signature")
	}))
	defer srv.Close()
	New(srv.URL, "", time.Second, slog.New(slog.NewTextHandler(io.Discard, nil))).Send(Event{Type: "inbound_verdict", Status: "MALICIOUS"})
	select {
	case sig := <-ch:
		if sig != "" {
			t.Fatalf("unexpected signature %q", sig)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("not delivered")
	}
}

// Regression: Send spawned one goroutine per event with no bound; a slow
// endpoint under an event burst piled up goroutines without limit. Events
// beyond the queue are now dropped (and dead-lettered), never spawned.
func TestSendBoundedQueue(t *testing.T) {
	block := make(chan struct{})
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		<-block
	}))
	defer srv.Close()
	defer close(block)
	dlq := &lockedDLQ{}
	n := NewWithOptions(srv.URL, "", Options{Timeout: 5 * time.Second, Workers: 1, QueueSize: 2, DeadLetter: dlq}, quiet())
	for i := 0; i < 20; i++ {
		n.Send(Event{Type: "t"})
	}
	// 1 in flight + 2 queued at most; the rest dropped immediately.
	if d := dlq.count(); d < 17 {
		t.Fatalf("dropped %d events, want >= 17", d)
	}
}

type lockedDLQ struct {
	mu sync.Mutex
	n  int
}

func (l *lockedDLQ) Fail(Event, []byte, string) { l.mu.Lock(); l.n++; l.mu.Unlock() }
func (l *lockedDLQ) count() int                 { l.mu.Lock(); defer l.mu.Unlock(); return l.n }

// A redirect is not followed: the event must not be re-posted to the
// redirect target (e.g. an internal service); it fails as a non-2xx.
func TestRedirectNotFollowed(t *testing.T) {
	var targetHits int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&targetHits, 1)
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	dlq := &capDLQ{}
	n := NewWithOptions(srv.URL, "", Options{Timeout: time.Second, Retries: 2, Backoff: time.Millisecond, DeadLetter: dlq}, quiet())
	n.sleep = func(time.Duration) {}
	n.deliver(Event{Type: "t"}, []byte(`{}`))
	if got := atomic.LoadInt32(&targetHits); got != 0 {
		t.Fatalf("redirect followed: target got %d posts", got)
	}
	if dlq.n != 1 {
		t.Fatalf("a redirected delivery should fail (dead-letter), got %d", dlq.n)
	}
}

// Close waits for the queued events, and hands what it gave up on to the
// dead-letter sink.
func TestClose(t *testing.T) {
	release := make(chan struct{})
	var got atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
		got.Add(1)
	}))
	defer srv.Close()
	dlq := &lockedDLQ{}
	n := NewWithOptions(srv.URL, "", Options{Workers: 1, DeadLetter: dlq, Timeout: 30 * time.Second}, quiet())
	for range 5 {
		n.Send(Event{Type: "x"})
	}
	time.AfterFunc(100*time.Millisecond, func() { close(release) })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if left := n.Close(ctx); left != 0 || got.Load() != 5 || dlq.count() != 0 {
		t.Errorf("left=%d delivered=%d dead=%d, want 0 5 0", left, got.Load(), dlq.count())
	}

	// An endpoint that fails: the one being retried finishes, the rest are
	// dead-lettered without an attempt.
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer down.Close()
	dlq = &lockedDLQ{}
	n = NewWithOptions(down.URL, "", Options{Workers: 1, DeadLetter: dlq, Retries: 1, Backoff: 200 * time.Millisecond}, quiet())
	for range 5 {
		n.Send(Event{Type: "x"})
	}
	ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if left := n.Close(ctx); left != 0 || dlq.count() != 5 {
		t.Errorf("left=%d dead=%d, want 0 5", left, dlq.count())
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	var none *Notifier
	if none.Close(context.Background()) != 0 {
		t.Error("nil notifier")
	}
}

// Close wakes the events waiting to be tried again, so that they reach the
// dead letter.
func TestCloseWakesRetries(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	dlq := &lockedDLQ{}
	n := NewWithOptions(srv.URL, "", Options{Timeout: 5 * time.Second, Retries: 3, Backoff: time.Hour, DeadLetter: dlq, Workers: 2}, quiet())
	for range 5 {
		n.Send(Event{Type: "t"})
	}
	for start := time.Now(); hits.Load() < 2 && time.Since(start) < 10*time.Second; {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if left := n.Close(ctx); left != 0 || dlq.count() != 5 {
		t.Errorf("%d left, %d dead letters", left, dlq.count())
	}
	n.Close(ctx) // again
}
