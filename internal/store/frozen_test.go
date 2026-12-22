package store

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/testproxy"
)

func TestOpTimeoutOf(t *testing.T) {
	for v, want := range map[string]time.Duration{
		"": 35 * time.Second, "0": 35 * time.Second, "45000": 50 * time.Second, "90s": 95 * time.Second, "2min": 125 * time.Second,
		"1h": time.Hour + 5*time.Second, "1d": 24*time.Hour + 5*time.Second, "30000000us": 35 * time.Second, "1500ms": 6500 * time.Millisecond,
		"1.5min": 95 * time.Second, "100us": 35 * time.Second, "1 week": 35 * time.Second, "60000d": 35 * time.Second,
	} {
		if got := opTimeoutOf(map[string]string{"statement_timeout": v}); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
		if v != "" {
			if got := opTimeoutOf(map[string]string{"options": "-c statement_timeout=" + v + " -c x=1"}); !strings.Contains(v, " ") && got != want {
				t.Errorf("options %q: %v, want %v", v, got, want)
			}
		}
	}
}

func TestPGOptionOf(t *testing.T) {
	for o, want := range map[string]time.Duration{
		`-c statement_timeout=30\ s`:                       35 * time.Second,
		"--statement-timeout=1h":                           time.Hour + 5*time.Second,
		"-c statement_timeout=1s -cstatement_timeout=2s":   7 * time.Second,
		"-c lock_timeout=1h -c my.statement_timeout=2h":    35 * time.Second,
		"-c search_path=x\t-c  statement_timeout=45000 -c": 50 * time.Second,
	} {
		if got := opTimeoutOf(map[string]string{"options": o}); got != want {
			t.Errorf("%q: %v, want %v", o, got, want)
		}
	}
}

// Connections that die silently: an idle one is replaced before use, a call
// on one gives up in time and closes it, and a write whose answer was lost is
// neither lost nor reported as done twice.
func TestPostgresFrozenConnections(t *testing.T) {
	dsn := os.Getenv("SECMAIL_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SECMAIL_TEST_PG_DSN not set")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	proxy := testproxy.Start(t, u.Host)
	u.Host = proxy.Addr
	ctx := context.Background()
	p, err := Open(ctx, PGOptions{DSN: u.String(), MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.pool.opTimeout = 500 * time.Millisecond
	inTime := func(what string, f func() error) error {
		t.Helper()
		start := time.Now()
		err := f()
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s took %v", what, d)
		}
		return err
	}
	list := func() error { _, err := p.ListHolds(ctx, "", 1, Page{}); return err }
	id := func() string { return uuid.NewString() }

	// Statements are prepared once per connection: warm it up, so that the
	// answer lost is that of the statement.
	if err := list(); err != nil {
		t.Fatal(err)
	}
	proxy.Freeze()
	if err := inTime("read", list); err == nil || errors.Is(err, ErrUnknown) {
		t.Errorf("read on a dead connection: %v", err)
	}
	if err := inTime("read", list); err != nil {
		t.Errorf("read after it: %v", err)
	}

	now := time.Now().UTC()
	msg := &model.Message{ID: id(), MailFrom: "a@x", RcptTo: []string{"b@y"}, ReceivedAt: now}
	a := &model.Attachment{ID: id(), MessageID: msg.ID, SHA256: id(), StorageKey: "k", TokenHash: id(),
		Status: model.StatusPending, CreatedAt: now, UpdatedAt: now, QueuedAt: now, ExpiresAt: now.Add(time.Hour)}
	proxy.FreezeOn("commit")
	if err := inTime("create message", func() error { return p.CreateMessage(ctx, msg, []*model.Attachment{a}) }); err != nil {
		t.Errorf("create message: %v", err)
	}
	set := func() error { return p.SetVerdict(ctx, a.ID, model.StatusClean, "", nil, time.Now().UTC()) }
	// The id is sent in binary with the values of the statement.
	bin := uuid.MustParse(a.ID)
	proxy.FreezeOn(string(bin[:]))
	if err := inTime("set verdict", set); err != nil {
		t.Errorf("set verdict: %v", err)
	}
	if err := set(); !errors.Is(err, ErrConflict) {
		t.Errorf("another verdict: %v", err)
	}
	h := &model.Hold{ID: id(), TokenHash: id(), MailFrom: "a@x", RcptTo: []string{"b@y"}, StorageKey: "k",
		Findings: []byte(`{}`), Status: model.HoldHeld, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	proxy.FreezeOn(h.TokenHash)
	if err := inTime("create hold", func() error { return p.CreateHold(ctx, h) }); err != nil {
		t.Errorf("create hold: %v", err)
	}
	proxy.FreezeOn("REJECTED")
	if err := inTime("decide hold", func() error {
		return p.DecideHold(ctx, h.ID, model.HoldRejected, "x", "", time.Now().UTC())
	}); err != nil {
		t.Errorf("decide hold: %v", err)
	}
	// Not repeatable: reported as unknown.
	proxy.FreezeOn("commit")
	if err := inTime("record download", func() error {
		return p.RecordDownload(ctx, model.DownloadEvent{AttachmentID: a.ID, User: "u", At: now})
	}); !errors.Is(err, ErrUnknown) {
		t.Errorf("record download: %v", err)
	}
	if got, err := p.GetAttachment(ctx, a.ID); err != nil || got.DownloadCount != 1 || got.Status != model.StatusClean {
		t.Errorf("attachment %+v, %v", got, err)
	}
	// Refused by the server: that is known.
	if err := p.CreateHold(ctx, h); err == nil || errors.Is(err, ErrUnknown) {
		t.Errorf("duplicate hold: %v", err)
	}

	// An idle connection is checked before it is used.
	p.pool.opTimeout = time.Minute
	time.Sleep(1100 * time.Millisecond)
	proxy.Freeze()
	start := time.Now()
	if _, err := p.GetHold(ctx, h.ID); err != nil || time.Since(start) > 2*pgPingTimeout {
		t.Errorf("read on an idle connection: %v after %v", err, time.Since(start))
	}
}
