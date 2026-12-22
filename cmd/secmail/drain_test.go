package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yiyuhki/p2/internal/config"
	"github.com/yiyuhki/p2/internal/dlp"
	"github.com/yiyuhki/p2/internal/gateway"
	"github.com/yiyuhki/p2/internal/outbound"
	"github.com/yiyuhki/p2/internal/queue"
	"github.com/yiyuhki/p2/internal/service"
	"github.com/yiyuhki/p2/internal/storage"
	"github.com/yiyuhki/p2/internal/store"
	"github.com/yiyuhki/p2/internal/webhook"
)

type slowSender struct {
	delay time.Duration
	sent  atomic.Int32
}

func (s *slowSender) Send(context.Context, string, []string, []byte) error {
	time.Sleep(s.delay)
	s.sent.Add(1)
	return nil
}

// A mail held just before shutdown: its review link and its webhook event
// still go out, within a bound.
func TestShutdownDrainsNotices(t *testing.T) {
	var hooks atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		time.Sleep(200 * time.Millisecond)
		hooks.Add(1)
	}))
	defer hook.Close()
	run := func(delay, limit time.Duration) (sent int32, took time.Duration) {
		st, sender := store.NewMemory(), &slowSender{delay: delay}
		obj, err := storage.NewFS(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		sc, err := dlp.NewScanner(dlp.Options{})
		if err != nil {
			t.Fatal(err)
		}
		wh := webhook.New(hook.URL, "", 0, quietLog())
		out := outbound.New(sc, st, obj, sender, outbound.Options{Actions: config.DLPActions{High: config.ActionHold},
			Admins: []string{"sec@example.com"}, NotifyFrom: "dlp@example.com", HoldTTL: time.Hour, Webhook: wh}, quietLog())
		_, err = out.Process(context.Background(), gateway.Envelope{MailFrom: "a@example.com", RcptTo: []string{"b@ext.org"}},
			[]byte("Subject: x\r\n\r\n900101-1234567\r\n"))
		if !errors.Is(err, gateway.ErrHeld) {
			t.Fatalf("not held: %v", err)
		}
		start := time.Now()
		drainNotices(quietLog(), limit, service.New(st, obj, queue.NewMemory(), service.Options{}, quietLog()), out, wh)
		return sender.sent.Load(), time.Since(start)
	}
	if sent, _ := run(200*time.Millisecond, 30*time.Second); sent != 1 || hooks.Load() != 1 {
		t.Errorf("notices=%d webhooks=%d, want 1 1", sent, hooks.Load())
	}
	if _, took := run(3*time.Second, 300*time.Millisecond); took > 2*time.Second {
		t.Errorf("waited %v for a relay that hangs", took)
	}
}
