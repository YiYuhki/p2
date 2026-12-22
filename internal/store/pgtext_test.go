package store

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yiyuhki/p2/internal/model"
)

func TestPGText(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "한글 ok": "한글 ok", "a\x00b": "ab", "\xc7\xd1x": "\uFFFDx", "\xea\xb0": "\uFFFD",
	} {
		if got := pgText(in); got != want {
			t.Errorf("pgText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := pgAddr("a\x00b\xff@x"); got != "a\uFFFDb\uFFFD@x" {
		t.Errorf("pgAddr = %q", got)
	}
	for in, want := range map[string]string{
		`{"a":"x\u0000y"}`:           `{"a":"xy"}`,
		`{"a":"x\\u0000y"}`:          `{"a":"x\\u0000y"}`,
		`{"a":"\\\u0000"}`:           `{"a":"\\"}`,
		`{"a":"\ud83d\ude00"}`:       `{"a":"\ud83d\ude00"}`,
		`{"a":"\ud83dx\uDE00"}`:      `{"a":"` + "\uFFFDx\uFFFD" + `"}`,
		"{\"a\":\"\xff\\n\\u00e9\"}": "{\"a\":\"\uFFFD\\n\\u00e9\"}",
	} {
		if got := string(pgJSON([]byte(in))); got != want {
			t.Errorf("pgJSON(%s) = %s, want %s", in, got, want)
		}
	}
}

// MEDIUM regression: PostgreSQL refuses a text value that is not UTF-8 or
// holds a NUL, so mail with an attachment and such metadata got a 451 for
// good. Every free-text column takes any bytes, and the rows are still found
// by their keys.
func TestPostgresTakesAnyText(t *testing.T) {
	dsn := os.Getenv("SECMAIL_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SECMAIL_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	const bad, good = "\xc7\xd1\x00x", "\uFFFDx"
	const badAddr, goodAddr = "\xc7\x00@ext.org", "\uFFFD\uFFFD@ext.org"
	badJSON := json.RawMessage("{\"k\":\"\xc7\\u0000x\"}")
	checkJSON := func(what string, b []byte) {
		t.Helper()
		var m map[string]string
		if err := json.Unmarshal(b, &m); err != nil || m["k"] != good {
			t.Errorf("%s: %s (%v)", what, b, err)
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)

	msg := &model.Message{ID: uuid.NewString(), MessageID: bad, MailFrom: badAddr, RcptTo: []string{badAddr, "u@example.com"},
		Subject: bad, RemoteAddr: bad, ReceivedAt: now, AttachmentCount: 1}
	sum := strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "")
	att := &model.Attachment{ID: uuid.NewString(), MessageID: msg.ID, Filename: bad, ContentType: bad, Size: 1,
		SHA256: sum, StorageKey: "k/" + sum, TokenHash: sum, Status: model.StatusPending, ThreatName: bad, VerdictDetail: badJSON,
		Attempts: 1, CreatedAt: now, UpdatedAt: now, QueuedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := p.CreateMessage(ctx, msg, []*model.Attachment{att}); err != nil {
		t.Fatal(err)
	}
	purge(t, p, "mail_messages", msg.ID)
	if msg.Subject != bad || msg.RcptTo[0] != badAddr {
		t.Error("the caller's message was changed")
	}
	m, err := p.GetMessage(ctx, msg.ID)
	if err != nil || m.MessageID != good || m.Subject != good || m.RemoteAddr != good || m.MailFrom != goodAddr ||
		len(m.RcptTo) != 2 || m.RcptTo[0] != goodAddr || m.RcptTo[1] != "u@example.com" {
		t.Errorf("message: %+v %v", m, err)
	}
	a, err := p.GetAttachmentByTokenHash(ctx, sum)
	if err != nil || a.Filename != good || a.ContentType != good || a.ThreatName != good || a.StorageKey != att.StorageKey {
		t.Fatalf("attachment: %+v %v", a, err)
	}
	checkJSON("attachment detail", a.VerdictDetail)
	if err := p.SetVerdict(ctx, att.ID, model.StatusMalicious, bad, badJSON, now); err != nil {
		t.Fatal(err)
	}
	if a, err = p.FindReusableVerdict(ctx, sum, now.Add(-time.Minute)); err != nil || a.ThreatName != good {
		t.Fatalf("verdict: %+v %v", a, err)
	}
	checkJSON("verdict detail", a.VerdictDetail)
	if err := p.RecordDownload(ctx, model.DownloadEvent{AttachmentID: att.ID, User: bad, RemoteIP: bad, UserAgent: bad, At: now}); err != nil {
		t.Error(err)
	}

	h := &model.Hold{ID: uuid.NewString(), TokenHash: sum, MailFrom: badAddr, RcptTo: []string{badAddr}, Subject: bad,
		StorageKey: "holds/" + sum, Size: 1, Findings: badJSON, Status: model.HoldHeld, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := p.CreateHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	purge(t, p, "dlp_holds", h.ID)
	if err := p.DecideHold(ctx, h.ID, model.HoldRejected, bad, bad, now); err != nil {
		t.Fatal(err)
	}
	g, err := p.GetHoldByTokenHash(ctx, sum)
	if err != nil || g.MailFrom != goodAddr || g.RcptTo[0] != goodAddr || g.Subject != good || g.DecidedBy != good || g.Reason != good {
		t.Fatalf("hold: %+v %v", g, err)
	}
	checkJSON("hold findings", g.Findings)
	if err := p.SetHoldReason(ctx, h.ID, bad); err != nil {
		t.Error(err)
	}

	ev := &model.DLPEvent{ID: uuid.NewString(), MailFrom: badAddr, RcptTo: []string{badAddr}, Subject: bad, Action: "hold",
		Severity: "high", Findings: badJSON, HoldID: h.ID, At: now}
	if err := p.RecordDLPEvent(ctx, ev); err != nil {
		t.Error(err)
	}
	purge(t, p, "dlp_events", ev.ID)
	act := model.AdminAction{ID: uuid.NewString(), At: now, Actor: bad, Action: "reject", Target: bad, Detail: bad, Source: "api", Result: "ok"}
	if err := p.RecordAdminAction(ctx, act); err != nil {
		t.Error(err)
	}
	if _, err := p.pool.Exec(ctx, `DELETE FROM admin_actions WHERE id=$1`, act.ID); err != nil {
		t.Error(err)
	}
}
