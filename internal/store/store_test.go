package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yiyuhki/p2/internal/model"
)

// conformance runs the same behavioural checks against every Store.
func conformance(t *testing.T, s Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	msg := &model.Message{ID: uuid.NewString(), MessageID: "<x@y>", MailFrom: "a@ext.org",
		RcptTo: []string{"u1@example.com", "u2@example.com"}, Subject: "s", ReceivedAt: now, AttachmentCount: 2}
	mk := func(sha string, exp time.Time) *model.Attachment {
		return &model.Attachment{ID: uuid.NewString(), MessageID: msg.ID, Filename: "f", ContentType: "application/pdf",
			Size: 3, SHA256: sha, StorageKey: "k/" + uuid.NewString(), TokenHash: uuid.NewString() + uuid.NewString()[:28],
			Status: model.StatusPending, Attempts: 1, CreatedAt: now, UpdatedAt: now, QueuedAt: now, ExpiresAt: exp}
	}
	sha := uuid.NewString() + uuid.NewString()[:28]
	a1 := mk(sha, now.Add(time.Hour))
	a2 := mk(uuid.NewString()+uuid.NewString()[:28], now.Add(-time.Minute))
	if err := s.CreateMessage(ctx, msg, []*model.Attachment{a1, a2}); err != nil {
		t.Fatal(err)
	}
	// Leave nothing behind in a shared test database (attachments and
	// download events go with the message).
	purge(t, s, "mail_messages", msg.ID)

	m, err := s.GetMessage(ctx, msg.ID)
	if err != nil || len(m.RcptTo) != 2 || m.RcptTo[1] != "u2@example.com" {
		t.Fatalf("GetMessage: %+v %v", m, err)
	}
	got, err := s.GetAttachmentByTokenHash(ctx, a1.TokenHash)
	if err != nil || got.ID != a1.ID || got.Status != model.StatusPending {
		t.Fatalf("by token: %+v %v", got, err)
	}
	if _, err := s.GetAttachment(ctx, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}

	if _, err := s.FindReusableVerdict(ctx, sha, now.Add(-time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatal("no verdict yet")
	}
	detail := json.RawMessage(`{"yara":["r1"]}`)
	if err := s.SetVerdict(ctx, a1.ID, model.StatusMalicious, "T", detail, now); err != nil {
		t.Fatal(err)
	}
	if err := s.SetVerdict(ctx, a1.ID, model.StatusClean, "", nil, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("want conflict, got %v", err)
	}
	if err := s.SetVerdict(ctx, uuid.NewString(), model.StatusClean, "", nil, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
	r, err := s.FindReusableVerdict(ctx, sha, now.Add(-time.Hour))
	if err != nil || r.ID != a1.ID || r.ThreatName != "T" {
		t.Fatalf("reuse: %+v %v", r, err)
	}
	var d map[string]any
	if json.Unmarshal(r.VerdictDetail, &d); d["yara"] == nil {
		t.Fatalf("detail not stored: %s", r.VerdictDetail)
	}

	stale, err := s.ListStalePending(ctx, now.Add(time.Second), 100)
	if err != nil || !containsID(stale, a2.ID) || containsID(stale, a1.ID) {
		t.Fatalf("stale: %v", err)
	}
	if err := s.MarkRequeued(ctx, a2.ID, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// A second sweeper that listed the old queued_at loses the race.
	if err := s.MarkRequeued(ctx, a2.ID, now, now.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("concurrent requeue: %v, want ErrConflict", err)
	}
	g2, _ := s.GetAttachment(ctx, a2.ID)
	if g2.Attempts != 2 || !g2.QueuedAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("requeue: %+v", g2)
	}

	ev := model.DownloadEvent{AttachmentID: a1.ID, User: "u1@example.com", RemoteIP: "10.0.0.1", UserAgent: "ua", At: now}
	if err := s.RecordDownload(ctx, ev); err != nil {
		t.Fatal(err)
	}
	g1, _ := s.GetAttachment(ctx, a1.ID)
	if g1.DownloadCount != 1 || g1.LastDownloadedAt == nil {
		t.Fatalf("download: %+v", g1)
	}

	exp, err := s.ListExpired(ctx, now, 100)
	if err != nil || !containsID(exp, a2.ID) || containsID(exp, a1.ID) {
		t.Fatalf("expired: %v", err)
	}
	if err := s.MarkExpired(ctx, a2.ID, now); err != nil {
		t.Fatal(err)
	}
	exp, _ = s.ListExpired(ctx, now, 100)
	if containsID(exp, a2.ID) {
		t.Fatal("expired twice")
	}
}

// analysisConformance covers verdict reuse roots, the timeout ERROR that a
// late verdict may still replace, picked_at staleness and re-analysis.
func analysisConformance(t *testing.T, s Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	msg := &model.Message{ID: uuid.NewString(), RcptTo: []string{"u@example.com"}, ReceivedAt: now, AttachmentCount: 7}
	sha := uuid.NewString() + uuid.NewString()[:28]
	mk := func(st model.Status, detail string, analyzed time.Time) *model.Attachment {
		a := &model.Attachment{ID: uuid.NewString(), MessageID: msg.ID, Filename: "f", ContentType: "x/y",
			Size: 1, SHA256: sha, StorageKey: "k/" + uuid.NewString(), TokenHash: uuid.NewString() + uuid.NewString()[:28],
			Status: st, Attempts: 1, CreatedAt: now, UpdatedAt: now, QueuedAt: now, ExpiresAt: now.Add(time.Hour)}
		if detail != "" {
			a.VerdictDetail = json.RawMessage(detail)
		}
		if st != model.StatusPending {
			a.AnalyzedAt = &analyzed
		}
		return a
	}
	root := mk(model.StatusClean, `{"engine":"x"}`, now.Add(-50*time.Minute))
	reused := mk(model.StatusClean, `{"reused_from":"`+root.ID+`","original_analyzed_at":"x"}`, now)
	scalar := mk(model.StatusClean, `"just a string"`, now.Add(-55*time.Minute)) // non-object detail
	// A policy verdict (blocked extension), newer than the root: never a source.
	blocked := mk(model.StatusMalicious, `{"reason":"blocked_extension","ext":"exe"}`, now.Add(-time.Minute))
	p1 := mk(model.StatusPending, "", now)
	p1.SHA256 = uuid.NewString() + uuid.NewString()[:28]
	p2 := mk(model.StatusPending, "", now)
	p2.SHA256 = p1.SHA256
	p3 := mk(model.StatusPending, "", now)
	p3.SHA256 = p1.SHA256
	if err := s.CreateMessage(ctx, msg, []*model.Attachment{root, reused, scalar, blocked, p1, p2, p3}); err != nil {
		t.Fatal(err)
	}
	purge(t, s, "mail_messages", msg.ID)

	// The newest rows are a reuse and a policy verdict; the source must be
	// the real analysis.
	r, err := s.FindReusableVerdict(ctx, sha, now.Add(-time.Hour))
	if err != nil || r.ID != root.ID {
		t.Fatalf("reuse source = %+v %v, want root %s", r, err, root.ID)
	}
	if r, err := s.FindReusableVerdict(ctx, sha, now.Add(-10*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("policy verdict served as source: %+v %v", r, err)
	}

	// A job that never reached the queue: the attempt is given back and the
	// attachment is stale at once, whatever its age.
	if st, _ := s.ListStalePending(ctx, now, 1000); containsID(st, p3.ID) {
		t.Fatal("fresh p3 listed as stale")
	}
	if err := s.MarkNotQueued(ctx, p3.ID, now.Add(time.Second)); !errors.Is(err, ErrConflict) {
		t.Fatalf("MarkNotQueued with another queued_at: %v", err)
	}
	if err := s.MarkNotQueued(ctx, p3.ID, now); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.GetAttachment(ctx, p3.ID); g.Attempts != 0 || g.Status != model.StatusPending {
		t.Fatalf("not queued: %+v", g)
	}
	if st, _ := s.ListStalePending(ctx, now, 1000); !containsID(st, p3.ID) {
		t.Fatal("never-queued attachment must be listed on the next sweep")
	}
	if err := s.MarkRequeued(ctx, p3.ID, now, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.GetAttachment(ctx, p3.ID); g.Attempts != 1 {
		t.Fatalf("requeued: %+v", g)
	}
	if err := s.MarkNotQueued(ctx, uuid.NewString(), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("MarkNotQueued missing: %v", err)
	}
	// Window measured from the root: once it falls out, the reused row (fresh
	// analyzed_at) must not keep the verdict alive.
	if r, err := s.FindReusableVerdict(ctx, sha, now.Add(-40*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reused row served as source: %+v %v", r, err)
	}

	// Timeout ERROR: a late CLEAN is applied; an ERROR is not; final stays final.
	if err := s.MarkTimedOut(ctx, p1.ID, json.RawMessage(`{"reason":"analysis timeout"}`), now); err != nil {
		t.Fatal(err)
	}
	g, _ := s.GetAttachment(ctx, p1.ID)
	if g.Status != model.StatusError || !g.TimedOut || g.ThreatName != TimeoutThreat {
		t.Fatalf("timed out: %+v", g)
	}
	if err := s.MarkTimedOut(ctx, p1.ID, nil, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("second MarkTimedOut: %v", err)
	}
	if err := s.SetVerdict(ctx, p1.ID, model.StatusError, "late err", nil, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("ERROR over timeout: %v", err)
	}
	if err := s.SetVerdict(ctx, p1.ID, model.StatusClean, "", nil, now.Add(time.Second)); err != nil {
		t.Fatalf("late CLEAN after timeout: %v", err)
	}
	g, _ = s.GetAttachment(ctx, p1.ID)
	if g.Status != model.StatusClean || g.TimedOut || g.ThreatName != "" {
		t.Fatalf("late verdict: %+v", g)
	}
	if err := s.SetVerdict(ctx, p1.ID, model.StatusMalicious, "T", nil, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("CLEAN must stay final: %v", err)
	}
	// Analyzer-reported ERROR is final too.
	if err := s.SetVerdict(ctx, root.ID, model.StatusClean, "", nil, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("decided row: %v", err)
	}

	// picked_at postpones staleness.
	cut := now.Add(time.Minute)
	if st, _ := s.ListStalePending(ctx, cut, 1000); !containsID(st, p2.ID) {
		t.Fatal("p2 should be stale")
	}
	if err := s.MarkPicked(ctx, p2.ID, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.ListStalePending(ctx, cut, 1000); containsID(st, p2.ID) {
		t.Fatal("picked attachment listed as stale")
	}
	if st, _ := s.ListStalePending(ctx, now.Add(3*time.Minute), 1000); !containsID(st, p2.ID) {
		t.Fatal("stale again after the picked_at timeout")
	}

	// Re-analysis: only from ERROR.
	if err := s.Reanalyze(ctx, p2.ID, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("reanalyze PENDING: %v", err)
	}
	if err := s.SetVerdict(ctx, p2.ID, model.StatusError, "engine crash", nil, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Reanalyze(ctx, p2.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	g, _ = s.GetAttachment(ctx, p2.ID)
	if g.Status != model.StatusPending || g.Attempts != 1 || g.PickedAt != nil || g.AnalyzedAt != nil ||
		g.ThreatName != "" || !g.QueuedAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("reanalyzed: %+v", g)
	}
	if err := s.Reanalyze(ctx, uuid.NewString(), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reanalyze missing: %v", err)
	}
}

func holdConformance(t *testing.T, s Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	mk := func(exp time.Time) *model.Hold {
		return &model.Hold{ID: uuid.NewString(), TokenHash: uuid.NewString() + uuid.NewString()[:28],
			MailFrom: "a@example.com", RcptTo: []string{"x@ext.org"}, Subject: "s", StorageKey: "holds/k",
			Size: 10, Findings: json.RawMessage(`{"findings":[]}`), Status: model.HoldHeld,
			CreatedAt: now, ExpiresAt: exp}
	}
	h1, h2 := mk(now.Add(time.Hour)), mk(now.Add(-time.Minute))
	for _, h := range []*model.Hold{h1, h2} {
		if err := s.CreateHold(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	purge(t, s, "dlp_holds", h1.ID, h2.ID)
	g, err := s.GetHoldByTokenHash(ctx, h1.TokenHash)
	if err != nil || g.ID != h1.ID || g.RcptTo[0] != "x@ext.org" || g.Status != model.HoldHeld {
		t.Fatalf("hold by token: %+v %v", g, err)
	}
	held, _ := s.ListHolds(ctx, model.HoldHeld, 100, Page{})
	if len(held) < 2 {
		t.Fatalf("list held: %d", len(held))
	}
	exp, _ := s.ListExpiredHolds(ctx, now, 100)
	found := false
	for _, h := range exp {
		found = found || h.ID == h2.ID
		if h.ID == h1.ID {
			t.Fatal("unexpired hold listed")
		}
	}
	if !found {
		t.Fatal("expired hold not listed")
	}
	if err := s.DecideHold(ctx, h1.ID, model.HoldReleased, "sec@example.com", "ok", now); err != nil {
		t.Fatal(err)
	}
	if err := s.DecideHold(ctx, h1.ID, model.HoldRejected, "x", "", now); !errors.Is(err, ErrConflict) {
		t.Fatalf("double decision: %v", err)
	}
	g, _ = s.GetHold(ctx, h1.ID)
	if g.Status != model.HoldReleased || g.DecidedBy != "sec@example.com" || g.DecidedAt == nil {
		t.Fatalf("decided: %+v", g)
	}
	rs := s.(interface {
		SetHoldReason(ctx context.Context, id, reason string) error
	})
	if err := rs.SetHoldReason(ctx, h1.ID, "relay result unknown"); err != nil {
		t.Fatal(err)
	}
	if g, _ = s.GetHold(ctx, h1.ID); g.Status != model.HoldReleased || g.Reason != "relay result unknown" {
		t.Fatalf("reason: %+v", g)
	}
	if err := rs.SetHoldReason(ctx, h2.ID, "x"); !errors.Is(err, ErrConflict) {
		t.Fatalf("reason on a HELD hold: %v", err)
	}
	ev := &model.DLPEvent{ID: uuid.NewString(), MailFrom: "a@example.com", RcptTo: []string{"x@ext.org"},
		Action: "hold", Severity: "high", Findings: json.RawMessage(`{}`), HoldID: h1.ID, At: now}
	if err := s.RecordDLPEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}
	purge(t, s, "dlp_events", ev.ID)
	evs, err := s.ListDLPEvents(ctx, EventFilter{}, 10, Page{})
	if err != nil || len(evs) == 0 || evs[0].ID != ev.ID || evs[0].HoldID != h1.ID {
		t.Fatalf("events: %+v %v", evs, err)
	}
}

// RecoverStaleReleases reopens abandoned "relay pending" releases, flags
// abandoned "relaying" ones and leaves recent or finished releases alone.
func releaseRecoveryConformance(t *testing.T, s Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	var ids []string
	mk := func(reason string, decided time.Time) string {
		h := &model.Hold{ID: uuid.NewString(), TokenHash: uuid.NewString() + uuid.NewString()[:28],
			MailFrom: "a@example.com", RcptTo: []string{"x@ext.org"}, StorageKey: "holds/k", Size: 1,
			Findings: json.RawMessage(`{}`), Status: model.HoldHeld, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := s.CreateHold(ctx, h); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, h.ID)
		if err := s.DecideHold(ctx, h.ID, model.HoldReleased, "sec", reason, decided); err != nil {
			t.Fatal(err)
		}
		return h.ID
	}
	old := now.Add(-time.Hour)
	pending, relaying := mk(model.HoldRelayPending, old), mk(model.HoldRelaying, old)
	fresh, done := mk(model.HoldRelayPending, now), mk("", old)
	purge(t, s, "dlp_holds", ids...)
	reopened, flagged, err := s.RecoverStaleReleases(ctx, now.Add(-10*time.Minute), "relay result unknown")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(reopened, pending) || slices.Contains(reopened, fresh) || slices.Contains(reopened, done) {
		t.Fatalf("reopened %v", reopened)
	}
	if !slices.Contains(flagged, relaying) || len(flagged) == 0 || slices.Contains(flagged, done) {
		t.Fatalf("flagged %v", flagged)
	}
	want := map[string][2]string{
		pending: {string(model.HoldHeld), ""}, relaying: {string(model.HoldReleased), "relay result unknown"},
		fresh: {string(model.HoldReleased), model.HoldRelayPending}, done: {string(model.HoldReleased), ""},
	}
	for id, w := range want {
		g, err := s.GetHold(ctx, id)
		if err != nil || string(g.Status) != w[0] || g.Reason != w[1] {
			t.Fatalf("hold %s: %+v %v, want %v", id, g, err, w)
		}
	}
}

func containsID(list []*model.Attachment, id string) bool {
	for _, a := range list {
		if a.ID == id {
			return true
		}
	}
	return false
}

func TestMemoryConformance(t *testing.T) {
	m := NewMemory()
	conformance(t, m)
	analysisConformance(t, m)
	holdConformance(t, m)
	releaseRecoveryConformance(t, m)
	paginationConformance(t, m)
}

// TestPostgresConformance runs against a real database when
// SECMAIL_TEST_PG_DSN is set, e.g.
// postgres://postgres@127.0.0.1:5432/secmail_test?sslmode=disable
func TestPostgresConformance(t *testing.T) {
	dsn := os.Getenv("SECMAIL_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SECMAIL_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	// Second start must find migrations already applied.
	p, err = NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("re-running migrations: %v", err)
	}
	t.Cleanup(p.Close) // after the conformance cleanups (LIFO)
	conformance(t, p)
	analysisConformance(t, p)
	holdConformance(t, p)
	releaseRecoveryConformance(t, p)
	paginationConformance(t, p)

	var n int
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM download_events WHERE username='u1@example.com'`).Scan(&n); err != nil || n == 0 {
		t.Fatalf("download event not persisted: %d %v", n, err)
	}
}

func TestHoldAndEventPagination(t *testing.T) { paginationConformance(t, NewMemory()) }

func paginationConformance(t *testing.T, s Store) {
	ctx := context.Background()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// Insert 5 holds and 5 events with a unique marker so the assertions are
	// robust to rows a prior conformance step left in a shared store.
	mine := map[string]bool{}
	for i := 0; i < 5; i++ {
		at := base.Add(time.Duration(i) * time.Minute)
		hid, eid := uuid.NewString(), uuid.NewString()
		mine[hid], mine[eid] = true, true
		if err := s.CreateHold(ctx, &model.Hold{ID: hid, TokenHash: "page-" + hid, Status: model.HoldHeld, MailFrom: "a@ex.org",
			RcptTo: []string{"x@ext.org"}, Findings: json.RawMessage(`{}`), CreatedAt: at, ExpiresAt: at.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		purge(t, s, "dlp_holds", hid)
		if err := s.RecordDLPEvent(ctx, &model.DLPEvent{ID: eid, MailFrom: "a@ex.org", RcptTo: []string{"x@ext.org"},
			Action: "notify", Severity: "low", Findings: json.RawMessage(`{}`), At: at}); err != nil {
			t.Fatal(err)
		}
		purge(t, s, "dlp_events", eid)
	}

	// walk pages the full list and returns every id seen; it fails on any
	// cross-page repeat or non-monotonic (time DESC) ordering.
	walk := func(next func(Page) (ids []string, times []time.Time, more bool)) []string {
		var all []string
		var last time.Time
		first := true
		seen := map[string]bool{}
		page := Page{}
		for {
			ids, times, ok := next(page)
			for i, id := range ids {
				if seen[id] {
					t.Fatalf("id %s repeated across pages", id)
				}
				seen[id] = true
				if !first && times[i].After(last) {
					t.Fatal("pagination not monotonically newest-first")
				}
				first, last = false, times[i]
				all = append(all, id)
			}
			if !ok {
				return all
			}
			li := len(ids) - 1
			page = Page{Before: times[li], BeforeID: ids[li]}
		}
	}

	got := walk(func(p Page) ([]string, []time.Time, bool) {
		hs, err := s.ListHolds(ctx, model.HoldHeld, 2, p)
		if err != nil {
			t.Fatal(err)
		}
		ids, ts := make([]string, len(hs)), make([]time.Time, len(hs))
		for i, h := range hs {
			ids[i], ts[i] = h.ID, h.CreatedAt
		}
		return ids, ts, len(hs) == 2
	})
	assertAllPresent(t, "holds", got, mine)

	got = walk(func(p Page) ([]string, []time.Time, bool) {
		evs, err := s.ListDLPEvents(ctx, EventFilter{}, 2, p)
		if err != nil {
			t.Fatal(err)
		}
		ids, ts := make([]string, len(evs)), make([]time.Time, len(evs))
		for i, e := range evs {
			ids[i], ts[i] = e.ID, e.At
		}
		return ids, ts, len(evs) == 2
	})
	assertAllPresent(t, "events", got, mine)

	// Filter check (also exercises the dynamic WHERE against a real DB). My
	// events were all recorded with action "notify". Paged, so other rows in
	// a shared store cannot push mine past a limit.
	filtered := func(action string) []string {
		return walk(func(p Page) ([]string, []time.Time, bool) {
			evs, err := s.ListDLPEvents(ctx, EventFilter{Action: action}, 100, p)
			if err != nil {
				t.Fatal(err)
			}
			ids, ts := make([]string, len(evs)), make([]time.Time, len(evs))
			for i, e := range evs {
				if e.Action != action {
					t.Fatalf("action filter %q returned %q", action, e.Action)
				}
				ids[i], ts[i] = e.ID, e.At
			}
			return ids, ts, len(evs) == 100
		})
	}
	assertAllPresent(t, "notify filter", filtered("notify"), mine)
	for _, id := range filtered("block") {
		if mine[id] {
			t.Fatal("block filter returned a notify row")
		}
	}
}

// purge deletes rows a test created from a Postgres store when the test
// ends (attachments and download events cascade from mail_messages). The
// memory store needs nothing.
func purge(t *testing.T, s Store, table string, ids ...string) {
	t.Helper()
	p, ok := s.(*Postgres)
	if !ok {
		return
	}
	t.Cleanup(func() {
		if _, err := p.pool.Exec(context.Background(), `DELETE FROM `+table+` WHERE id = ANY($1::uuid[])`, ids); err != nil {
			t.Errorf("purge %s: %v", table, err)
		}
	})
}

func assertAllPresent(t *testing.T, what string, got []string, mine map[string]bool) {
	t.Helper()
	n := 0
	for _, id := range got {
		if mine[id] {
			n++
		}
	}
	if n != 5 {
		t.Fatalf("%s: paged %d of my 5 marked rows", what, n)
	}
}

func TestListDLPEventsFilter(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	now := time.Now().UTC()
	mk := func(action, sev string) {
		s.RecordDLPEvent(ctx, &model.DLPEvent{ID: uuid.NewString(), MailFrom: "a@ex.org",
			RcptTo: []string{"x@ext.org"}, Action: action, Severity: sev, Findings: json.RawMessage(`{}`), At: now})
	}
	mk("block", "high")
	mk("notify", "medium")
	mk("hold", "high")

	byAction, _ := s.ListDLPEvents(ctx, EventFilter{Action: "block"}, 100, Page{})
	if len(byAction) != 1 || byAction[0].Action != "block" {
		t.Fatalf("action filter: %+v", byAction)
	}
	bySev, _ := s.ListDLPEvents(ctx, EventFilter{Severity: "high"}, 100, Page{})
	if len(bySev) != 2 {
		t.Fatalf("severity filter: want 2 high, got %d", len(bySev))
	}
	both, _ := s.ListDLPEvents(ctx, EventFilter{Action: "hold", Severity: "high"}, 100, Page{})
	if len(both) != 1 || both[0].Action != "hold" {
		t.Fatalf("combined filter: %+v", both)
	}
	none, _ := s.ListDLPEvents(ctx, EventFilter{Action: "allow"}, 100, Page{})
	if len(none) != 0 {
		t.Fatalf("no-match filter should be empty, got %d", len(none))
	}
}
