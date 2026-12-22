package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/yiyuhki/p2/internal/metrics"
	"github.com/yiyuhki/p2/internal/mimeproc"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/queue"
	"github.com/yiyuhki/p2/internal/smtpclient"
	"github.com/yiyuhki/p2/internal/storage"
	"github.com/yiyuhki/p2/internal/store"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newSvc(t *testing.T) (*Service, *store.Memory, *queue.Memory, *storage.FS, *clock) {
	st := store.NewMemory()
	obj, _ := storage.NewFS(t.TempDir())
	q := queue.NewMemory()
	s := New(st, obj, q, Options{
		PublicBaseURL: "https://p", InternalBaseURL: "http://i", LinkTTL: 24 * time.Hour,
		AnalysisTimeout: time.Minute, MaxAttempts: 2, VerdictReuseWindow: time.Hour,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	s.now = c.now
	return s, st, q, obj, c
}

func quarantine(t *testing.T, s *Service, data string) Link {
	links, err := s.Quarantine(context.Background(), &model.Message{}, []*mimeproc.Extracted{
		{Filename: "a.bin", ContentType: "application/octet-stream", Data: []byte(data)},
	})
	if err != nil || len(links) != 1 {
		t.Fatal(err)
	}
	return links[0]
}

func TestQuarantineStoresAndQueues(t *testing.T) {
	s, st, q, obj, _ := newSvc(t)
	l := quarantine(t, s, "payload")
	a, err := st.GetAttachment(context.Background(), l.AttachmentID)
	if err != nil || a.Status != model.StatusPending {
		t.Fatal(err, a)
	}
	r, err := obj.Get(context.Background(), a.StorageKey)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "payload" {
		t.Fatalf("stored %q", b)
	}
	jobs := q.Snapshot()
	if len(jobs) != 1 || jobs[0].ContentURL != "http://i/internal/v1/attachments/"+a.ID+"/content" {
		t.Fatalf("job %+v", jobs)
	}
}

func TestApplyVerdictAndConflict(t *testing.T) {
	s, st, _, _, _ := newSvc(t)
	l := quarantine(t, s, "x")
	ctx := context.Background()
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusPending}); !errors.Is(err, ErrInvalidVerdict) {
		t.Fatalf("PENDING must be rejected: %v", err)
	}
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusMalicious, ThreatName: "T"}); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusClean}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second verdict must conflict: %v", err)
	}
	a, _ := st.GetAttachment(ctx, l.AttachmentID)
	if a.Status != model.StatusMalicious || a.ThreatName != "T" {
		t.Fatalf("%+v", a)
	}
}

func TestVerdictReuse(t *testing.T) {
	s, st, q, _, _ := newSvc(t)
	l := quarantine(t, s, "same")
	s.ApplyVerdict(context.Background(), model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusMalicious, ThreatName: "X"})
	l2 := quarantine(t, s, "same")
	if l2.Status != model.StatusMalicious {
		t.Fatalf("verdict not reused: %s", l2.Status)
	}
	a, _ := st.GetAttachment(context.Background(), l2.AttachmentID)
	if a.ThreatName != "X" || len(q.Snapshot()) != 1 {
		t.Fatal("reused verdict should not queue a new job")
	}
}

func TestJanitorRequeueThenError(t *testing.T) {
	s, st, q, _, c := newSvc(t)
	errorsBefore := metric(t, `secmail_verdicts_total{status="error"} `)
	l := quarantine(t, s, "slow")
	ctx := context.Background()

	c.t = c.t.Add(2 * time.Minute)
	s.SweepOnce(ctx)
	if n := len(q.Snapshot()); n != 2 {
		t.Fatalf("want requeue, jobs=%d", n)
	}
	if q.Snapshot()[1].Attempt != 2 {
		t.Fatalf("attempt not incremented: %+v", q.Snapshot()[1])
	}

	c.t = c.t.Add(2 * time.Minute)
	s.SweepOnce(ctx)
	a, _ := st.GetAttachment(ctx, l.AttachmentID)
	if a.Status != model.StatusError {
		t.Fatalf("want ERROR after max attempts, got %s", a.Status)
	}
	// What SecmailAnalysisErrors watches: once per attachment given up on.
	s.SweepOnce(ctx)
	if n := metric(t, `secmail_verdicts_total{status="error"} `) - errorsBefore; n != 1 {
		t.Errorf("counted %v times, want once", n)
	}
}

func TestJanitorExpiry(t *testing.T) {
	s, st, _, obj, c := newSvc(t)
	l := quarantine(t, s, "old")
	ctx := context.Background()
	s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusClean})
	c.t = c.t.Add(25 * time.Hour)
	s.SweepOnce(ctx)
	a, _ := st.GetAttachment(ctx, l.AttachmentID)
	if a.Status != model.StatusExpired {
		t.Fatalf("want EXPIRED, got %s", a.Status)
	}
	if _, err := obj.Get(ctx, a.StorageKey); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal("object should be deleted")
	}
}

func TestApplyVerdictDetailAndThreatNameHardening(t *testing.T) {
	s, st, _, _, _ := newSvc(t)
	ctx := context.Background()

	// Oversized detail is rejected.
	l := quarantine(t, s, "d1")
	big := make([]byte, maxDetailBytes+1)
	for i := range big {
		big[i] = 'a'
	}
	detail, _ := json.Marshal(map[string]string{"x": string(big)})
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusClean, Detail: detail}); !errors.Is(err, ErrInvalidVerdict) {
		t.Fatalf("oversized detail must be rejected: %v", err)
	}

	// Control chars stripped, long UTF-8 name truncated on a rune boundary.
	l2 := quarantine(t, s, "d2")
	name := "Trojan\x00\n한글" + strings.Repeat("가", 300)
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l2.AttachmentID, Status: model.StatusMalicious, ThreatName: name}); err != nil {
		t.Fatal(err)
	}
	a, _ := st.GetAttachment(ctx, l2.AttachmentID)
	if strings.ContainsAny(a.ThreatName, "\x00\n") {
		t.Fatalf("control chars not stripped: %q", a.ThreatName)
	}
	if len(a.ThreatName) > 256 {
		t.Fatalf("threat name too long: %d bytes", len(a.ThreatName))
	}
	if !utf8.ValidString(a.ThreatName) {
		t.Fatalf("threat name not valid UTF-8 after truncation: %q", a.ThreatName)
	}
}

func TestResultHandlerClassification(t *testing.T) {
	s, _, _, _, _ := newSvc(t)
	ctx := context.Background()
	h := s.ResultHandler()

	// Duplicate (conflict) is treated as success (idempotent), not an error.
	l := quarantine(t, s, "r1")
	if err := h(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusClean}); err != nil {
		t.Fatalf("first verdict: %v", err)
	}
	if err := h(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusMalicious}); err != nil {
		t.Fatalf("duplicate verdict should be swallowed, got %v", err)
	}

	// Invalid payload -> permanent (dead-letter).
	err := h(ctx, model.Verdict{AttachmentID: "not-a-uuid", Status: model.StatusClean})
	var perm *queue.PermanentError
	if !errors.As(err, &perm) {
		t.Fatalf("invalid verdict should be permanent, got %v", err)
	}

	// Unknown attachment -> permanent.
	err = h(ctx, model.Verdict{AttachmentID: "00000000-0000-0000-0000-0000000000ff", Status: model.StatusClean})
	if !errors.As(err, &perm) {
		t.Fatalf("unknown attachment should be permanent, got %v", err)
	}
}

func TestAuditRetentionPrune(t *testing.T) {
	s, st, _, _, c := newSvc(t)
	s.opts.AuditRetention = 24 * time.Hour
	ctx := context.Background()
	old := c.t.Add(-48 * time.Hour)
	recent := c.t.Add(-1 * time.Hour)
	// Two DLP events and two download events, one old + one recent each.
	st.RecordDLPEvent(ctx, &model.DLPEvent{ID: "old-dlp", MailFrom: "a@x", RcptTo: []string{"b@y"}, Action: "notify", Severity: "low", At: old})
	st.RecordDLPEvent(ctx, &model.DLPEvent{ID: "new-dlp", MailFrom: "a@x", RcptTo: []string{"b@y"}, Action: "notify", Severity: "low", At: recent})
	l := quarantine(t, s, "dl")
	st.RecordDownload(ctx, model.DownloadEvent{AttachmentID: l.AttachmentID, User: "u", At: old})
	st.RecordDownload(ctx, model.DownloadEvent{AttachmentID: l.AttachmentID, User: "u", At: recent})

	s.SweepOnce(ctx)

	evs, _ := st.ListDLPEvents(ctx, store.EventFilter{}, 100, store.Page{})
	if len(evs) != 1 || evs[0].ID != "new-dlp" {
		t.Fatalf("stale dlp event not pruned: %+v", evs)
	}
	if len(st.Downloads) != 1 || !st.Downloads[0].At.Equal(recent) {
		t.Fatalf("stale download event not pruned: %+v", st.Downloads)
	}
}

func TestBlockedExtensionQuarantine(t *testing.T) {
	s, st, q, _, _ := newSvc(t)
	s.SetBlockedExtensions([]string{"exe", "js"})
	ctx := context.Background()
	links, err := s.Quarantine(ctx, &model.Message{}, []*mimeproc.Extracted{
		{Filename: "invoice.pdf.exe", ContentType: "application/octet-stream", Data: []byte("MZ...")},
		{Filename: "report.pdf", ContentType: "application/pdf", Data: []byte("%PDF-1.4")},
	})
	if err != nil || len(links) != 2 {
		t.Fatalf("quarantine: %v %d", err, len(links))
	}
	// The .exe is blocked immediately (MALICIOUS), the pdf stays PENDING.
	if links[0].Status != model.StatusMalicious {
		t.Fatalf("blocked attachment status = %v, want MALICIOUS", links[0].Status)
	}
	if links[1].Status != model.StatusPending {
		t.Fatalf("pdf status = %v, want PENDING", links[1].Status)
	}
	a0, _ := st.GetAttachment(ctx, links[0].AttachmentID)
	if a0.ThreatName == "" || a0.AnalyzedAt == nil {
		t.Fatalf("blocked attachment not finalized: %+v", a0)
	}
	// Only the pdf is queued for analysis; the blocked file is not.
	jobs := q.Snapshot()
	if len(jobs) != 1 || jobs[0].Filename != "report.pdf" {
		t.Fatalf("only the pdf should be queued, got %+v", jobs)
	}
}

// A trailing dot (or trailing whitespace) must not let a blocked extension slip
// past the up-front gate: Windows saves/executes "evil.exe." as "evil.exe".
func TestBlockedExtensionTrailingDot(t *testing.T) {
	s, _, q, _, _ := newSvc(t)
	s.SetBlockedExtensions([]string{"exe"})
	ctx := context.Background()
	links, err := s.Quarantine(ctx, &model.Message{}, []*mimeproc.Extracted{
		{Filename: "payload.exe.", ContentType: "application/octet-stream", Data: []byte("MZ")},
		{Filename: "payload2.exe ", ContentType: "application/octet-stream", Data: []byte("MZ")},
	})
	if err != nil || len(links) != 2 {
		t.Fatalf("quarantine: %v %d", err, len(links))
	}
	for i, l := range links {
		if l.Status != model.StatusMalicious {
			t.Fatalf("link[%d] status = %v, want MALICIOUS (trailing-dot bypass)", i, l.Status)
		}
	}
	if jobs := q.Snapshot(); len(jobs) != 0 {
		t.Fatalf("blocked files must not be queued, got %+v", jobs)
	}
}

type capSender struct {
	mu   sync.Mutex
	sent []string // joined "to -> body-contains" records (raw msg)
}

func (c *capSender) Send(_ context.Context, _ string, to []string, msg []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, strings.Join(to, ",")+"|"+string(msg))
	return nil
}

// wait returns what was sent once s has nothing left to send.
func (c *capSender) wait(t *testing.T, s *Service) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !s.WaitNotices(ctx) {
		t.Fatal("notices still being sent")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sent) == 0 {
		t.Fatal("no notification sent")
	}
	return append([]string(nil), c.sent...)
}

func TestRecipientVerdictNotification(t *testing.T) {
	s, _, _, _, _ := newSvc(t)
	cs := &capSender{}
	s.opts.NotifyRecipients = true
	s.opts.Notifier = cs
	s.opts.NotifyFrom = "secmail@example.com"
	ctx := context.Background()
	links, err := s.Quarantine(ctx, &model.Message{RcptTo: []string{"user@corp.example"}, Subject: "청구서"},
		[]*mimeproc.Extracted{{Filename: "invoice.pdf", ContentType: "application/pdf", Data: []byte("%PDF")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: links[0].AttachmentID, Status: model.StatusClean}); err != nil {
		t.Fatal(err)
	}
	got := cs.wait(t, s)
	if len(got) != 1 || !strings.Contains(got[0], "user@corp.example") {
		t.Fatalf("recipient not notified: %v", got)
	}
}

// failingSender refuses the first message and holds the others until release
// is closed.
type failingSender struct {
	capSender
	release chan struct{}
	calls   int
}

func (c *failingSender) Send(ctx context.Context, from string, to []string, msg []byte) error {
	if c.calls++; c.calls == 1 {
		return errors.New("refused")
	}
	<-c.release
	return c.capSender.Send(ctx, from, to, msg)
}

// The envelope recipients include the Bcc ones: each gets a notice of its
// own that names nobody else, also when the one before could not be sent, and
// shutdown can wait for them.
func TestVerdictNoticeHidesOtherRecipients(t *testing.T) {
	s, _, _, _, _ := newSvc(t)
	cs := &failingSender{release: make(chan struct{})}
	s.opts.NotifyRecipients = true
	s.opts.Notifier = cs
	s.opts.NotifyFrom = "secmail@example.com"
	ctx := context.Background()
	links, err := s.Quarantine(ctx, &model.Message{RcptTo: []string{"gone@corp.example", "to@corp.example", "bcc@corp.example", "To@corp.example"}, Subject: "s"},
		[]*mimeproc.Extracted{{Filename: "invoice.pdf", ContentType: "application/pdf", Data: []byte("%PDF")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: links[0].AttachmentID, Status: model.StatusMalicious}); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if s.WaitNotices(short) {
		t.Error("did not wait for the notices")
	}
	close(cs.release)
	got := cs.wait(t, s)
	if len(got) != 2 {
		t.Fatalf("%d notices, want 2: %v", len(got), got)
	}
	for i, r := range []string{"to@corp.example", "bcc@corp.example"} {
		other := []string{"bcc@corp.example", "to@corp.example"}[i]
		if !strings.HasPrefix(got[i], r+"|") || !strings.Contains(got[i], "To: <"+r+">\r\n") || strings.Contains(got[i], other) {
			t.Errorf("notice %d: %s", i, got[i])
		}
	}
}

// M1: resending the same file every 50 minutes for 40h with a 1h reuse window
// must not keep the first verdict alive forever: reuse is measured from the
// real analysis, so a fresh analysis is queued once the root is > 1h old.
func TestVerdictReuseWindowDoesNotSlide(t *testing.T) {
	s, st, q, _, c := newSvc(t)
	ctx := context.Background()
	first := quarantine(t, s, "resent")
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: first.AttachmentID, Status: model.StatusClean}); err != nil {
		t.Fatal(err)
	}
	rootID := first.AttachmentID
	analyses := 1
	for elapsed := 50 * time.Minute; elapsed <= 40*time.Hour; elapsed += 50 * time.Minute {
		c.t = c.t.Add(50 * time.Minute)
		l := quarantine(t, s, "resent")
		if l.Status == model.StatusPending {
			analyses++
			if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusClean}); err != nil {
				t.Fatal(err)
			}
			rootID = l.AttachmentID
			continue
		}
		a, _ := st.GetAttachment(ctx, l.AttachmentID)
		var d map[string]json.RawMessage
		if err := json.Unmarshal(a.VerdictDetail, &d); err != nil || len(d) != 2 || d["original_analyzed_at"] == nil {
			t.Fatalf("reused detail not flat: %s", a.VerdictDetail)
		}
		if string(d["reused_from"]) != `"`+rootID+`"` {
			t.Fatalf("reused_from = %s, want root %s", d["reused_from"], rootID)
		}
	}
	// 48 resends, one fresh analysis every other resend (root ages 50m, then 100m).
	if analyses < 20 || len(q.Snapshot()) != analyses {
		t.Fatalf("analyses=%d jobs=%d: verdict reuse slid forward", analyses, len(q.Snapshot()))
	}
}

// M2: an analyzer that is slower than timeout × max_attempts still gets its
// CLEAN verdict applied (the timeout ERROR is replaced), via the queue result
// handler and whatever attempt produced it.
func TestLateVerdictAfterTimeoutApplied(t *testing.T) {
	s, st, q, _, c := newSvc(t)
	ctx := context.Background()
	l := quarantine(t, s, "backlog")
	for i := 0; i < 5; i++ {
		c.t = c.t.Add(2 * time.Minute)
		s.SweepOnce(ctx)
	}
	a, _ := st.GetAttachment(ctx, l.AttachmentID)
	if a.Status != model.StatusError || !a.TimedOut || a.ThreatName != store.TimeoutThreat {
		t.Fatalf("want timeout ERROR, got %+v", a)
	}
	// Bounded duplicates: one initial job + (MaxAttempts-1) requeues.
	jobs := q.Snapshot()
	if len(jobs) != 2 || jobs[0].Attempt != 1 || jobs[1].Attempt != 2 {
		t.Fatalf("jobs piled up: %+v", jobs)
	}
	// The verdict from the first job arrives late.
	h := s.ResultHandler()
	if err := h(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusClean}); err != nil {
		t.Fatal(err)
	}
	a, _ = st.GetAttachment(ctx, l.AttachmentID)
	if a.Status != model.StatusClean || a.TimedOut || a.ThreatName != "" {
		t.Fatalf("late CLEAN not applied: %+v", a)
	}
	// The duplicate job's verdict is an idempotent no-op; CLEAN stays final.
	if err := h(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusMalicious, ThreatName: "X"}); err != nil {
		t.Fatal(err)
	}
	if a, _ = st.GetAttachment(ctx, l.AttachmentID); a.Status != model.StatusClean {
		t.Fatalf("final verdict changed: %+v", a)
	}
}

// An analyzer-reported ERROR is final: a later CLEAN does not replace it.
func TestAnalyzerErrorStaysFinal(t *testing.T) {
	s, st, _, _, _ := newSvc(t)
	ctx := context.Background()
	l := quarantine(t, s, "broken")
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusError, ThreatName: store.TimeoutThreat}); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusClean}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("CLEAN over analyzer ERROR: %v", err)
	}
	if a, _ := st.GetAttachment(ctx, l.AttachmentID); a.Status != model.StatusError {
		t.Fatalf("%+v", a)
	}
}

// A content fetch (picked_at heartbeat) postpones the timeout, so a job that
// is being worked on is not re-queued behind the analyzer's back.
func TestPickedAttachmentNotRequeued(t *testing.T) {
	s, st, q, _, c := newSvc(t)
	ctx := context.Background()
	l := quarantine(t, s, "big")
	c.t = c.t.Add(50 * time.Second)
	if err := s.MarkPicked(ctx, l.AttachmentID); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(50 * time.Second) // 100s after queueing, 50s after pick
	s.SweepOnce(ctx)
	if n := len(q.Snapshot()); n != 1 {
		t.Fatalf("picked job re-queued: jobs=%d", n)
	}
	c.t = c.t.Add(time.Minute)
	s.SweepOnce(ctx)
	if n := len(q.Snapshot()); n != 2 {
		t.Fatalf("stale after pick timeout must requeue: jobs=%d", n)
	}
	if a, _ := st.GetAttachment(ctx, l.AttachmentID); a.Status != model.StatusPending || a.Attempts != 2 {
		t.Fatalf("%+v", a)
	}
}

func TestReanalyzeErrorAttachment(t *testing.T) {
	s, st, q, _, _ := newSvc(t)
	ctx := context.Background()
	l := quarantine(t, s, "retry-me")
	if err := s.Reanalyze(ctx, l.AttachmentID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("PENDING reanalyze: %v", err)
	}
	s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusError})
	if err := s.Reanalyze(ctx, l.AttachmentID); err != nil {
		t.Fatal(err)
	}
	a, _ := st.GetAttachment(ctx, l.AttachmentID)
	jobs := q.Snapshot()
	if a.Status != model.StatusPending || len(jobs) != 2 || jobs[1].Attempt != 1 {
		t.Fatalf("%+v %+v", a, jobs)
	}
	if err := s.Reanalyze(ctx, "not-a-uuid"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

// flakyQueue refuses the first fails enqueues (Redis down), then recovers.
type flakyQueue struct {
	*queue.Memory
	mu    sync.Mutex
	fails int
}

func (q *flakyQueue) Enqueue(ctx context.Context, job model.Job, p queue.Priority) error {
	q.mu.Lock()
	if q.fails > 0 {
		q.fails--
		q.mu.Unlock()
		return errors.New("redis: connection refused")
	}
	q.mu.Unlock()
	return q.Memory.Enqueue(ctx, job, p)
}

// enqueueFailures reads secmail_enqueue_failures_total{source=...}.
func enqueueFailures(t *testing.T, source string) float64 {
	t.Helper()
	return metric(t, `secmail_enqueue_failures_total{source="`+source+`"} `)
}

// metric is the value of the sample whose line starts with prefix.
func metric(t *testing.T, prefix string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, prefix); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
	}
	return 0
}

// Parity (Rust janitor): an enqueue failure used to be logged only, after
// the attempt had been counted, so a queue outage spanning MaxAttempts
// sweeps turned the attachment into a timeout ERROR without any job ever
// being queued. The job is now enqueued first and the attempt counted only
// on success; a failed enqueue is retried on the next sweep and counted.
func TestEnqueueFailureDoesNotConsumeAttempts(t *testing.T) {
	st := store.NewMemory()
	obj, _ := storage.NewFS(t.TempDir())
	// Ingest enqueue plus three sweeps fail; MaxAttempts is 2.
	q := &flakyQueue{Memory: queue.NewMemory(), fails: 4}
	s := New(st, obj, q, Options{
		PublicBaseURL: "https://p", LinkTTL: 24 * time.Hour,
		AnalysisTimeout: time.Minute, MaxAttempts: 2,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	s.now = c.now
	ctx := context.Background()
	ingest0, janitor0 := enqueueFailures(t, "ingest"), enqueueFailures(t, "janitor")

	l := quarantine(t, s, "redis-down")
	if a, _ := st.GetAttachment(ctx, l.AttachmentID); a.Attempts != 0 || a.Status != model.StatusPending {
		t.Fatalf("failed ingest enqueue must give the attempt back: %+v", a)
	}
	// The never-queued attachment is retried on every sweep, not only after
	// the analysis timeout, and failures never consume the budget.
	for i := 0; i < 3; i++ {
		c.t = c.t.Add(10 * time.Second)
		s.SweepOnce(ctx)
		a, _ := st.GetAttachment(ctx, l.AttachmentID)
		if a.Status != model.StatusPending || a.Attempts != 0 {
			t.Fatalf("sweep %d during outage: %+v", i, a)
		}
	}
	if len(q.Snapshot()) != 0 {
		t.Fatal("nothing can be queued during the outage")
	}
	// Queue recovered: the next sweep queues attempt 1.
	c.t = c.t.Add(10 * time.Second)
	s.SweepOnce(ctx)
	jobs := q.Snapshot()
	if len(jobs) != 1 || jobs[0].Attempt != 1 || jobs[0].AttachmentID != l.AttachmentID {
		t.Fatalf("recovered sweep: %+v", jobs)
	}
	if a, _ := st.GetAttachment(ctx, l.AttachmentID); a.Attempts != 1 {
		t.Fatalf("attempt not recorded after a successful enqueue: %+v", a)
	}
	if d := enqueueFailures(t, "ingest") - ingest0; d != 1 {
		t.Fatalf("ingest failures counted %v, want 1", d)
	}
	if d := enqueueFailures(t, "janitor") - janitor0; d != 3 {
		t.Fatalf("janitor failures counted %v, want 3", d)
	}

	// Outage during a stale requeue: the final attempt is not burnt either.
	q.mu.Lock()
	q.fails = 2
	q.mu.Unlock()
	for i := 0; i < 2; i++ {
		c.t = c.t.Add(2 * time.Minute)
		s.SweepOnce(ctx)
		if a, _ := st.GetAttachment(ctx, l.AttachmentID); a.Status != model.StatusPending || a.Attempts != 1 {
			t.Fatalf("requeue during outage %d: %+v", i, a)
		}
	}
	c.t = c.t.Add(10 * time.Second) // still stale: retried on the very next sweep
	s.SweepOnce(ctx)
	jobs = q.Snapshot()
	if len(jobs) != 2 || jobs[1].Attempt != 2 {
		t.Fatalf("final attempt must be enqueued: %+v", jobs)
	}
	if d := enqueueFailures(t, "janitor") - janitor0; d != 5 {
		t.Fatalf("janitor failures counted %v, want 5", d)
	}
	// The analyzer answers: analyzed, not ERROR.
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusClean}); err != nil {
		t.Fatal(err)
	}
	if a, _ := st.GetAttachment(ctx, l.AttachmentID); a.Status != model.StatusClean {
		t.Fatalf("want CLEAN, got %+v", a)
	}
}

// A failed re-analysis enqueue is retried by the next sweep, too.
func TestReanalyzeEnqueueFailureRetried(t *testing.T) {
	st := store.NewMemory()
	obj, _ := storage.NewFS(t.TempDir())
	q := &flakyQueue{Memory: queue.NewMemory()}
	s := New(st, obj, q, Options{PublicBaseURL: "https://p", LinkTTL: time.Hour, AnalysisTimeout: time.Minute, MaxAttempts: 1},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()
	l := quarantine(t, s, "again")
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusError}); err != nil {
		t.Fatal(err)
	}
	q.fails = 1
	if err := s.Reanalyze(ctx, l.AttachmentID); err != nil {
		t.Fatal(err)
	}
	s.SweepOnce(ctx)
	jobs := q.Snapshot()
	if len(jobs) != 2 || jobs[1].Attempt != 1 {
		t.Fatalf("reanalysis job not retried: %+v", jobs)
	}
	if a, _ := st.GetAttachment(ctx, l.AttachmentID); a.Status != model.StatusPending || a.Attempts != 1 {
		t.Fatalf("%+v", a)
	}
}

// LOW-2: a verdict set by the extension policy (blocked_extension) was never
// an analysis, so the same bytes under an allowed name must be analyzed, not
// inherit MALICIOUS.
func TestBlockedExtensionVerdictNotReused(t *testing.T) {
	s, _, q, _, _ := newSvc(t)
	s.SetBlockedExtensions([]string{"exe"})
	ctx := context.Background()
	mk := func(name string) Link {
		links, err := s.Quarantine(ctx, &model.Message{}, []*mimeproc.Extracted{
			{Filename: name, ContentType: "application/octet-stream", Data: []byte("%PDF-1.7 same bytes")},
		})
		if err != nil || len(links) != 1 {
			t.Fatal(err)
		}
		return links[0]
	}
	if l := mk("report.exe"); l.Status != model.StatusMalicious {
		t.Fatalf("blocked: %s", l.Status)
	}
	l := mk("report.pdf")
	if l.Status != model.StatusPending {
		t.Fatalf("policy verdict reused: %s", l.Status)
	}
	if jobs := q.Snapshot(); len(jobs) != 1 || jobs[0].AttachmentID != l.AttachmentID {
		t.Fatalf("report.pdf must be analyzed: %+v", jobs)
	}
	// A real analysis is still reused.
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: l.AttachmentID, Status: model.StatusClean}); err != nil {
		t.Fatal(err)
	}
	if l2 := mk("copy.pdf"); l2.Status != model.StatusClean {
		t.Fatalf("analysis not reused: %s", l2.Status)
	}
}

// strictSender refuses the whole message if any recipient is not a plain
// mailbox, as smtpclient.Send does.
type strictSender struct{ capSender }

func (c *strictSender) Send(ctx context.Context, from string, to []string, msg []byte) error {
	for _, r := range to {
		if !smtpclient.ValidMailbox(r) {
			return smtpclient.ErrInvalidRecipient
		}
	}
	return c.capSender.Send(ctx, from, to, msg)
}

// Regression (L3): one envelope recipient that is not a plain mailbox made
// smtpclient.Send refuse the whole verdict notice, so nobody was told. It is
// now skipped and the others are notified.
func TestVerdictNoticeSkipsInvalidRecipients(t *testing.T) {
	s, _, _, _, _ := newSvc(t)
	cs := &strictSender{}
	s.opts.NotifyRecipients = true
	s.opts.Notifier = cs
	s.opts.NotifyFrom = "secmail@example.com"
	ctx := context.Background()
	links, err := s.Quarantine(ctx, &model.Message{RcptTo: []string{"user@corp.example", `"odd x"@corp.example`, "two@corp.example"}, Subject: "s"},
		[]*mimeproc.Extracted{{Filename: "invoice.pdf", ContentType: "application/pdf", Data: []byte("%PDF")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyVerdict(ctx, model.Verdict{AttachmentID: links[0].AttachmentID, Status: model.StatusClean}); err != nil {
		t.Fatal(err)
	}
	got := cs.wait(t, s)
	if len(got) != 2 || !strings.HasPrefix(got[0], "user@corp.example|") || !strings.HasPrefix(got[1], "two@corp.example|") {
		t.Fatalf("notice: %v", got)
	}
}

// Every name a part carries is checked against the blocked extensions, not
// only the one shown as its Filename (a client may save it under another).
func TestBlockedExtensionAnyName(t *testing.T) {
	s, _, q, _, _ := newSvc(t)
	s.SetBlockedExtensions([]string{"hta"})
	links, err := s.Quarantine(context.Background(), &model.Message{}, []*mimeproc.Extracted{
		{Filename: "notes.txt", Names: []string{"notes.txt", "evil.hta"}, ContentType: "text/plain", Data: []byte("x")},
		{Filename: "notes.txt", Names: []string{"notes.txt"}, ContentType: "text/plain", Data: []byte("y")},
	})
	if err != nil || len(links) != 2 {
		t.Fatalf("quarantine: %v %d", err, len(links))
	}
	if links[0].Status != model.StatusMalicious {
		t.Fatalf("part also named evil.hta: status %v, want MALICIOUS", links[0].Status)
	}
	if links[1].Status != model.StatusPending {
		t.Fatalf("plain notes.txt: status %v, want PENDING", links[1].Status)
	}
	if jobs := q.Snapshot(); len(jobs) != 1 {
		t.Fatalf("only the unblocked part is queued, got %d", len(jobs))
	}
}

// Regression (b0079c3): filename="=?windows-1252?B?//5ldmlsLmV4ZQ==?=" is
// "ÿþevil.exe" in clients, but FF FE was taken for a UTF-16 BOM and the
// name decoded to CJK garbage, so the .exe was not blocked.
func TestBlockedExtensionEncodedWordBOM(t *testing.T) {
	s, _, _, _, _ := newSvc(t)
	s.SetBlockedExtensions([]string{"exe"})
	for _, cs := range []string{"windows-1252", "euc-kr", "shift_jis"} {
		for _, bom := range []string{"//5", "/v/"} { // FF FE / FE FF + "evil.exe"
			word := map[string]string{"//5": "//5ldmlsLmV4ZQ==", "/v/": "/v9ldmlsLmV4ZQ=="}[bom]
			raw := "From: a@ext.org\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\n" +
				"Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"=?" + cs + "?B?" + word + "?=\"\r\n" +
				"Content-Transfer-Encoding: base64\r\n\r\nTVqQAAMAAAAEAAAA\r\n--B--\r\n"
			root, err := mimeproc.Parse([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			res, err := mimeproc.Extract(root, mimeproc.Options{})
			if err != nil || len(res.Attachments) != 1 {
				t.Fatalf("extract: %v", err)
			}
			links, err := s.Quarantine(context.Background(), &model.Message{}, res.Attachments)
			if err != nil || len(links) != 1 {
				t.Fatalf("quarantine: %v", err)
			}
			if links[0].Status != model.StatusMalicious {
				t.Errorf("%s %s: %q %q status %v, want MALICIOUS", cs, bom, res.Attachments[0].Filename, res.Attachments[0].Names, links[0].Status)
			}
		}
	}
}

// lostAnswer records messages but reports err, as when the connection to the
// database breaks before its answer comes.
type lostAnswer struct {
	*store.Memory
	err error
	ids []string
}

func (l *lostAnswer) CreateMessage(ctx context.Context, m *model.Message, atts []*model.Attachment) error {
	for _, a := range atts {
		l.ids = append(l.ids, a.StorageKey)
	}
	return l.err
}

// Attachments whose records may exist keep their files.
func TestQuarantineOfUnknownOutcomeKeepsFiles(t *testing.T) {
	for _, tc := range []struct {
		err  error
		kept bool
	}{{fmt.Errorf("%w: timeout", store.ErrUnknown), true}, {errors.New("refused"), false}} {
		s, st, _, obj, _ := newSvc(t)
		l := &lostAnswer{Memory: st, err: tc.err}
		s.store = l
		_, err := s.Quarantine(context.Background(), &model.Message{}, []*mimeproc.Extracted{{Filename: "a.bin", Data: []byte("x")}})
		if !errors.Is(err, tc.err) || len(l.ids) != 1 {
			t.Fatalf("%v, %v", err, l.ids)
		}
		r, err := obj.Get(context.Background(), l.ids[0])
		if (err == nil) != tc.kept {
			t.Errorf("%v: file kept %v, want %v", tc.err, err == nil, tc.kept)
		}
		if err == nil {
			r.Close()
		}
	}
}
