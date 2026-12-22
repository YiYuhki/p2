package outbound

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/yiyuhki/p2/internal/config"
	"github.com/yiyuhki/p2/internal/dlp"
	"github.com/yiyuhki/p2/internal/gateway"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/smtpclient"
	"github.com/yiyuhki/p2/internal/storage"
	"github.com/yiyuhki/p2/internal/store"
)

// ---- fake next hop MTA ----

type sink struct {
	// refuse makes RCPT refuse nouser@ (550) and busy@ (451), switched on
	// after submission so only the release relay sees it.
	refuse atomic.Bool
	mu     sync.Mutex
	msgs   []string
	rcpt   [][]string
	from   []string
}

type sinkSession struct {
	s  *sink
	to []string
}

func (k *sink) NewSession(*smtp.Conn) (smtp.Session, error) { return &sinkSession{s: k}, nil }
func (x *sinkSession) Reset()                               { x.to = nil }
func (x *sinkSession) Logout() error                        { return nil }
func (x *sinkSession) Mail(from string, _ *smtp.MailOptions) error {
	x.s.mu.Lock()
	defer x.s.mu.Unlock()
	x.s.from = append(x.s.from, from)
	return nil
}
func (x *sinkSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if x.s.refuse.Load() && strings.HasPrefix(to, "nouser@") {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "no such user"}
	}
	if x.s.refuse.Load() && strings.HasPrefix(to, "busy@") {
		return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "try later"}
	}
	x.to = append(x.to, to)
	return nil
}
func (x *sinkSession) Data(r io.Reader) error {
	b, _ := io.ReadAll(r)
	x.s.mu.Lock()
	x.s.msgs = append(x.s.msgs, string(b))
	x.s.rcpt = append(x.s.rcpt, x.to)
	x.s.mu.Unlock()
	return nil
}
func (k *sink) count() int { k.mu.Lock(); defer k.mu.Unlock(); return len(k.msgs) }

func listen(t *testing.T, be smtp.Backend) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(be)
	srv.Domain = "localhost"
	srv.AllowInsecureAuth = true
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String()
}

// ---- fake notifier ----

type mailbox struct {
	mu   sync.Mutex
	mail []struct {
		to   []string
		body string
	}
}

func (m *mailbox) Send(_ context.Context, _ string, to []string, msg []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// decode the base64 body for assertions
	parts := strings.SplitN(string(msg), "\r\n\r\n", 2)
	body, _ := base64.StdEncoding.DecodeString(strings.ReplaceAll(parts[1], "\r\n", ""))
	m.mail = append(m.mail, struct {
		to   []string
		body string
	}{to, parts[0] + "\n" + string(body)})
	return nil
}

func (m *mailbox) waitFor(t *testing.T, to, contains string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		for _, x := range m.mail {
			if strings.Contains(strings.Join(x.to, ","), to) && strings.Contains(x.body, contains) {
				m.mu.Unlock()
				return x.body
			}
		}
		m.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no notice to %s containing %q", to, contains)
	return ""
}

// ---- harness ----

type env struct {
	addr  string
	next  *sink
	box   *mailbox
	store *store.Memory
	svc   *Service
}

func setup(t *testing.T, mutate func(*Options)) *env {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	next := &sink{}
	nextAddr := listen(t, next)
	st := store.NewMemory()
	obj, _ := storage.NewFS(t.TempDir())
	sc, err := dlp.NewScanner(dlp.Options{ScanAttachments: true})
	if err != nil {
		t.Fatal(err)
	}
	box := &mailbox{}
	opts := Options{
		Actions: config.DLPActions{High: config.ActionHold, Medium: config.ActionNotify,
			Low: config.ActionAllow, Uninspectable: config.ActionNotify},
		NotifySender: true, Admins: []string{"sec@example.com"}, NotifyFrom: "dlp@example.com",
		HoldTTL: time.Hour, PublicBaseURL: "https://sec.example.com", OwnDomains: []string{"example.com"},
		NextHop: smtpclient.Options{Addr: nextAddr, Timeout: 5 * time.Second},
	}
	if mutate != nil {
		mutate(&opts)
	}
	svc := New(sc, st, obj, box, opts, log)
	be := gateway.NewBackend(svc, gateway.BackendOptions{
		Name: "outbound", SenderDomains: []string{"example.com"},
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Upstream:       opts.NextHop,
	}, log)
	return &env{addr: listen(t, be), next: next, box: box, store: st, svc: svc}
}

func (e *env) send(from string, to []string, msg string) error {
	c, err := smtp.Dial(e.addr)
	if err != nil {
		return err
	}
	defer c.Close()
	return c.SendMail(from, to, strings.NewReader(strings.ReplaceAll(msg, "\n", "\r\n")))
}

func mail(subject, body string) string {
	return "From: kim@example.com\nTo: partner@ext.org\nSubject: " + subject +
		"\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\n" + body + "\n"
}

func withAttachment(name string, data []byte) string {
	return "From: kim@example.com\nTo: partner@ext.org\nSubject: files\nMIME-Version: 1.0\n" +
		"Content-Type: multipart/mixed; boundary=X\n\n--X\nContent-Type: text/plain\n\nsee attached\n" +
		"--X\nContent-Type: application/octet-stream; name=" + name + "\nContent-Disposition: attachment; filename=" + name +
		"\nContent-Transfer-Encoding: base64\n\n" + base64.StdEncoding.EncodeToString(data) + "\n--X--\n"
}

func TestCleanMailRelayedUntouched(t *testing.T) {
	e := setup(t, nil)
	msg := mail("hello", "회의 자료 공유드립니다.")
	if err := e.send("kim@example.com", []string{"partner@ext.org"}, msg); err != nil {
		t.Fatal(err)
	}
	if e.next.count() != 1 || !strings.Contains(e.next.msgs[0], "회의 자료") {
		t.Fatal("clean mail not relayed")
	}
	if strings.Contains(e.next.msgs[0], "X-SecMail") {
		t.Fatal("outbound mail must not carry internal DLP headers")
	}
}

func TestMediumFindingNotifiesAndDelivers(t *testing.T) {
	e := setup(t, nil)
	// JWT is medium severity -> notify.
	msg := mail("token", "토큰 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
	if err := e.send("kim@example.com", []string{"partner@ext.org"}, msg); err != nil {
		t.Fatal(err)
	}
	if e.next.count() != 1 {
		t.Fatal("notify action must still deliver")
	}
	body := e.box.waitFor(t, "kim@example.com", "정상적으로 발송")
	if !strings.Contains(body, "JWT") || !strings.Contains(body, "외부로 전달되었습니다. 즉시 폐기") {
		t.Fatalf("sender notice: %s", body)
	}
	e.box.waitFor(t, "sec@example.com", "JWT")
}

func TestHighFindingHeldThenReleased(t *testing.T) {
	e := setup(t, nil)
	msg := mail("고객 정보", "고객 주민번호 900101-1234567 입니다.")
	if err := e.send("kim@example.com", []string{"partner@ext.org"}, msg); err != nil {
		t.Fatalf("held mail should be accepted (250): %v", err)
	}
	if e.next.count() != 0 {
		t.Fatal("held mail was relayed")
	}
	holds, _ := e.store.ListHolds(context.Background(), model.HoldHeld, 10, store.Page{})
	if len(holds) != 1 {
		t.Fatalf("holds: %d", len(holds))
	}
	admin := e.box.waitFor(t, "sec@example.com", "https://sec.example.com/dlp/")
	if strings.Contains(admin, "1234567") {
		t.Fatal("notice leaked unmasked value")
	}
	e.box.waitFor(t, "kim@example.com", "보류")

	if err := e.svc.Release(context.Background(), holds[0].ID, "sec@example.com"); err != nil {
		t.Fatal(err)
	}
	if e.next.count() != 1 || e.next.rcpt[0][0] != "partner@ext.org" || !strings.Contains(e.next.msgs[0], "Subject:") {
		t.Fatalf("released mail not delivered: %+v", e.next.rcpt)
	}
	if err := e.svc.Release(context.Background(), holds[0].ID, "x"); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("double release: %v", err)
	}
	e.box.waitFor(t, "kim@example.com", "승인하여 메일이 발송")
	evs, _ := e.store.ListDLPEvents(context.Background(), store.EventFilter{}, 10, store.Page{})
	if len(evs) != 1 || evs[0].Action != "hold" || evs[0].HoldID != holds[0].ID {
		t.Fatalf("audit event: %+v", evs)
	}
}

func TestReleaseFailureReopensHold(t *testing.T) {
	e := setup(t, nil)
	e.send("kim@example.com", []string{"partner@ext.org"}, mail("x", "AKIAIOSFODNN7EXAMPLE"))
	holds, _ := e.store.ListHolds(context.Background(), model.HoldHeld, 10, store.Page{})
	e.svc.relay = func(context.Context, string, []string, []byte) ([]smtpclient.RcptFailure, error) {
		return nil, errors.New("next hop down")
	}
	if err := e.svc.Release(context.Background(), holds[0].ID, "sec"); err == nil {
		t.Fatal("expected relay error")
	}
	h, _ := e.store.GetHold(context.Background(), holds[0].ID)
	if h.Status != model.HoldHeld {
		t.Fatalf("hold should be reopened, got %s", h.Status)
	}
}

// fakeNextHop speaks just enough SMTP to take one message; after the
// terminating "." it either replies with final (when non-empty) or drops the
// connection without a reply.
func fakeNextHop(t *testing.T, final string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tp := textproto.NewConn(c)
				tp.PrintfLine("220 fake")
				inData := false
				for {
					line, err := tp.ReadLine()
					if err != nil {
						return
					}
					if inData {
						if line == "." {
							if final != "" {
								tp.PrintfLine("%s", final)
								continue
							}
							return // drop: result unknown to the client
						}
						continue
					}
					switch cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0]); cmd {
					case "EHLO", "HELO":
						tp.PrintfLine("250 fake")
					case "DATA":
						inData = true
						tp.PrintfLine("354 go ahead")
					case "QUIT":
						tp.PrintfLine("221 bye")
						return
					default:
						tp.PrintfLine("250 ok")
					}
				}
			}(c)
		}
	}()
	return l.Addr().String()
}

// Review round 2: a transport error after DATA while waiting for the final
// reply used to reopen the hold, so a second release could deliver the
// message twice. It now stays RELEASED, flagged, with the copy kept.
func TestReleaseResultUnknownKeepsReleased(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	e.send("kim@example.com", []string{"partner@ext.org"}, mail("x", "AKIAIOSFODNN7EXAMPLE"))
	holds, _ := e.store.ListHolds(ctx, model.HoldHeld, 10, store.Page{})
	if len(holds) != 1 {
		t.Fatalf("holds %d", len(holds))
	}
	hop := smtpclient.Options{Addr: fakeNextHop(t, ""), Timeout: 5 * time.Second}
	e.svc.relay = func(ctx context.Context, from string, to []string, msg []byte) ([]smtpclient.RcptFailure, error) {
		return smtpclient.SendPartialContext(ctx, hop, from, to, msg)
	}
	err := e.svc.Release(ctx, holds[0].ID, "sec")
	if err == nil || !smtpclient.IsResultUnknown(err) || !strings.Contains(err.Error(), RelayUnknown) {
		t.Fatalf("want a result-unknown error, got %v", err)
	}
	h, _ := e.store.GetHold(ctx, holds[0].ID)
	if h.Status != model.HoldReleased || h.Reason != RelayUnknown {
		t.Fatalf("hold must stay RELEASED and be flagged, got %s %q", h.Status, h.Reason)
	}
	if r, err := e.svc.storage.Get(ctx, h.StorageKey); err != nil {
		t.Fatalf("stored copy must be kept: %v", err)
	} else {
		r.Close()
	}
	if err := e.svc.Release(ctx, holds[0].ID, "sec"); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("second release must be refused: %v", err)
	}

	// A definite rejection after DATA still reopens the hold.
	e.send("kim@example.com", []string{"partner@ext.org"}, mail("y", "AKIAIOSFODNN7EXAMPLE"))
	holds, _ = e.store.ListHolds(ctx, model.HoldHeld, 10, store.Page{})
	if len(holds) != 1 {
		t.Fatalf("holds %d", len(holds))
	}
	hop.Addr = fakeNextHop(t, "554 rejected")
	err = e.svc.Release(ctx, holds[0].ID, "sec")
	if err == nil || smtpclient.IsResultUnknown(err) {
		t.Fatalf("want a definite error, got %v", err)
	}
	if h, _ := e.store.GetHold(ctx, holds[0].ID); h.Status != model.HoldHeld {
		t.Fatalf("rejected relay must reopen the hold, got %s", h.Status)
	}
}

func TestReleaseAfterExpiryRefused(t *testing.T) {
	// A review window that is over by the time anyone approves; the janitor
	// has not run yet.
	e := setup(t, func(o *Options) { o.HoldTTL = time.Millisecond })
	ctx := context.Background()
	e.send("kim@example.com", []string{"partner@ext.org"}, mail("x", "AKIAIOSFODNN7EXAMPLE"))
	holds, _ := e.store.ListHolds(ctx, model.HoldHeld, 10, store.Page{})
	if len(holds) != 1 {
		t.Fatalf("holds %d", len(holds))
	}
	time.Sleep(5 * time.Millisecond)
	if err := e.svc.Release(ctx, holds[0].ID, "sec"); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("release of an expired hold: %v", err)
	}
	if e.next.count() != 0 {
		t.Fatal("expired hold was sent")
	}
	if h, _ := e.store.GetHold(ctx, holds[0].ID); h.Status != model.HoldExpired {
		t.Fatalf("want EXPIRED, got %s", h.Status)
	}
}

func TestRejectAndExpiry(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	e.send("kim@example.com", []string{"partner@ext.org"}, mail("a", "-----BEGIN RSA PRIVATE KEY-----"))
	e.send("kim@example.com", []string{"partner@ext.org"}, mail("b", "카드 4111-1111-1111-1111"))
	holds, _ := e.store.ListHolds(ctx, model.HoldHeld, 10, store.Page{})
	if len(holds) != 2 {
		t.Fatalf("holds %d", len(holds))
	}
	if err := e.svc.Reject(ctx, holds[0].ID, "sec@example.com", "마스킹 후 재발송"); err != nil {
		t.Fatal(err)
	}
	e.box.waitFor(t, "kim@example.com", "마스킹 후 재발송")

	e.svc.setClock(func() time.Time { return time.Now().Add(2 * time.Hour) })
	e.svc.SweepOnce(ctx)
	h, _ := e.store.GetHold(ctx, holds[1].ID)
	if h.Status != model.HoldExpired {
		t.Fatalf("want EXPIRED, got %s", h.Status)
	}
	e.box.waitFor(t, "kim@example.com", "검토 기한 내에 승인되지 않아")
	if e.next.count() != 0 {
		t.Fatal("rejected/expired mail was sent")
	}
}

// Out-of-office replies, read receipts and NDRs have the null sender: they
// are scanned, held, decided and relayed like any mail, and no notice goes to
// an empty address.
func TestNullSenderHold(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	if err := e.send("", []string{"partner@ext.org"}, mail("부재중", "회신은 다음 주에 드리겠습니다.")); err != nil || e.next.count() != 1 {
		t.Fatalf("clean null sender mail: %v, relayed %d", err, e.next.count())
	}
	for _, s := range []string{"a", "b", "c"} {
		if err := e.send("", []string{"partner@ext.org"}, mail(s, "주민번호 900101-1234567")); err != nil {
			t.Fatal(err)
		}
		e.box.waitFor(t, "sec@example.com", "제목: "+s)
	}
	if e.next.count() != 1 {
		t.Fatal("held mail was relayed")
	}
	if b := e.box.waitFor(t, "sec@example.com", "/dlp/"); !strings.Contains(b, "발신: <>") {
		t.Errorf("admin notice does not show the null sender: %s", b)
	}
	holds, _ := e.store.ListHolds(ctx, model.HoldHeld, 10, store.Page{})
	if len(holds) != 3 {
		t.Fatalf("holds %d", len(holds))
	}
	if err := e.svc.Release(ctx, holds[0].ID, "sec@example.com"); err != nil {
		t.Fatal(err)
	}
	if n := len(e.next.from); e.next.count() != 2 || e.next.from[n-1] != "" {
		t.Fatalf("released with sender %q", e.next.from)
	}
	if err := e.svc.Reject(ctx, holds[1].ID, "sec@example.com", "x"); err != nil {
		t.Fatal(err)
	}
	e.svc.setClock(func() time.Time { return time.Now().Add(2 * time.Hour) })
	e.svc.SweepOnce(ctx)
	for i, want := range []model.HoldStatus{model.HoldReleased, model.HoldRejected, model.HoldExpired} {
		if h, _ := e.store.GetHold(ctx, holds[i].ID); h.Status != want {
			t.Errorf("hold %d: %s, want %s", i, h.Status, want)
		}
	}
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	e.svc.pending.Wait(wctx)
	e.box.mu.Lock()
	defer e.box.mu.Unlock()
	for _, m := range e.box.mail {
		if len(m.to) != 1 || m.to[0] != "sec@example.com" {
			t.Errorf("notice to %q", m.to)
		}
	}
	if len(e.box.mail) != 3 {
		t.Errorf("%d notices, want 3", len(e.box.mail))
	}
}

func TestBlockPolicy(t *testing.T) {
	e := setup(t, func(o *Options) { o.Actions.High = config.ActionBlock })
	err := e.send("kim@example.com", []string{"partner@ext.org"}, mail("keys", "ghp_"+strings.Repeat("a1B", 12)))
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 550 || !strings.Contains(se.Message, "github_token") {
		t.Fatalf("want 550 DLP block, got %v", err)
	}
	e.box.waitFor(t, "kim@example.com", "차단")
}

func TestAttachmentsAndUninspectable(t *testing.T) {
	e := setup(t, nil)
	// CSV with bulk phone numbers (medium) -> notify.
	var rows []string
	for i := 0; i < 8; i++ {
		rows = append(rows, "고객,010-5555-"+strings.Repeat(string(rune('0'+i)), 4))
	}
	if err := e.send("kim@example.com", []string{"partner@ext.org"}, withAttachment("list.csv", []byte(strings.Join(rows, "\n")))); err != nil {
		t.Fatal(err)
	}
	e.box.waitFor(t, "kim@example.com", "첨부 list.csv")

	// Encrypted zip entry -> encrypted (falls back to uninspectable=notify).
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.CreateHeader(&zip.FileHeader{Name: "a.xlsx", Flags: 1})
	w.Write([]byte("x"))
	zw.Close()
	if err := e.send("kim@example.com", []string{"partner@ext.org"}, withAttachment("secret.zip", buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	e.box.waitFor(t, "kim@example.com", "암호가 걸린 첨부파일")
	if e.next.count() != 2 {
		t.Fatalf("notify-level mail must be delivered, got %d", e.next.count())
	}
}

func TestExemptions(t *testing.T) {
	e := setup(t, func(o *Options) {
		o.ExemptRecipientDomains = []string{"payroll-partner.com"}
		o.ExemptSenders = []string{"hr-bot@example.com"}
	})
	if err := e.send("kim@example.com", []string{"a@payroll-partner.com"}, mail("급여", "900101-1234567")); err != nil {
		t.Fatal(err)
	}
	botMail := strings.Replace(mail("급여", "900101-1234567"), "From: kim@example.com", "From: HR Bot <hr-bot@example.com>", 1)
	if err := e.send("hr-bot@example.com", []string{"x@ext.org"}, botMail); err != nil {
		t.Fatal(err)
	}
	if e.next.count() != 2 {
		t.Fatalf("exempt mail should be delivered: %d", e.next.count())
	}
	evs, _ := e.store.ListDLPEvents(context.Background(), store.EventFilter{}, 10, store.Page{})
	if len(evs) != 1 || evs[0].Action != "allow" {
		t.Fatalf("exempt recipient should be logged as allow: %+v", evs)
	}
	// Mixed recipients: one non-exempt recipient -> policy applies.
	e.send("kim@example.com", []string{"a@payroll-partner.com", "b@ext.org"}, mail("급여", "900101-1234567"))
	if e.next.count() != 2 {
		t.Fatal("mixed recipients must not be exempt")
	}
}

func TestRelayProtection(t *testing.T) {
	e := setup(t, nil)
	err := e.send("someone@other.org", []string{"x@ext.org"}, mail("x", "hi"))
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 550 {
		t.Fatalf("foreign sender must be refused: %v", err)
	}

	// A client outside allowed_clients cannot relay at all.
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	be := gateway.NewBackend(e.svc, gateway.BackendOptions{Name: "outbound",
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("10.9.9.9/32")}}, log)
	addr := listen(t, be)
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Hello("x"); err == nil {
		t.Fatal("unauthorised client accepted")
	}
}

func TestInternalMailSkippedUnlessConfigured(t *testing.T) {
	e := setup(t, nil)
	if err := e.send("kim@example.com", []string{"lee@example.com"}, mail("사내", "900101-1234567")); err != nil {
		t.Fatal(err)
	}
	if e.next.count() != 1 {
		t.Fatal("internal mail should pass without DLP")
	}
	e2 := setup(t, func(o *Options) { o.ScanInternal = true })
	e2.send("kim@example.com", []string{"lee@example.com"}, mail("사내", "900101-1234567"))
	if e2.next.count() != 0 {
		t.Fatal("scan_internal should apply the policy to internal mail")
	}
}

func TestEncryptedAttachmentPolicy(t *testing.T) {
	if _, err := exec.LookPath("7z"); err != nil {
		t.Skip("7z not installed")
	}
	dlp.SetArchiveTools("", 2)
	enc, err := os.ReadFile("../dlp/testdata/rrn-enc.7z")
	if err != nil {
		t.Fatal(err)
	}
	// Default (encrypted -> hold via setup's action set below).
	e := setup(t, func(o *Options) { o.Actions.Encrypted = config.ActionHold })
	if err := e.send("kim@example.com", []string{"partner@ext.org"}, withAttachment("secret.7z", enc)); err != nil {
		t.Fatalf("held mail should be accepted: %v", err)
	}
	if e.next.count() != 0 {
		t.Fatal("encrypted attachment must be held, not relayed")
	}
	holds, _ := e.store.ListHolds(context.Background(), model.HoldHeld, 10, store.Page{})
	if len(holds) != 1 {
		t.Fatalf("expected one hold, got %d", len(holds))
	}
	e.box.waitFor(t, "kim@example.com", "암호가 걸린 첨부파일")

	// Block policy: sender is refused at SMTP time.
	e2 := setup(t, func(o *Options) { o.Actions.Encrypted = config.ActionBlock })
	err = e2.send("kim@example.com", []string{"partner@ext.org"}, withAttachment("secret.7z", enc))
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 550 || !strings.Contains(se.Message, "encrypted") {
		t.Fatalf("want 550 with encrypted, got %v", err)
	}
}

func TestDryRunRelaysButRecords(t *testing.T) {
	e := setup(t, func(o *Options) { o.DryRun = true })
	// RRN is high severity -> would be held, but dry-run relays it.
	msg := mail("고객 정보", "고객 주민번호 900101-1234567 입니다.")
	if err := e.send("kim@example.com", []string{"partner@ext.org"}, msg); err != nil {
		t.Fatalf("dry-run mail should be accepted: %v", err)
	}
	if e.next.count() != 1 {
		t.Fatalf("dry-run should relay the mail, relayed=%d", e.next.count())
	}
	holds, _ := e.store.ListHolds(context.Background(), model.HoldHeld, 10, store.Page{})
	if len(holds) != 0 {
		t.Fatalf("dry-run must not create holds, got %d", len(holds))
	}
	evs, _ := e.store.ListDLPEvents(context.Background(), store.EventFilter{}, 10, store.Page{})
	if len(evs) != 1 || evs[0].Action != "hold" {
		t.Fatalf("dry-run should still record the intended action: %+v", evs)
	}
}

func TestReloadPolicyExemptsSender(t *testing.T) {
	e := setup(t, nil)
	acts := config.DLPActions{High: config.ActionHold, Medium: config.ActionNotify,
		Low: config.ActionAllow, Uninspectable: config.ActionNotify}
	// Reload adds kim to the exempt senders (keeping the same actions).
	e.svc.ReloadPolicy(Options{Actions: acts, ExemptSenders: []string{"kim@example.com"}})
	// The message From is kim@example.com too, so the exemption applies.
	if err := e.send("kim@example.com", []string{"partner@ext.org"}, mail("x", "주민번호 900101-1234567")); err != nil {
		t.Fatal(err)
	}
	if e.next.count() != 1 {
		t.Fatalf("exempt sender should be relayed after reload, relayed=%d", e.next.count())
	}
	if holds, _ := e.store.ListHolds(context.Background(), model.HoldHeld, 10, store.Page{}); len(holds) != 0 {
		t.Fatalf("exempt sender must not be held, holds=%d", len(holds))
	}
	if _, es, _, _, _ := e.svc.Policy(); len(es) != 1 || es[0] != "kim@example.com" {
		t.Fatalf("Policy() should reflect reload: %v", es)
	}
}

// Regression: ExemptSenders matched only the envelope MAIL FROM, which any
// internal user can set; the From header must name the exempt sender too.
func TestExemptSenderRequiresMatchingFromHeader(t *testing.T) {
	e := setup(t, func(o *Options) { o.ExemptSenders = []string{"hr-bot@example.com"} })
	// Envelope says hr-bot, header says kim: DLP applies (high -> hold).
	e.send("hr-bot@example.com", []string{"x@ext.org"}, mail("급여", "주민번호 900101-1234567"))
	if e.next.count() != 0 {
		t.Fatal("spoofed exempt envelope must not bypass DLP")
	}
	// Second From address that is not the bot: not exempt either.
	two := strings.Replace(mail("급여", "주민번호 900101-1234567"), "From: kim@example.com", "From: hr-bot@example.com, kim@example.com", 1)
	e.send("hr-bot@example.com", []string{"x@ext.org"}, two)
	if e.next.count() != 0 {
		t.Fatal("mixed From must not be exempt")
	}
}

// Regression (H1): a scan cut short by the ambiguous-header budget (or a
// cancelled context) gets at least the high-severity action, not merely the
// uninspectable one, so exhausting the budget with decoys does not pay.
func TestEscalatedReportGetsStrictAction(t *testing.T) {
	e := setup(t, nil) // high=hold, uninspectable=notify
	rep := &dlp.Report{Uninspectable: []string{"모호한 MIME 헤더 해석 한도 초과"}, Escalated: true}
	if got := e.svc.Decide(rep); got != config.ActionHold {
		t.Fatalf("escalated report: want hold (actions.high), got %s", got)
	}
	if got := e.svc.Decide(&dlp.Report{Uninspectable: rep.Uninspectable}); got != config.ActionNotify {
		t.Fatalf("plain uninspectable: want notify, got %s", got)
	}
	e = setup(t, func(o *Options) { o.Actions.Uninspectable = config.ActionBlock })
	if got := e.svc.Decide(rep); got != config.ActionBlock {
		t.Fatalf("escalated report: want block (stricter uninspectable), got %s", got)
	}
}

// ctxStorage fails like a real backend once the request context has ended.
type ctxStorage struct{ storage.Storage }

func (c ctxStorage) Put(ctx context.Context, key string, r io.Reader, n int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Storage.Put(ctx, key, r, n)
}

// slowOCR blocks until the scan context ends.
type slowOCR struct{}

func (slowOCR) Recognize(ctx context.Context, _ []byte) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

// Regression (L1): a scan that ran into the session deadline escalated to
// hold, but the hold was then stored with the same expired context, so it
// failed with 451 and the client's retry did the same again. The scan now
// ends before the session deadline and the decision is applied on a fresh
// context.
func TestHoldAppliedAfterScanTimeout(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	obj, _ := storage.NewFS(t.TempDir())
	st := store.NewMemory()
	opts := Options{Actions: config.DLPActions{High: config.ActionHold, Medium: config.ActionNotify,
		Low: config.ActionAllow, Uninspectable: config.ActionHold}, HoldTTL: time.Hour,
		PublicBaseURL: "https://sec.example.com", OwnDomains: []string{"example.com"}}
	newSvc := func(sc *dlp.Scanner) *Service {
		return New(sc, st, ctxStorage{obj}, &mailbox{}, opts, log)
	}
	envl := gateway.Envelope{MailFrom: "kim@example.com", RcptTo: []string{"partner@ext.org"}}
	held := func() int {
		hs, _ := st.ListHolds(context.Background(), model.HoldHeld, 100, store.Page{})
		return len(hs)
	}

	// The session context is already over: the scan stops at once
	// (escalated) and the hold is still created.
	sc, err := dlp.NewScanner(dlp.Options{ScanAttachments: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	msg := strings.ReplaceAll(mail("hi", "hello"), "\n", "\r\n")
	if _, err := newSvc(sc).Process(ctx, envl, []byte(msg)); !errors.Is(err, gateway.ErrHeld) {
		t.Fatalf("expired session: want held, got %v", err)
	}
	if held() != 1 {
		t.Fatal("hold not stored")
	}

	// A scan that would outlast the session deadline (OCR blocking) is cut
	// short before it, leaving time to store the hold.
	sc, err = dlp.NewScanner(dlp.Options{ScanAttachments: true,
		OCR: dlp.OCROptions{Engine: slowOCR{}, TotalTimeout: time.Hour, Timeout: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = newSvc(sc).Process(ctx, envl, []byte(strings.ReplaceAll(withAttachment("scan.png", testPNG(t)), "\n", "\r\n")))
	if !errors.Is(err, gateway.ErrHeld) {
		t.Fatalf("scan timeout: want held, got %v", err)
	}
	if took := time.Since(start); took >= 400*time.Millisecond {
		t.Fatalf("scan was not cut short before the session deadline: %v", took)
	}
	if held() != 2 {
		t.Fatal("hold not stored after scan timeout")
	}
}

func testPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, 400, 200))
	for i := range img.Pix {
		img.Pix[i] = byte(i * 7)
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// A release where the next hop permanently refuses one recipient delivers to
// the others and finishes the hold (RELEASED with the failure recorded and
// told to the sender) instead of reopening it to fail on every release.
func TestReleasePartialRecipientFailure(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	if err := e.send("kim@example.com", []string{"partner@ext.org", "nouser@ext.org"}, mail("x", "AKIAIOSFODNN7EXAMPLE")); err != nil {
		t.Fatal(err)
	}
	holds, _ := e.store.ListHolds(ctx, model.HoldHeld, 10, store.Page{})
	if len(holds) != 1 {
		t.Fatalf("holds %d", len(holds))
	}
	e.next.refuse.Store(true)
	if err := e.svc.Release(ctx, holds[0].ID, "sec"); err != nil {
		t.Fatalf("partial release: %v", err)
	}
	if e.next.count() != 1 || len(e.next.rcpt[0]) != 1 || e.next.rcpt[0][0] != "partner@ext.org" {
		t.Fatalf("accepted recipient not delivered: %+v", e.next.rcpt)
	}
	h, _ := e.store.GetHold(ctx, holds[0].ID)
	if h.Status != model.HoldReleased || !strings.HasPrefix(h.Reason, ReleasedWithFailures) ||
		!strings.Contains(h.Reason, "nouser@ext.org") || strings.Contains(h.Reason, "partner@") {
		t.Fatalf("hold: %s %q", h.Status, h.Reason)
	}
	if r, err := e.svc.storage.Get(ctx, h.StorageKey); err == nil {
		r.Close()
		t.Fatal("stored copy must be deleted after delivery")
	}
	e.box.waitFor(t, "kim@example.com", "일부 수신자에게는 전달되지 않았습니다")
	e.box.waitFor(t, "kim@example.com", "nouser@ext.org")
	if err := e.svc.Release(ctx, holds[0].ID, "sec"); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("second release: %v", err)
	}
}

// All recipients refused, or a temporary refusal: nothing is delivered and
// the hold is reopened for a later retry.
func TestReleaseAllRefusedOrTemporaryReopens(t *testing.T) {
	for _, rcpt := range [][]string{{"nouser@ext.org"}, {"partner@ext.org", "busy@ext.org", "nouser@ext.org"}} {
		e := setup(t, nil)
		ctx := context.Background()
		if err := e.send("kim@example.com", rcpt, mail("x", "AKIAIOSFODNN7EXAMPLE")); err != nil {
			t.Fatal(err)
		}
		holds, _ := e.store.ListHolds(ctx, model.HoldHeld, 10, store.Page{})
		e.next.refuse.Store(true)
		if err := e.svc.Release(ctx, holds[0].ID, "sec"); err == nil {
			t.Fatalf("%v: want an error", rcpt)
		}
		if h, _ := e.store.GetHold(ctx, holds[0].ID); h.Status != model.HoldHeld || e.next.count() != 0 {
			t.Fatalf("%v: hold %s, delivered %d", rcpt, h.Status, e.next.count())
		}
	}
}

// An exempt envelope sender with a header block over mimeproc's limits is
// not exempt (the From fields are not read; a later From could differ).
func TestHeaderFromMatchesOversizedHeader(t *testing.T) {
	ok := "From: hr-bot@example.com\r\n" + strings.Repeat("A: b\r\n", 10) + "\r\nbody\r\n"
	big := "From: hr-bot@example.com\r\n" + strings.Repeat("A: b\r\n", 1<<20) + "\r\nbody\r\n"
	if !headerFromMatches([]byte(ok), "hr-bot@example.com") {
		t.Fatal("control must match")
	}
	if headerFromMatches([]byte(big), "hr-bot@example.com") {
		t.Fatal("oversized header block must not match")
	}
}

// cancelOnGet simulates the approving client disconnecting right after the
// release was claimed: the request context is canceled when the stored copy
// is fetched, and the fetch (like an S3 GET) honours the context it is given.
type cancelOnGet struct {
	storage.Storage
	cancel context.CancelFunc
}

func (c cancelOnGet) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	c.cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.Storage.Get(ctx, key)
}

// Regression (M2): Release ran the load, relay and reopen on the request
// context, so a disconnect after the claim left the hold RELEASED and unsent
// forever. The work after the claim is detached from the caller.
func TestReleaseSurvivesCanceledRequest(t *testing.T) {
	e := setup(t, nil)
	e.send("kim@example.com", []string{"partner@ext.org"}, mail("x", "AKIAIOSFODNN7EXAMPLE"))
	holds, _ := e.store.ListHolds(context.Background(), model.HoldHeld, 10, store.Page{})
	if len(holds) != 1 {
		t.Fatalf("holds %d", len(holds))
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.svc.storage = cancelOnGet{Storage: e.svc.storage, cancel: cancel}
	before := e.next.count()
	if err := e.svc.Release(ctx, holds[0].ID, "sec"); err != nil {
		t.Fatalf("release: %v", err)
	}
	if e.next.count() != before+1 {
		t.Fatal("released mail was not relayed after the request was canceled")
	}
	h, _ := e.store.GetHold(context.Background(), holds[0].ID)
	if h.Status != model.HoldReleased || h.Reason != "" {
		t.Fatalf("hold = %s %q, want RELEASED with no in-flight marker", h.Status, h.Reason)
	}
}

// A relay failure after a canceled request still reopens the hold.
func TestReleaseFailureAfterCancelReopens(t *testing.T) {
	e := setup(t, nil)
	e.send("kim@example.com", []string{"partner@ext.org"}, mail("x", "AKIAIOSFODNN7EXAMPLE"))
	holds, _ := e.store.ListHolds(context.Background(), model.HoldHeld, 10, store.Page{})
	ctx, cancel := context.WithCancel(context.Background())
	e.svc.relay = func(context.Context, string, []string, []byte) ([]smtpclient.RcptFailure, error) {
		cancel()
		return nil, errors.New("next hop down")
	}
	if err := e.svc.Release(ctx, holds[0].ID, "sec"); err == nil {
		t.Fatal("expected relay error")
	}
	if h, _ := e.store.GetHold(context.Background(), holds[0].ID); h.Status != model.HoldHeld {
		t.Fatalf("hold must be reopened, got %s %q", h.Status, h.Reason)
	}
}

// A release abandoned mid-flight (process crash) is recovered by the
// janitor: before the hand-off to the next hop it is reopened, after it it is
// flagged as result unknown, and fresh in-flight releases are left alone.
func TestJanitorRecoversAbandonedReleases(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		e.send("kim@example.com", []string{"partner@ext.org"}, mail("x"+strconv.Itoa(i), "AKIAIOSFODNN7EXAMPLE"))
	}
	holds, _ := e.store.ListHolds(ctx, model.HoldHeld, 10, store.Page{})
	if len(holds) != 3 {
		t.Fatalf("holds %d", len(holds))
	}
	now := time.Now().UTC()
	claim := func(h *model.Hold, reason string, at time.Time) {
		if err := e.store.DecideHold(ctx, h.ID, model.HoldReleased, "sec", reason, at); err != nil {
			t.Fatal(err)
		}
	}
	claim(holds[0], model.HoldRelayPending, now.Add(-time.Hour))
	claim(holds[1], model.HoldRelaying, now.Add(-time.Hour))
	claim(holds[2], model.HoldRelayPending, now) // still in flight
	e.svc.SweepOnce(ctx)
	if h, _ := e.store.GetHold(ctx, holds[0].ID); h.Status != model.HoldHeld {
		t.Fatalf("abandoned pending release must be reopened, got %s %q", h.Status, h.Reason)
	}
	if h, _ := e.store.GetHold(ctx, holds[1].ID); h.Status != model.HoldReleased || h.Reason != RelayUnknown {
		t.Fatalf("abandoned relaying release must be flagged, got %s %q", h.Status, h.Reason)
	}
	if h, _ := e.store.GetHold(ctx, holds[2].ID); h.Status != model.HoldReleased || h.Reason != model.HoldRelayPending {
		t.Fatalf("fresh release must be left alone, got %s %q", h.Status, h.Reason)
	}
	// The reopened hold can be released (and is delivered) again.
	before := e.next.count()
	if err := e.svc.Release(ctx, holds[0].ID, "sec"); err != nil || e.next.count() != before+1 {
		t.Fatalf("re-release: %v", err)
	}
}

// ctxStore fails hold updates on a done context, as the Postgres store does.
type ctxStore struct{ store.Store }

func (s ctxStore) SetHoldReason(ctx context.Context, id, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Store.SetHoldReason(ctx, id, reason)
}

func (s ctxStore) ReopenHold(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Store.ReopenHold(ctx, id)
}

// Regression (L2): the relay ignored the release context and could outlast
// it, after which recording the outcome (reopen, result unknown) failed on
// the expired context. The relay now gets its own deadline and the outcome
// is recorded on a fresh context.
func TestReleaseRelayTimeoutStillRecordsOutcome(t *testing.T) {
	e := setup(t, nil)
	ctx := context.Background()
	e.svc.store = ctxStore{e.svc.store}
	old := relayTimeout
	relayTimeout = 100 * time.Millisecond
	t.Cleanup(func() { relayTimeout = old })
	for _, unknown := range []bool{false, true} {
		e.send("kim@example.com", []string{"partner@ext.org"}, mail("x", "AKIAIOSFODNN7EXAMPLE"))
		holds, _ := e.store.ListHolds(ctx, model.HoldHeld, 10, store.Page{})
		if len(holds) != 1 {
			t.Fatalf("holds %d", len(holds))
		}
		e.svc.relay = func(rctx context.Context, _ string, _ []string, _ []byte) ([]smtpclient.RcptFailure, error) {
			if _, ok := rctx.Deadline(); !ok {
				t.Error("relay context has no deadline")
			}
			<-rctx.Done() // a next hop that never answers
			if unknown {
				return nil, &smtpclient.ResultUnknownError{Err: rctx.Err()}
			}
			return nil, rctx.Err()
		}
		if err := e.svc.Release(ctx, holds[0].ID, "sec"); err == nil {
			t.Fatal("expected a relay error")
		}
		h, _ := e.store.GetHold(ctx, holds[0].ID)
		if unknown {
			if h.Status != model.HoldReleased || h.Reason != RelayUnknown {
				t.Fatalf("result unknown not recorded: %s %q", h.Status, h.Reason)
			}
			continue
		}
		if h.Status != model.HoldHeld {
			t.Fatalf("timed-out relay must reopen the hold, got %s %q", h.Status, h.Reason)
		}
		if err := e.store.DecideHold(ctx, h.ID, model.HoldRejected, "sec", "test", time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
}

// The janitor must never treat a live release as abandoned.
func TestStaleReleaseThresholdExceedsReleaseDuration(t *testing.T) {
	if max := releasePrepTimeout + relayTimeout + recordTimeout; staleReleaseAfter <= max {
		t.Fatalf("staleReleaseAfter %v <= longest release %v", staleReleaseAfter, max)
	}
}

// strictBox refuses the whole message if any recipient is not a plain
// mailbox, as smtpclient.Send does.
type strictBox struct{ *mailbox }

func (b strictBox) Send(ctx context.Context, from string, to []string, msg []byte) error {
	for _, r := range to {
		if !smtpclient.ValidMailbox(r) {
			return smtpclient.ErrInvalidRecipient
		}
	}
	return b.mailbox.Send(ctx, from, to, msg)
}

// Regression (L3): an admin list with one address that is not a plain
// mailbox dropped the DLP notice for every admin.
func TestNoticeSkipsInvalidRecipients(t *testing.T) {
	e := setup(t, func(o *Options) { o.Admins = []string{"sec@example.com", "a%b@example.com", "ops@example.com"} })
	e.svc.notifier = strictBox{e.box}
	e.send("kim@example.com", []string{"partner@ext.org"}, mail("x", "AKIAIOSFODNN7EXAMPLE"))
	e.box.waitFor(t, "sec@example.com,ops@example.com", "https://sec.example.com/dlp/")
	e.box.mu.Lock()
	defer e.box.mu.Unlock()
	for _, m := range e.box.mail {
		if strings.Contains(strings.Join(m.to, ","), "a%b") || strings.Contains(m.body, "a%b") {
			t.Fatalf("invalid recipient kept: %v", m.to)
		}
	}
}

// HIGH regression (see gateway.TestInspectedBytesAreRelayedBytes): outbound
// mail is scanned, held and released as the same CRLF bytes, so nothing hides
// from the scan behind a bare CR or LF, and the next hop gets what was held.
func TestBareLineEndingsScannedAndReleased(t *testing.T) {
	e := setup(t, func(o *Options) { o.ExemptSenders = []string{"bot@example.com"} })
	submit := func(from, raw string) {
		t.Helper()
		c, err := textproto.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, _, err := c.ReadResponse(220); err != nil {
			t.Fatal(err)
		}
		for _, x := range []struct {
			cmd  string
			code int
		}{{"EHLO c", 250}, {"MAIL FROM:<" + from + ">", 250}, {"RCPT TO:<partner@ext.org>", 250},
			{"BDAT " + strconv.Itoa(len(raw)) + " LAST\r\n" + strings.TrimSuffix(raw, "\r\n"), 250}} {
			if err := c.PrintfLine("%s", x.cmd); err != nil {
				t.Fatal(err)
			}
			if _, msg, err := c.ReadResponse(x.code); err != nil {
				t.Fatalf("%.20q: %v %s", x.cmd, err, msg)
			}
		}
	}
	held := func(name string) *model.Hold {
		t.Helper()
		if n := e.next.count(); n != 0 {
			t.Fatalf("%s: relayed: %q", name, e.next.msgs[n-1])
		}
		hs, _ := e.store.ListHolds(context.Background(), model.HoldHeld, 10, store.Page{})
		if len(hs) != 1 {
			t.Fatalf("%s: %d holds", name, len(hs))
		}
		return hs[0]
	}
	// An attachment (base64) behind bare line endings in a text part.
	enc := base64.StdEncoding.EncodeToString([]byte("주민번호 900101-1234567"))
	submit("kim@example.com", "From: kim@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"+
		"--B\r\nContent-Type: text/plain\r\n\r\nhi\r--B\rContent-Type: text/plain; name=a.txt\rContent-Transfer-Encoding: base64\r\r"+enc+
		"\n--B--\r\n")
	h := held("attachment")
	stored, err := e.svc.load(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ReplaceAll(string(stored), "\r\n", ""), "\r") {
		t.Errorf("held with bare line endings: %q", stored)
	}
	if err := e.svc.Release(context.Background(), h.ID, "sec@example.com"); err != nil {
		t.Fatal(err)
	}
	if e.next.count() != 1 || e.next.msgs[0] != string(stored) {
		t.Fatalf("released message differs from the held one:\n%q\n%q", e.next.msgs, stored)
	}
	e.next.mu.Lock()
	e.next.msgs = nil
	e.next.mu.Unlock()
	// A second From behind a bare CR does not count as the exempt sender's
	// own, nor does one behind a NUL.
	submit("bot@example.com", "X: a\rFrom: ceo@example.com\r\nFrom: bot@example.com\r\n\r\n900101-1234567\r\n")
	if err := e.svc.Reject(context.Background(), held("bare CR From").ID, "sec", ""); err != nil {
		t.Fatal(err)
	}
	submit("bot@example.com", "From: bot@example.com\r\nX: a\x00\r\n\r\n900101-1234567\r\n")
	held("NUL")
}

// lostAnswer records holds but reports err, as when the connection to the
// database breaks before its answer comes.
type lostAnswer struct {
	*store.Memory
	err error
}

func (l lostAnswer) CreateHold(ctx context.Context, h *model.Hold) error {
	if errors.Is(l.err, store.ErrUnknown) {
		l.Memory.CreateHold(ctx, h)
	}
	return l.err
}

// A hold that may be in the database keeps its message; one that is not
// leaves nothing behind.
func TestHoldOfUnknownOutcomeKeepsMessage(t *testing.T) {
	ctx := context.Background()
	sc, err := dlp.NewScanner(dlp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []error{fmt.Errorf("%w: timeout", store.ErrUnknown), errors.New("refused")} {
		dir := t.TempDir()
		obj, _ := storage.NewFS(dir)
		st := lostAnswer{store.NewMemory(), want}
		s := New(sc, st, obj, &mailbox{}, Options{HoldTTL: time.Hour}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if _, _, err := s.createHold(ctx, gateway.Envelope{MailFrom: "a@x"}, "s", []byte("raw"), nil); !errors.Is(err, want) {
			t.Fatalf("error %v, want %v", err, want)
		}
		files := 0
		filepath.WalkDir(dir, func(_ string, d fs.DirEntry, _ error) error {
			if d != nil && !d.IsDir() {
				files++
			}
			return nil
		})
		hs, _ := st.ListHolds(ctx, "", 10, store.Page{})
		if files != len(hs) {
			t.Errorf("%v: %d stored messages for %d holds", want, files, len(hs))
		}
	}
}
