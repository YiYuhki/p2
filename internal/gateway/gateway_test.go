package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-smtp"

	"github.com/yiyuhki/p2/internal/arc"
	"github.com/yiyuhki/p2/internal/dkimutil"
	"github.com/yiyuhki/p2/internal/dmarc"
	"github.com/yiyuhki/p2/internal/mimeproc"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/queue"
	"github.com/yiyuhki/p2/internal/service"
	"github.com/yiyuhki/p2/internal/spfutil"
	"github.com/yiyuhki/p2/internal/storage"
	"github.com/yiyuhki/p2/internal/store"
)

// ---- fake upstream MTA ----

type delivered struct {
	from string
	to   []string
	data []byte
}

type upstream struct {
	mu   sync.Mutex
	msgs []delivered
}

type upSession struct {
	u    *upstream
	from string
	to   []string
}

func (u *upstream) NewSession(*smtp.Conn) (smtp.Session, error) { return &upSession{u: u}, nil }
func (s *upSession) Reset()                                     { s.from, s.to = "", nil }
func (s *upSession) Logout() error                              { return nil }
func (s *upSession) Mail(f string, _ *smtp.MailOptions) error   { s.from = f; return nil }
func (s *upSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if strings.HasPrefix(to, "nouser@") {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "No such user"}
	}
	s.to = append(s.to, to)
	return nil
}
func (s *upSession) Data(r io.Reader) error {
	b, _ := io.ReadAll(r)
	s.u.mu.Lock()
	s.u.msgs = append(s.u.msgs, delivered{s.from, s.to, b})
	s.u.mu.Unlock()
	return nil
}

func (u *upstream) last(t *testing.T) delivered {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.msgs) == 0 {
		t.Fatal("upstream received nothing")
	}
	return u.msgs[len(u.msgs)-1]
}

func serve(t *testing.T, be smtp.Backend) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(be)
	srv.Domain = "localhost"
	srv.AllowInsecureAuth = true
	srv.MaxMessageBytes = 10 << 20
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String()
}

// ---- harness ----

type harness struct {
	addr  string
	up    *upstream
	store *store.Memory
	queue *queue.Memory
	pub   *rsa.PublicKey
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	log := slog.New(slog.NewTextHandler(testWriter{t}, nil))
	up := &upstream{}
	upAddr := serve(t, up)

	st := store.NewMemory()
	obj, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	q := queue.NewMemory()
	svc := service.New(st, obj, q, service.Options{
		PublicBaseURL: "https://sec-mail.example.com", LinkTTL: 14 * 24 * time.Hour,
		AnalysisTimeout: time.Minute, MaxAttempts: 3,
	}, log)

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	proc := NewProcessor(svc, ProcessorOptions{
		Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: 14 * 24 * time.Hour,
		Rewrite: mimeproc.Options{KeepInlineImages: true}, StripOrigDKIM: true,
		Signer: dkimutil.NewSigner("example.com", "sel", key),
	}, log)
	be := NewBackend(proc, BackendOptions{
		RecipientDomains: []string{"example.com"},
		Upstream:         UpstreamOptions{Addr: upAddr, Timeout: 5 * time.Second},
	}, log)
	return &harness{addr: serve(t, be), up: up, store: st, queue: q, pub: &key.PublicKey}
}

func (h *harness) send(from string, to []string, msg string) error {
	c, err := smtp.Dial(h.addr)
	if err != nil {
		return err
	}
	defer c.Close()
	return c.SendMail(from, to, strings.NewReader(strings.ReplaceAll(msg, "\n", "\r\n")))
}

const mailWithAttachment = `From: sender@ext.org
To: user@example.com
Subject: invoice
Message-ID: <abc@ext.org>
X-SecMail-Processed: spoofed
DKIM-Signature: v=1; a=rsa-sha256; d=ext.org; s=s; h=from; bh=x; b=y
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="B"

--B
Content-Type: text/plain; charset=utf-8

Please see the invoice.
--B
Content-Type: application/pdf; name="invoice.pdf"
Content-Disposition: attachment; filename="invoice.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQKJcfsj6IK
--B--
`

func TestEndToEndAttachmentRewritten(t *testing.T) {
	h := newHarness(t)
	if err := h.send("sender@ext.org", []string{"user@example.com"}, mailWithAttachment); err != nil {
		t.Fatalf("send: %v", err)
	}
	got := h.up.last(t)
	out := string(got.data)

	if got.from != "sender@ext.org" || len(got.to) != 1 || got.to[0] != "user@example.com" {
		t.Fatalf("envelope not preserved: %+v", got)
	}
	if strings.Contains(out, "JVBERi0xLjQKJcfsj6IK") {
		t.Fatal("attachment content leaked to upstream")
	}
	if !strings.Contains(out, "https://sec-mail.example.com/d/") {
		t.Fatal("download link missing")
	}
	if strings.Contains(out, "spoofed") {
		t.Fatal("sender-supplied X-SecMail header must be stripped")
	}
	parsed, err := mimeproc.Parse(got.data)
	if err != nil {
		t.Fatal(err)
	}
	if v := parsed.Header.Get("X-SecMail-Processed"); !strings.HasPrefix(v, "test-gw; attachments=1; id=") {
		t.Fatalf("processed header wrong: %q", v)
	}
	if !strings.Contains(parsed.Header.Get("X-SecMail-Original-DKIM-Signature"), "d=ext.org") {
		t.Fatal("original DKIM signature should be preserved under a new name")
	}
	// No DMARC evaluation in this harness, so the rewritten mail is not
	// re-signed with the gateway key (see TestInboundDKIMSigningGate).
	if n := len(parsed.Header.Values("DKIM-Signature")); n != 0 {
		t.Fatalf("unauthenticated mail must not get the gateway DKIM signature, got %d", n)
	}

	jobs := h.queue.Snapshot()
	if len(jobs) != 1 || jobs[0].Filename != "invoice.pdf" {
		t.Fatalf("expected 1 analysis job, got %+v", jobs)
	}
	a, err := h.store.GetAttachment(context.Background(), jobs[0].AttachmentID)
	if err != nil || a.Status != model.StatusPending || a.Size != 15 {
		t.Fatalf("attachment record: %+v %v", a, err)
	}
}

func TestRelayDenied(t *testing.T) {
	h := newHarness(t)
	err := h.send("a@ext.org", []string{"victim@elsewhere.com"}, "Subject: x\n\nhi\n")
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 550 {
		t.Fatalf("want 550 relay denied, got %v", err)
	}
}

func TestUpstreamRecipientRejectionIsForwarded(t *testing.T) {
	h := newHarness(t)
	err := h.send("a@ext.org", []string{"nouser@example.com"}, "Subject: x\n\nhi\n")
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 550 || !strings.Contains(se.Message, "No such user") {
		t.Fatalf("want upstream 550 forwarded, got %v", err)
	}
}

func TestPlainMailPassesUnchangedBody(t *testing.T) {
	h := newHarness(t)
	msg := "From: a@ext.org\nTo: u@example.com\nSubject: hi\n\nJust text.\n"
	if err := h.send("a@ext.org", []string{"u@example.com"}, msg); err != nil {
		t.Fatal(err)
	}
	out := string(h.up.last(t).data)
	if !strings.Contains(out, "Just text.") || !strings.Contains(out, "attachments=0") ||
		strings.Contains(out, "Original-Dkim") {
		t.Fatalf("unexpected output:\n%s", out)
	}
	if len(h.queue.Snapshot()) != 0 {
		t.Fatal("no jobs expected")
	}
}

func TestUnparsableMessageQuarantinedWhole(t *testing.T) {
	h := newHarness(t)
	// multipart without a closing/opening boundary that matches.
	msg := "From: a@ext.org\nTo: u@example.com\nSubject: broken\nContent-Type: multipart/mixed; boundary=\"NOPE\"\n\nno parts here\n"
	if err := h.send("a@ext.org", []string{"u@example.com"}, msg); err != nil {
		t.Fatal(err)
	}
	out := string(h.up.last(t).data)
	if !strings.Contains(out, "Subject: broken") || !strings.Contains(out, "/d/") {
		t.Fatalf("fallback message wrong:\n%s", out)
	}
	jobs := h.queue.Snapshot()
	if len(jobs) != 1 || jobs[0].Filename != "original-message.eml" {
		t.Fatalf("want whole message quarantined, got %+v", jobs)
	}
}

func TestBannerHTMLEscapesFilename(t *testing.T) {
	b := buildBanner([]service.Link{{Filename: `<script>x</script>.pdf`, Size: 2048, URL: "https://s/d/t"}},
		time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), "")
	if strings.Contains(b.HTML, "<script>") {
		t.Fatal("filename not escaped in HTML banner")
	}
	if !strings.Contains(b.Text, "2.0 KB") {
		t.Fatalf("size missing: %s", b.Text)
	}
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

// stubQ satisfies Quarantiner; it is never called for attachment-free mail.
type stubQ struct{}

func (stubQ) Quarantine(context.Context, *model.Message, []*mimeproc.Extracted) ([]service.Link, error) {
	return nil, nil
}

func TestSpoofedAuthResultsStripped(t *testing.T) {
	proc := NewProcessor(stubQ{}, ProcessorOptions{
		Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
		VerifyDKIM: true,
		LookupTXT:  func(string) ([]string, error) { return nil, errors.New("no key") },
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	raw := "From: sender@ext.org\r\n" +
		"To: user@example.com\r\n" +
		"Subject: hi\r\n" +
		// Forged: claims OUR authserv-id -> must be removed.
		"Authentication-Results: gw.example.com; dkim=pass header.d=trusted-bank.com\r\n" +
		// Forged with a version token before the id -> still ours.
		"Authentication-Results: gw.example.com 1; spf=pass smtp.mailfrom=trusted-bank.com\r\n" +
		// Legitimate upstream result from a different authserv-id -> must survive.
		"Authentication-Results: relay.internal.example.com; dkim=pass header.d=ext.org\r\n" +
		"\r\n" +
		"hello\r\n"

	out, err := proc.Process(context.Background(), Envelope{
		MailFrom: "sender@ext.org", RcptTo: []string{"user@example.com"}, RemoteAddr: "203.0.113.9:2500",
	}, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := mimeproc.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	var ours, legit int
	for _, v := range parsed.Header.Values("Authentication-Results") {
		if strings.Contains(v, "trusted-bank.com") {
			t.Fatalf("forged Authentication-Results survived: %q", v)
		}
		switch authResultsID(v) {
		case "gw.example.com":
			ours++ // the gateway's own freshly-computed result
		case "relay.internal.example.com":
			legit++
		}
	}
	if legit != 1 {
		t.Fatalf("legitimate upstream Authentication-Results should be preserved (got %d)", legit)
	}
	// We verify DKIM, so exactly one fresh gateway result (dkim=none here) is added.
	if ours != 1 {
		t.Fatalf("want exactly one gateway-authored Authentication-Results, got %d", ours)
	}
}

func TestAuthResultsID(t *testing.T) {
	cases := map[string]string{
		"gw.example.com; dkim=pass":       "gw.example.com",
		"  GW.Example.com ; x":            "gw.example.com",
		"gw.example.com 1; spf=pass":      "gw.example.com",
		"other.host; dkim=fail":           "other.host",
		"gw.example.com":                  "gw.example.com",
		"(c) gw.example.com; dkim=pass":   "gw.example.com",
		"\"gw.example.com\"; dkim=pass":   "gw.example.com",
		"gw.example.com(c); dkim=pass":    "gw.example.com",
		"(a (nested)) GW.example.com ; x": "gw.example.com",
	}
	for in, want := range cases {
		if got := authResultsID(in); got != want {
			t.Errorf("authResultsID(%q) = %q, want %q", in, got, want)
		}
	}
}

// spfResolver implements spfutil.Resolver for the processor SPF test.
type spfResolver struct{ txt map[string][]string }

func (r spfResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := r.txt[strings.TrimSuffix(name, ".")]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "nx", Name: name, IsNotFound: true}
}
func (spfResolver) LookupMX(context.Context, string) ([]*net.MX, error)        { return nil, nil }
func (spfResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) { return nil, nil }
func (spfResolver) LookupAddr(context.Context, string) ([]string, error)       { return nil, nil }

func TestSPFResultInAuthResults(t *testing.T) {
	res := spfResolver{txt: map[string][]string{"ext.org": {"v=spf1 ip4:203.0.113.0/24 -all"}}}
	proc := NewProcessor(stubQ{}, ProcessorOptions{
		Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
		VerifyDKIM: true, VerifySPF: true,
		LookupTXT: func(string) ([]string, error) { return nil, errors.New("no key") },
		SPF:       spfutil.New(res, 0),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	raw := "From: sender@ext.org\r\nTo: user@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
	out, err := proc.Process(context.Background(), Envelope{
		MailFrom: "sender@ext.org", RcptTo: []string{"user@example.com"}, RemoteAddr: "203.0.113.9:2500", Helo: "mail.ext.org",
	}, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := mimeproc.Parse(out)
	ar := parsed.Header.Get("Authentication-Results")
	if !strings.Contains(ar, "spf=pass smtp.mailfrom=ext.org") {
		t.Fatalf("SPF result missing: %q", ar)
	}
	if !strings.Contains(ar, "dkim=") {
		t.Fatalf("DKIM result missing: %q", ar)
	}
}

func TestRecordAuthMetricsParsing(t *testing.T) {
	// Should not panic and should ignore unknown methods / malformed tokens.
	recordAuthMetrics("spf=pass smtp.mailfrom=ex.org; dkim=fail header.d=ex.org")
	recordAuthMetrics("dkim=none")
	recordAuthMetrics("")
	recordAuthMetrics("garbage; iprev=pass; spf=")
	// The metric is a global counter; we only assert the parser is robust here.
}

func TestDMARCResultInAuthResults(t *testing.T) {
	res := spfResolver{txt: map[string][]string{
		"ext.org":        {"v=spf1 ip4:203.0.113.0/24 -all"},
		"_dmarc.ext.org": {"v=DMARC1; p=reject"},
	}}
	proc := NewProcessor(stubQ{}, ProcessorOptions{
		Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
		VerifySPF: true, VerifyDMARC: true,
		SPF:   spfutil.New(res, 0),
		DMARC: dmarc.New(res, 0),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	raw := "From: Sender <sender@ext.org>\r\nTo: user@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
	out, err := proc.Process(context.Background(), Envelope{
		MailFrom: "sender@ext.org", RcptTo: []string{"user@example.com"}, RemoteAddr: "203.0.113.9:2500", Helo: "mail.ext.org",
	}, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := mimeproc.Parse(out)
	ar := parsed.Header.Get("Authentication-Results")
	if !strings.Contains(ar, "spf=pass") {
		t.Fatalf("spf missing: %q", ar)
	}
	if !strings.Contains(ar, "dmarc=pass header.from=ext.org") {
		t.Fatalf("dmarc result missing/wrong: %q", ar)
	}
}

func TestFromHeaderDomains(t *testing.T) {
	cases := map[string][]string{
		"user@example.com":             {"example.com"},
		"Name <user@example.com>":      {"example.com"},
		"\"Display, Name\" <a@ex.org>": {"ex.org"},
		"a@ex.org, b@ex.org":           {"ex.org"}, // same domain
		"ceo@bank.com, x@attacker.com": {"bank.com", "attacker.com"},
		// Encoded-word display name is not decoded into an address.
		"=?utf-8?q?ceo=40bank.com?= <x@attacker.com>": {"attacker.com"},
		"=?x-unknown?q?abc?= <x@ext.org>":             {"ext.org"},
		"":                                            nil,
		"garbage-no-at":                               nil,
		"broken <<a@one.org> b@two.org":               {"one.org", "two.org"},
	}
	for in, want := range cases {
		if got := fromHeaderDomains([]string{in}); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("fromHeaderDomains(%q) = %q, want %q", in, got, want)
		}
	}
	if got := fromHeaderDomains([]string{"a@one.org", "b@two.org"}); strings.Join(got, ",") != "one.org,two.org" {
		t.Errorf("two From fields: got %q", got)
	}
}

// Regression: a multi-domain From used to yield "" (dmarc=none, never
// enforced), and with two From fields only the first was evaluated. Every
// domain is now evaluated and the worst verdict wins.
func TestDMARCMultiFromWorstVerdict(t *testing.T) {
	res := spfResolver{txt: map[string][]string{
		"ext.org":         {"v=spf1 ip4:203.0.113.0/24 -all"},
		"_dmarc.ext.org":  {"v=DMARC1; p=reject"},
		"_dmarc.bank.com": {"v=DMARC1; p=reject"},
	}}
	proc := NewProcessor(stubQ{}, ProcessorOptions{
		Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
		VerifySPF: true, VerifyDMARC: true, EnforceDMARC: true,
		SPF:   spfutil.New(res, 0),
		DMARC: dmarc.New(res, 0),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	env := Envelope{MailFrom: "sender@ext.org", RcptTo: []string{"user@example.com"}, RemoteAddr: "203.0.113.9:2500", Helo: "mail.ext.org"}
	for name, raw := range map[string]string{
		"one field":  "From: sender@ext.org, ceo@bank.com\r\nTo: user@example.com\r\n\r\nbody\r\n",
		"two fields": "From: sender@ext.org\r\nFrom: ceo@bank.com\r\nTo: user@example.com\r\n\r\nbody\r\n",
		"too many":   "From: a@ext.org, b@a.org, c@b.org, d@c.org, e@d.org, f@e.org\r\n\r\nbody\r\n",
	} {
		_, err := proc.Process(context.Background(), env, []byte(raw))
		var se *smtp.SMTPError
		if !errors.As(err, &se) || se.Code != 550 {
			t.Errorf("%s: unaligned bank.com under p=reject must 550, got %v", name, err)
		}
	}
	// Aligned single domain still passes.
	if _, err := proc.Process(context.Background(), env, []byte("From: sender@ext.org\r\n\r\nbody\r\n")); err != nil {
		t.Fatalf("aligned From must pass: %v", err)
	}
}

func TestDMARCEnforceRejects(t *testing.T) {
	res := spfResolver{txt: map[string][]string{
		"ext.org":        {"v=spf1 ip4:198.51.100.0/24 -all"}, // sender IP not listed → SPF fail
		"_dmarc.ext.org": {"v=DMARC1; p=reject"},
	}}
	proc := NewProcessor(stubQ{}, ProcessorOptions{
		Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
		VerifySPF: true, VerifyDMARC: true, EnforceDMARC: true,
		SPF:   spfutil.New(res, 0),
		DMARC: dmarc.New(res, 0),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	raw := "From: sender@ext.org\r\nTo: user@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
	_, err := proc.Process(context.Background(), Envelope{
		MailFrom: "sender@ext.org", RcptTo: []string{"user@example.com"}, RemoteAddr: "203.0.113.9:2500", Helo: "mail.ext.org",
	}, []byte(raw))
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 550 {
		t.Fatalf("DMARC fail under p=reject should 550, got %v", err)
	}
}

// With enforce_dmarc only a policy that is still reject after pct= sampling
// refuses the message: pct=0 makes every failing message quarantine (relayed),
// pct=100 and an absent pct reject all of them.
func TestDMARCEnforcePct(t *testing.T) {
	for _, tc := range []struct {
		rec    string
		reject bool
	}{
		{"v=DMARC1; p=reject", true},
		{"v=DMARC1; p=reject; pct=100", true},
		{"v=DMARC1; p=reject; pct=0", false},
		{"v=DMARC1; p=quarantine; pct=100", false},
	} {
		res := spfResolver{txt: map[string][]string{
			"ext.org":        {"v=spf1 ip4:198.51.100.0/24 -all"}, // SPF fail
			"_dmarc.ext.org": {tc.rec},
		}}
		proc := NewProcessor(stubQ{}, ProcessorOptions{
			Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
			VerifySPF: true, VerifyDMARC: true, EnforceDMARC: true,
			SPF:   spfutil.New(res, 0),
			DMARC: dmarc.New(res, 0),
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		raw := "From: sender@ext.org\r\nTo: user@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
		for range 20 {
			_, err := proc.Process(context.Background(), Envelope{
				MailFrom: "sender@ext.org", RcptTo: []string{"user@example.com"}, RemoteAddr: "203.0.113.9:2500", Helo: "mail.ext.org",
			}, []byte(raw))
			var se *smtp.SMTPError
			if got := errors.As(err, &se) && se.Code == 550; got != tc.reject {
				t.Fatalf("%q: rejected=%v (err %v), want %v", tc.rec, got, err, tc.reject)
			}
			if !tc.reject && err != nil {
				t.Fatalf("%q: %v", tc.rec, err)
			}
		}
	}
}

func TestDMARCEnforceOffRelays(t *testing.T) {
	res := spfResolver{txt: map[string][]string{
		"ext.org":        {"v=spf1 ip4:198.51.100.0/24 -all"},
		"_dmarc.ext.org": {"v=DMARC1; p=reject"},
	}}
	proc := NewProcessor(stubQ{}, ProcessorOptions{
		Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
		VerifySPF: true, VerifyDMARC: true, EnforceDMARC: false,
		SPF:   spfutil.New(res, 0),
		DMARC: dmarc.New(res, 0),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	raw := "From: sender@ext.org\r\nTo: user@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
	out, err := proc.Process(context.Background(), Envelope{
		MailFrom: "sender@ext.org", RcptTo: []string{"user@example.com"}, RemoteAddr: "203.0.113.9:2500", Helo: "mail.ext.org",
	}, []byte(raw))
	if err != nil {
		t.Fatalf("evaluate-only must not reject: %v", err)
	}
	if parsed, _ := mimeproc.Parse(out); !strings.Contains(parsed.Header.Get("Authentication-Results"), "dmarc=fail") {
		t.Fatal("A-R should record dmarc=fail")
	}
}

// deferAlways / allowAlways implement Greylister for the greylist gate test.
type deferAlways struct{}

func (deferAlways) Allow(_, _, _ string) bool { return false }

type allowAlways struct{}

func (allowAlways) Allow(_, _, _ string) bool { return true }

func greylistHarness(t *testing.T, gl Greylister) string {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	up := &upstream{}
	upAddr := serve(t, up)
	be := NewBackend(passthroughProc{}, BackendOptions{
		RecipientDomains: []string{"example.com"},
		Upstream:         UpstreamOptions{Addr: upAddr, Timeout: 5 * time.Second},
		Greylist:         gl,
	}, log)
	return serve(t, be)
}

// passthroughProc relays unchanged (keeps the greylist test focused on RCPT).
type passthroughProc struct{}

func (passthroughProc) Process(_ context.Context, _ Envelope, raw []byte) ([]byte, error) {
	return raw, nil
}

func TestGreylistDefersFirstAttempt(t *testing.T) {
	addr := greylistHarness(t, deferAlways{})
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Mail("sender@ext.org", nil); err != nil {
		t.Fatalf("MAIL: %v", err)
	}
	err = c.Rcpt("user@example.com", nil)
	if err == nil {
		t.Fatal("greylisted recipient should be deferred")
	}
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 451 {
		t.Fatalf("want 451, got %v", err)
	}
}

func TestGreylistAllowsRelays(t *testing.T) {
	addr := greylistHarness(t, allowAlways{})
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SendMail("sender@ext.org", []string{"user@example.com"},
		strings.NewReader("From: s@ext.org\r\nTo: user@example.com\r\n\r\nhi\r\n")); err != nil {
		t.Fatalf("allowed mail should relay: %v", err)
	}
}

// denyAll / allowAllRL implement RateLimiter for the gate test.
type denyAllRL struct{}

func (denyAllRL) Allow(string) bool { return false }

func TestRateLimitTempfailsMail(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	up := &upstream{}
	upAddr := serve(t, up)
	be := NewBackend(passthroughProc{}, BackendOptions{
		RecipientDomains: []string{"example.com"},
		Upstream:         UpstreamOptions{Addr: upAddr, Timeout: 5 * time.Second},
		RateLimit:        denyAllRL{},
	}, log)
	addr := serve(t, be)
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = c.Mail("sender@ext.org", nil)
	if err == nil {
		t.Fatal("rate-limited MAIL should be tempfailed")
	}
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 451 {
		t.Fatalf("want 451, got %v", err)
	}
}

func TestProcessorArcSeals(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	proc := NewProcessor(stubQ{}, ProcessorOptions{
		Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
		ArcSealer: arc.New("gw.example.com", "arc1", "gw.example.com", key),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	raw := "From: sender@ext.org\r\nTo: user@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
	out, err := proc.Process(context.Background(), Envelope{
		MailFrom: "sender@ext.org", RcptTo: []string{"user@example.com"}, RemoteAddr: "203.0.113.9:2500",
	}, []byte(raw))
	if err != nil {
		t.Fatalf("process: %v", err)
	}
	s := string(out)
	for _, h := range []string{"ARC-Seal:", "ARC-Message-Signature:", "ARC-Authentication-Results:"} {
		if !strings.Contains(s, h) {
			t.Fatalf("output missing %s:\n%s", h, s)
		}
	}
}

// greyOnly defers exactly one recipient.
type greyOnly struct{ rcpt string }

func (g greyOnly) Allow(_, _, to string) bool { return to != g.rcpt }

// Regression: the greylist ran before the upstream RCPT, so nonexistent users
// got 451 (retry) instead of the backend's 550, and greylist state was built
// for them. Now the upstream decides first; a greylisted recipient the
// upstream already accepted must still not receive the message.
func TestGreylistAfterUpstreamRcpt(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	up := &upstream{}
	upAddr := serve(t, up)
	be := NewBackend(passthroughProc{}, BackendOptions{
		RecipientDomains: []string{"example.com"},
		Upstream:         UpstreamOptions{Addr: upAddr, Timeout: 5 * time.Second},
		Greylist:         greyOnly{rcpt: "grey@example.com"},
	}, log)
	c, err := smtp.Dial(serve(t, be))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Mail("sender@ext.org", nil); err != nil {
		t.Fatal(err)
	}
	var se *smtp.SMTPError
	if err := c.Rcpt("nouser@example.com", nil); !errors.As(err, &se) || se.Code != 550 {
		t.Fatalf("nonexistent user: want upstream 550, got %v", err)
	}
	if err := c.Rcpt("grey@example.com", nil); !errors.As(err, &se) || se.Code != 451 {
		t.Fatalf("greylisted: want 451, got %v", err)
	}
	if err := c.Rcpt("ok@example.com", nil); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, "Subject: x\r\n\r\nhi\r\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got := up.last(t)
	if strings.Join(got.to, ",") != "ok@example.com" {
		t.Fatalf("upstream recipients = %v, want only ok@example.com", got.to)
	}
}

// blockProc holds every message until released.
type blockProc struct {
	started chan struct{}
	release chan struct{}
}

func (b blockProc) Process(_ context.Context, _ Envelope, raw []byte) ([]byte, error) {
	b.started <- struct{}{}
	<-b.release
	return raw, nil
}

// Regression: DATA processing had no concurrency bound; one client could run
// any number of parses/quarantines at once.
func TestDataProcessingPerIPCap(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	up := &upstream{}
	upAddr := serve(t, up)
	bp := blockProc{started: make(chan struct{}, 4), release: make(chan struct{})}
	be := NewBackend(bp, BackendOptions{
		RecipientDomains:       []string{"example.com"},
		Upstream:               UpstreamOptions{Addr: upAddr, Timeout: 5 * time.Second},
		MaxConcurrentDataPerIP: 1,
	}, log)
	addr := serve(t, be)
	send := func() error {
		c, err := smtp.Dial(addr)
		if err != nil {
			return err
		}
		defer c.Close()
		return c.SendMail("s@ext.org", []string{"u@example.com"}, strings.NewReader("Subject: x\r\n\r\nhi\r\n"))
	}
	first := make(chan error, 1)
	go func() { first <- send() }()
	<-bp.started // first message is being processed
	err := send()
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 451 {
		t.Fatalf("second concurrent DATA from the same client: want 451, got %v", err)
	}
	close(bp.release)
	if err := <-first; err != nil {
		t.Fatalf("first message: %v", err)
	}
	if err := send(); err != nil { // slot freed again
		t.Fatalf("after release: %v", err)
	}
}

// One sender could take every slot for outgoing mail with a few messages that
// take long to scan.
func TestDataProcessingPerSenderCap(t *testing.T) {
	defer func(d time.Duration) { dataSlotWait = d }(dataSlotWait)
	dataSlotWait = 200 * time.Millisecond
	up := &upstream{}
	bp := blockProc{started: make(chan struct{}, 8), release: make(chan struct{})}
	be := NewBackend(bp, BackendOptions{
		RecipientDomains:           []string{"example.com"},
		Upstream:                   UpstreamOptions{Addr: serve(t, up), Timeout: 5 * time.Second},
		MaxConcurrentData:          4,
		MaxConcurrentDataPerSender: 2,
	}, slog.New(slog.DiscardHandler))
	addr := serve(t, be)
	send := func(from string) error {
		c, err := smtp.Dial(addr)
		if err != nil {
			return err
		}
		defer c.Close()
		return c.SendMail(from, []string{"u@example.com"}, strings.NewReader("Subject: x\r\n\r\nhi\r\n"))
	}
	done := make(chan error, 8)
	for _, from := range []string{"evil@ext.org", "Evil+1@ext.org"} {
		go func() { done <- send(from) }()
		<-bp.started
	}
	// Its third message waits without a slot, then is refused for now.
	var se *smtp.SMTPError
	if err := send("evil@ext.org"); !errors.As(err, &se) || se.Code != 451 {
		t.Fatalf("a third message of one sender: want 451, got %v", err)
	}
	// Others have their turn.
	for _, from := range []string{"a@ext.org", "b@ext.org"} {
		go func() { done <- send(from) }()
		<-bp.started
	}
	close(bp.release)
	for range 4 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if err := send("evil@ext.org"); err != nil {
		t.Fatalf("after that: %v", err)
	}
	be.senderMu.Lock()
	defer be.senderMu.Unlock()
	if len(be.senderData) != 0 {
		t.Errorf("senders kept: %v", be.senderData)
	}
}

// Regression: rate limiting keyed on the full IPv6 address; a /64 owner could
// rotate addresses to escape it.
func TestClientKeyStringIPv6Prefix(t *testing.T) {
	if a, b := clientKeyString("[2001:db8:1:2::1]:25"), clientKeyString("[2001:db8:1:2:ffff::9]:2525"); a != b {
		t.Fatalf("same /64 must share a key: %q vs %q", a, b)
	}
	if clientKeyString("192.0.2.1:25") != "192.0.2.1" {
		t.Fatal("IPv4 keyed by address")
	}
}

type capQ struct{ got *[]*mimeproc.Extracted }

func (q capQ) Quarantine(_ context.Context, _ *model.Message, ex []*mimeproc.Extracted) ([]service.Link, error) {
	*q.got = append(*q.got, ex...)
	return nil, nil
}

// Regression: duplicate top-level Content-* fields were first-wins; a client
// honouring the last one would show an attachment that was never extracted.
// The whole message is now quarantined.
func TestConflictingTopLevelHeadersQuarantineWhole(t *testing.T) {
	var got []*mimeproc.Extracted
	proc := NewProcessor(capQ{&got}, ProcessorOptions{Hostname: "gw.example.com", GatewayID: "gw", LinkTTL: time.Hour},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	raw := "From: a@ext.org\r\nTo: u@example.com\r\nContent-Type: text/plain\r\n" +
		"Content-Type: application/x-msdownload; name=evil.exe\r\nContent-Transfer-Encoding: base64\r\n\r\nTVqQAAMAAAAEAAAA\r\n"
	out, err := proc.Process(context.Background(), Envelope{MailFrom: "a@ext.org", RcptTo: []string{"u@example.com"}, RemoteAddr: "192.0.2.1:25"}, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "TVqQAAMAAAAEAAAA") {
		t.Fatal("ambiguous body relayed")
	}
	if len(got) != 1 || got[0].Filename != "original-message.eml" {
		t.Fatalf("whole message must be quarantined, got %d", len(got))
	}
}

// ---- Postfix-like upstream: nested MAIL is refused, MAIL can be rejected ----

type pfUpstream struct {
	mu    sync.Mutex
	msgs  []delivered
	cmds  []string
	nests int
}

type pfSession struct {
	u    *pfUpstream
	inTx bool
	from string
	to   []string
}

func (u *pfUpstream) NewSession(*smtp.Conn) (smtp.Session, error) { return &pfSession{u: u}, nil }

func (u *pfUpstream) log(c string) {
	u.mu.Lock()
	u.cmds = append(u.cmds, c)
	u.mu.Unlock()
}

func (s *pfSession) Reset()        { s.inTx, s.from, s.to = false, "", nil; s.u.log("RSET") }
func (s *pfSession) Logout() error { return nil }
func (s *pfSession) Mail(f string, _ *smtp.MailOptions) error {
	s.u.log("MAIL " + f)
	if s.inTx {
		s.u.mu.Lock()
		s.u.nests++
		s.u.mu.Unlock()
		return &smtp.SMTPError{Code: 503, EnhancedCode: smtp.EnhancedCode{5, 5, 1}, Message: "Error: nested MAIL command"}
	}
	if strings.HasPrefix(f, "rejected@") {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Sender address rejected"}
	}
	s.inTx, s.from = true, f
	return nil
}
func (s *pfSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.u.log("RCPT " + to)
	if !s.inTx {
		return &smtp.SMTPError{Code: 503, EnhancedCode: smtp.EnhancedCode{5, 5, 1}, Message: "Error: need MAIL command"}
	}
	s.to = append(s.to, to)
	return nil
}
func (s *pfSession) Data(r io.Reader) error {
	b, _ := io.ReadAll(r)
	s.u.mu.Lock()
	s.u.msgs = append(s.u.msgs, delivered{s.from, s.to, b})
	s.u.mu.Unlock()
	return nil
}

// envProc records the envelope the processor saw.
type envProc struct {
	mu  sync.Mutex
	env []Envelope
}

func (p *envProc) Process(_ context.Context, env Envelope, raw []byte) ([]byte, error) {
	p.mu.Lock()
	p.env = append(p.env, env)
	p.mu.Unlock()
	return raw, nil
}

// greyRecorder allows everything and records the sender it was asked about.
type greyRecorder struct {
	mu    sync.Mutex
	froms []string
}

func (g *greyRecorder) Allow(_, from, _ string) bool {
	g.mu.Lock()
	g.froms = append(g.froms, from)
	g.mu.Unlock()
	return true
}

// Regression (M2): a second MAIL reset the session and was forwarded; the
// upstream answered 503 (nested MAIL) and kept the first transaction, while
// the gateway's sender stayed "" so later RCPTs skipped the greylist and the
// processor saw an envelope different from the upstream's.
func TestNestedMailKeepsEnvelopeInSync(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	up := &pfUpstream{}
	proc := &envProc{}
	grey := &greyRecorder{}
	be := NewBackend(proc, BackendOptions{
		RecipientDomains: []string{"example.com"},
		Upstream:         UpstreamOptions{Addr: serve(t, up), Timeout: 5 * time.Second},
		Greylist:         grey,
	}, log)
	c, err := smtp.Dial(serve(t, be))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Mail("first@ext.org", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("one@example.com", nil); err != nil {
		t.Fatal(err)
	}
	var se *smtp.SMTPError
	if err := c.Mail("second@ext.org", nil); !errors.As(err, &se) || se.Code != 503 {
		t.Fatalf("nested MAIL: want 503, got %v", err)
	}
	if err := c.Rcpt("two@example.com", nil); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, "Subject: x\r\n\r\nhi\r\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	up.mu.Lock()
	nests, msgs := up.nests, append([]delivered(nil), up.msgs...)
	up.mu.Unlock()
	if nests != 0 {
		t.Fatalf("nested MAIL reached the upstream")
	}
	if len(msgs) != 1 {
		t.Fatalf("upstream got %d messages", len(msgs))
	}
	got := msgs[0]
	proc.mu.Lock()
	env := proc.env[0]
	proc.mu.Unlock()
	if env.MailFrom != got.from || strings.Join(env.RcptTo, ",") != strings.Join(got.to, ",") {
		t.Fatalf("processor envelope %s %v != upstream %s %v", env.MailFrom, env.RcptTo, got.from, got.to)
	}
	if got.from != "first@ext.org" || strings.Join(got.to, ",") != "one@example.com,two@example.com" {
		t.Fatalf("upstream envelope %s %v", got.from, got.to)
	}
	grey.mu.Lock()
	defer grey.mu.Unlock()
	for _, f := range grey.froms {
		if f != "first@ext.org" {
			t.Fatalf("greylist consulted with sender %q", f)
		}
	}

	// After RSET a new MAIL is accepted.
	if err := c.Reset(); err != nil {
		t.Fatal(err)
	}
	if err := c.Mail("third@ext.org", nil); err != nil {
		t.Fatalf("MAIL after RSET: %v", err)
	}
}

// Regression (M2): when the upstream refused MAIL, the session was left with
// an empty sender and still accepted (and forwarded) RCPTs.
func TestRcptRefusedAfterFailedMail(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	up := &pfUpstream{}
	be := NewBackend(&envProc{}, BackendOptions{
		RecipientDomains: []string{"example.com"},
		Upstream:         UpstreamOptions{Addr: serve(t, up), Timeout: 5 * time.Second},
	}, log)
	c, err := smtp.Dial(serve(t, be))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var se *smtp.SMTPError
	if err := c.Mail("rejected@ext.org", nil); !errors.As(err, &se) || se.Code != 550 {
		t.Fatalf("MAIL: want upstream 550, got %v", err)
	}
	if err := c.Rcpt("one@example.com", nil); !errors.As(err, &se) || se.Code/100 != 5 {
		t.Fatalf("RCPT without accepted MAIL: want 5xx, got %v", err)
	}
	// The session itself must refuse too: go-smtp only tracks whether some
	// MAIL was ever accepted in the transaction, not whether the latest
	// one reached the upstream.
	s := &session{b: be, remote: "192.0.2.1:2525"}
	defer s.Logout()
	if err := s.Mail("ok@ext.org", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Mail("rejected@ext.org", nil); !errors.As(err, &se) || se.Code != 503 {
		t.Fatalf("nested MAIL on session: want 503, got %v", err)
	}
	s.Reset()
	if err := s.Mail("rejected@ext.org", nil); !errors.As(err, &se) || se.Code != 550 {
		t.Fatalf("session MAIL: want 550, got %v", err)
	}
	if err := s.Rcpt("one@example.com", nil); !errors.As(err, &se) || se.Code != 503 {
		t.Fatalf("session RCPT after failed MAIL: want 503, got %v", err)
	}
	if err := s.Data(strings.NewReader("x")); !errors.As(err, &se) || se.Code != 503 {
		t.Fatalf("session DATA after failed MAIL: want 503, got %v", err)
	}
	up.mu.Lock()
	defer up.mu.Unlock()
	for _, cmd := range up.cmds {
		if strings.HasPrefix(cmd, "RCPT") {
			t.Fatalf("RCPT forwarded upstream without a transaction: %v", up.cmds)
		}
	}
}

// verifyGatewayDKIM returns the DKIM verifications of out against pub
// published as sel._domainkey.example.com.
func pubKeyB64(t *testing.T, pub *rsa.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func verifyGatewayDKIM(t *testing.T, out []byte, pub *rsa.PublicKey) []*dkim.Verification {
	t.Helper()
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(out), &dkim.VerifyOptions{
		LookupTXT: func(d string) ([]string, error) {
			if d != "sel._domainkey.example.com" {
				return nil, errors.New("unexpected lookup " + d)
			}
			return []string{"v=DKIM1; k=rsa; p=" + pubKeyB64(t, pub)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return vs
}

type linkQ struct{}

func (linkQ) Quarantine(_ context.Context, _ *model.Message, atts []*mimeproc.Extracted) ([]service.Link, error) {
	out := make([]service.Link, len(atts))
	for i, a := range atts {
		out[i] = service.Link{AttachmentID: "id", Filename: a.Filename, Size: int64(len(a.Data)),
			URL: "https://sec-mail.example.com/d/x", Status: model.StatusPending}
	}
	return out, nil
}

// HIGH (Rust parity): inbound mail used to be DKIM-signed with the gateway's
// own domain key whenever a Signer was set, so a spoofed own-domain From
// (SPF fail, no DKIM, DMARC fail, enforcement off) left with d=example.com
// and passed DMARC downstream. Only rewritten mail whose own DMARC passed
// is re-signed now.
func TestInboundDKIMSigningGate(t *testing.T) {
	res := spfResolver{txt: map[string][]string{
		"ext.org":            {"v=spf1 ip4:203.0.113.0/24 -all"},
		"_dmarc.ext.org":     {"v=DMARC1; p=reject"},
		"example.com":        {"v=spf1 ip4:198.51.100.0/24 -all"},
		"_dmarc.example.com": {"v=DMARC1; p=reject"},
	}}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	proc := NewProcessor(linkQ{}, ProcessorOptions{
		Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
		Rewrite: mimeproc.Options{KeepInlineImages: true}, StripOrigDKIM: true,
		VerifySPF: true, VerifyDMARC: true, EnforceDMARC: false,
		SPF: spfutil.New(res, 0), DMARC: dmarc.New(res, 0),
		Signer: dkimutil.NewSigner("example.com", "sel", key),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	env := Envelope{RcptTo: []string{"user@example.com"}, RemoteAddr: "203.0.113.9:2500", Helo: "mail.ext.org"}
	withAtt := func(from string) string {
		return strings.ReplaceAll(strings.Replace(mailWithAttachment, "From: sender@ext.org", "From: "+from, 1), "\n", "\r\n")
	}
	plain := func(from string) string {
		return "From: " + from + "\r\nTo: user@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
	}
	for _, tc := range []struct {
		name, mailFrom, raw string
		sign                bool
	}{
		// Spoofed own domain: SPF fail (IP not in example.com's SPF), no
		// DKIM, DMARC fail, not enforced — rewritten, but must not be signed.
		{"spoofed own-domain From, rewritten", "ceo@example.com", withAtt("ceo@example.com"), false},
		{"spoofed own-domain From, unmodified", "ceo@example.com", plain("ceo@example.com"), false},
		// Authenticated (SPF pass, aligned → DMARC pass) but unmodified.
		{"authenticated, unmodified", "sender@ext.org", plain("sender@ext.org"), false},
		// Authenticated and rewritten: re-signed, and the signature verifies.
		{"authenticated, rewritten", "sender@ext.org", withAtt("sender@ext.org"), true},
		// Only a begin line defanged, nothing extracted: still rewritten.
		{"authenticated, defanged only", "sender@ext.org", "From: sender@ext.org\r\nTo: user@example.com\r\nSubject: hi\r\n\r\nbegin 0600 Monday.\r\n", true},
		// Rewritten, SPF pass for ext.org but From unaligned → DMARC fail.
		{"unaligned From, rewritten", "sender@ext.org", withAtt("ceo@example.com"), false},
	} {
		env.MailFrom = tc.mailFrom
		out, err := proc.Process(context.Background(), env, []byte(tc.raw))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		parsed, _ := mimeproc.Parse(out)
		n := len(parsed.Header.Values("DKIM-Signature"))
		if !tc.sign {
			if n != 0 {
				t.Errorf("%s: gateway DKIM signature added (%d)", tc.name, n)
			}
			continue
		}
		if n != 1 {
			t.Fatalf("%s: want exactly the gateway signature, got %d", tc.name, n)
		}
		vs := verifyGatewayDKIM(t, out, &key.PublicKey)
		if len(vs) != 1 || vs[0].Err != nil || vs[0].Domain != "example.com" {
			t.Fatalf("%s: gateway DKIM signature invalid: %+v", tc.name, vs)
		}
	}
}

// Parity (Rust MIME parser capped header fields at 1000): a
// "From: ceo@<our domain>" placed after many junk fields was invisible to
// DMARC, and with an SPF-passing first From plus a rewrite the gateway even
// re-signed it with d=<our domain>. Go's parsers drop no field, so every From
// is evaluated wherever it is; a block with more than mimeproc.MaxHeaderFields fields
// is a DMARC permerror that enforcement rejects and that is never re-signed.
func TestDMARCFromAfterManyHeaderFields(t *testing.T) {
	res := spfResolver{txt: map[string][]string{
		"ext.org":            {"v=spf1 ip4:203.0.113.0/24 -all"},
		"_dmarc.ext.org":     {"v=DMARC1; p=reject"},
		"example.com":        {"v=spf1 ip4:198.51.100.0/24 -all"},
		"_dmarc.example.com": {"v=DMARC1; p=reject"},
	}}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	newProc := func(enforce bool) *Processor {
		return NewProcessor(linkQ{}, ProcessorOptions{
			Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
			Rewrite: mimeproc.Options{KeepInlineImages: true}, StripOrigDKIM: true,
			VerifySPF: true, VerifyDMARC: true, EnforceDMARC: enforce,
			SPF: spfutil.New(res, 0), DMARC: dmarc.New(res, 0),
			Signer: dkimutil.NewSigner("example.com", "sel", key),
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	env := Envelope{MailFrom: "sender@ext.org", RcptTo: []string{"user@example.com"},
		RemoteAddr: "203.0.113.9:2500", Helo: "mail.ext.org"}
	// SPF-passing first From, junk fields, then (optionally) a spoofed
	// own-domain From and a forged gateway marker; the attachment makes the
	// gateway rewrite the message.
	build := func(junk int, lateFrom string) []byte {
		var b strings.Builder
		b.WriteString("From: sender@ext.org\n")
		for i := 0; i < junk; i++ {
			fmt.Fprintf(&b, "X-Junk-%d: filler\n", i)
		}
		if lateFrom != "" {
			b.WriteString("From: " + lateFrom + "\n")
		}
		b.WriteString("X-SecMail-Notice: forged\n")
		msg := strings.Replace(mailWithAttachment, "From: sender@ext.org\n", b.String(), 1)
		return []byte(strings.ReplaceAll(msg, "\n", "\r\n"))
	}
	for _, tc := range []struct {
		name     string
		raw      []byte
		wantAR   string
		signable bool // DMARC passes: re-signed when relayed
	}{
		{"aligned, few fields (control)", build(10, ""), "dmarc=pass", true},
		{"late own-domain From after 986 fields (995 in all)", build(985, "ceo@example.com"), "dmarc=fail header.from=example.com", false},
		{"late own-domain From after 1000+ fields", build(1100, "ceo@example.com"), "dmarc=permerror", false},
		{"only aligned From, 1000+ fields", build(1100, ""), "dmarc=permerror", false},
	} {
		// Evaluate-only: relayed, but the verdict is recorded and nothing
		// that did not pass is signed with d=example.com.
		out, err := newProc(false).Process(context.Background(), env, tc.raw)
		if err != nil {
			t.Fatalf("%s: evaluate-only: %v", tc.name, err)
		}
		parsed, err := mimeproc.Parse(out)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if ar := parsed.Header.Get("Authentication-Results"); !strings.Contains(ar, tc.wantAR) {
			t.Errorf("%s: A-R %q, want %q", tc.name, ar, tc.wantAR)
		}
		if v := parsed.Header.Get("X-SecMail-Notice"); v == "forged" {
			t.Errorf("%s: forged gateway header kept", tc.name)
		}
		n := len(parsed.Header.Values("DKIM-Signature"))
		if tc.signable {
			if n != 1 || len(verifyGatewayDKIM(t, out, &key.PublicKey)) != 1 {
				t.Errorf("%s: control must be re-signed (%d)", tc.name, n)
			}
		} else if n != 0 {
			t.Errorf("%s: re-signed with the gateway key (%d signatures)", tc.name, n)
		}

		// Enforcement: everything but the control is refused.
		_, err = newProc(true).Process(context.Background(), env, tc.raw)
		var se *smtp.SMTPError
		rejected := errors.As(err, &se) && se.Code == 550
		if rejected == tc.signable {
			t.Errorf("%s: enforce: rejected=%v (err %v)", tc.name, rejected, err)
		}
	}
	if got, ok := headerFroms(build(1100, "ceo@example.com")); ok || got != nil {
		t.Errorf("oversized header block must not yield a From set: %q %v", got, ok)
	}
	if got, ok := headerFroms(build(985, "ceo@example.com")); !ok || strings.Join(got, ",") != "sender@ext.org,ceo@example.com" {
		t.Errorf("late From not found: %q %v", got, ok)
	}
}

func TestHeaderFromsFieldLimit(t *testing.T) {
	block := func(fields int) []byte {
		var b strings.Builder
		for i := 1; i < fields; i++ {
			fmt.Fprintf(&b, "X-F%d: v\r\n", i)
		}
		b.WriteString("From: late@example.com\r\n\r\nbody\r\n")
		return []byte(b.String())
	}
	if got, ok := headerFroms(block(mimeproc.MaxHeaderFields)); !ok || len(got) != 1 || got[0] != "late@example.com" {
		t.Fatalf("%d fields: %q %v", mimeproc.MaxHeaderFields, got, ok)
	}
	if _, ok := headerFroms(block(mimeproc.MaxHeaderFields + 1)); ok {
		t.Fatalf("%d fields must fail closed", mimeproc.MaxHeaderFields+1)
	}
	if _, ok := headerFroms([]byte(" folded first line\r\nFrom: a@example.com\r\n\r\n")); ok {
		t.Fatal("malformed header block must fail closed")
	}
}

// Rust parity: one From field listing 150k distinct domains took 19.5 s
// there (linear dedupe before the maxFromDomains check). Go deduped with a
// map, but still parsed and collected every domain (~130 ms, 150k map
// entries). Collection now stops at maxFromDomains+1, and a From field that
// large exceeds the header byte limit, so it is a permerror before any parse.
func TestFromDomainsBounded(t *testing.T) {
	var list strings.Builder
	for i := 0; i < 150000; i++ {
		if i > 0 {
			list.WriteString(",\r\n ")
		}
		fmt.Fprintf(&list, "a@d%d.x", i)
	}
	raw := []byte("From: " + list.String() + "\r\nTo: u@example.com\r\n\r\nbody\r\n")
	if froms, ok := headerFroms(raw); ok || froms != nil {
		t.Fatalf("%d-byte From field: ok=%v, want a permerror", len(raw), ok)
	}
	// Parsed and malformed (fallback '@' scan) fields stop at max+1.
	many := strings.Join(strings.Split(list.String(), ",\r\n ")[:200], ", ")
	for name, froms := range map[string][]string{
		"parsed list":         {many},
		"malformed 150k":      {"<<" + list.String()},
		"one domain a field":  strings.Split(many, ", "),
		"same domain, padded": {"a@one.org, b@one.org", many},
	} {
		if got := fromHeaderDomains(froms); len(got) != maxFromDomains+1 {
			t.Errorf("%s: %d domains, want %d", name, len(got), maxFromDomains+1)
		}
	}
	if a := testing.AllocsPerRun(3, func() { fromHeaderDomains([]string{"<<" + list.String()}) }); a > 50 {
		t.Errorf("malformed 150k-domain field: %v allocs, want early stop", a)
	}
	if got := fromHeaderDomains([]string{"a@one.org, b@one.org", "c@two.org"}); strings.Join(got, ",") != "one.org,two.org" {
		t.Errorf("small set: %q", got)
	}
}

// Rust parity: a 50 MB message with no blank line (all "a:b" lines) was 10M
// header fields there (1.4 GB RSS). Go was worse: the gateway parsed the
// block in DKIM, DMARC, the MIME parse and the fallback (13 GB allocated,
// 10 GB RSS, 13 s). A block over mimeproc's limits is now never parsed: DKIM
// and DMARC are permerror (rejected under enforcement, never re-signed), ARC
// fails, and the message is quarantined whole with only a bounded prefix of
// its header kept, forged X-SecMail-* fields stripped. Scaled to 8 MiB for
// -race; the work does not depend on the size beyond the limits.
func TestHeadersOnlyMessageBounded(t *testing.T) {
	res := spfResolver{txt: map[string][]string{
		"ext.org":        {"v=spf1 ip4:203.0.113.0/24 -all"},
		"_dmarc.ext.org": {"v=DMARC1; p=reject"},
	}}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	newProc := func(enforce bool) *Processor {
		return NewProcessor(linkQ{}, ProcessorOptions{
			Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
			VerifyDKIM: true, VerifySPF: true, VerifyDMARC: true, EnforceDMARC: enforce,
			LookupTXT: func(string) ([]string, error) { return nil, errors.New("no key") },
			SPF:       spfutil.New(res, 0), DMARC: dmarc.New(res, 0),
			Signer:    dkimutil.NewSigner("example.com", "sel", key),
			ArcSealer: arc.New("example.com", "arc", "gw.example.com", key),
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	env := Envelope{MailFrom: "sender@ext.org", RcptTo: []string{"user@example.com"},
		RemoteAddr: "203.0.113.9:2500", Helo: "mail.ext.org"}
	head := "From: sender@ext.org\r\nX-SecMail-Notice: forged\r\nX-SecMail-Processed: forged\r\nSubject: hi\r\n"
	for name, raw := range map[string][]byte{
		"8 MiB of a:b, no blank line": append([]byte(head), bytes.Repeat([]byte("a:b\r\n"), 8<<20/5)...),
		"1001 fields, then a body":    []byte(head + strings.Repeat("A: b\r\n", mimeproc.MaxHeaderFields) + "\r\nbody\r\n"),
		"2 MiB field":                 []byte(head + "X-Big: " + strings.Repeat("x", 2<<20) + "\r\n\r\nbody\r\n"),
	} {
		proc := newProc(false)
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		out, err := proc.Process(context.Background(), env, raw)
		runtime.ReadMemStats(&m1)
		if err != nil {
			t.Fatalf("%s: evaluate-only: %v", name, err)
		}
		if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc > 16<<20 {
			t.Errorf("%s: Process allocated %d MiB", name, alloc>>20)
		}
		parsed, err := mimeproc.Parse(out)
		if err != nil {
			t.Fatalf("%s: output does not parse (%d bytes): %v", name, len(out), err)
		}
		ar := parsed.Header.Get("Authentication-Results")
		for _, want := range []string{"dkim=permerror", "dmarc=permerror", "arc=fail"} {
			if !strings.Contains(ar, want) {
				t.Errorf("%s: A-R %q lacks %s", name, ar, want)
			}
		}
		if v := parsed.Header.Values("X-SecMail-Notice"); len(v) != 0 {
			t.Errorf("%s: forged X-SecMail-Notice kept: %q", name, v)
		}
		if v := parsed.Header.Values("X-SecMail-Processed"); len(v) != 1 || !strings.HasPrefix(v[0], "test-gw;") {
			t.Errorf("%s: X-SecMail-Processed %q", name, v)
		}
		if n := len(parsed.Header.Values("DKIM-Signature")); n != 0 {
			t.Errorf("%s: re-signed with the gateway key (%d)", name, n)
		}
		if parsed.Header.Get("Subject") != "hi" || parsed.Header.Get("From") != "sender@ext.org" {
			t.Errorf("%s: leading header fields not kept", name)
		}

		_, err = newProc(true).Process(context.Background(), env, raw)
		var se *smtp.SMTPError
		if !errors.As(err, &se) || se.Code != 550 {
			t.Errorf("%s: enforce: %v, want 550", name, err)
		}
	}
}

// Spoofed results naming the gateway behind comments, quotes or trailing CFWS
// are still claims of our authserv-id and must be stripped.
func TestClaimsAuthservID(t *testing.T) {
	for _, v := range []string{
		"(x) gw.example.com; dkim=pass", "\"gw.example.com\"; dmarc=pass",
		"gw.example.com(c); spf=pass", "foo (gw.example.com); dkim=pass",
	} {
		if !claimsAuthservID(v, "gw.example.com") {
			t.Errorf("%q not treated as ours", v)
		}
	}
	if claimsAuthservID("mx.other.example; dkim=pass header.d=gw.example.com", "gw.example.com") {
		t.Error("a result that only mentions us after ';' is not ours")
	}
}

// A uuencode / yEnc / BinHex begin line in a text/plain body is defanged
// (indented, so Thunderbird shows text, not an attachment) instead of
// quarantining the whole message; the rest of the text is relayed as it
// is, a decoded copy is quarantined and the message counts as modified
// (original DKIM renamed). Ordinary text is relayed untouched.
func TestEncodedBodyFileDefanged(t *testing.T) {
	var got []*mimeproc.Extracted
	proc := NewProcessor(capQ{&got}, ProcessorOptions{Hostname: "gw.example.com", GatewayID: "gw", LinkTTL: time.Hour, StripOrigDKIM: true},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	env := Envelope{MailFrom: "a@ext.org", RcptTo: []string{"u@example.com"}, RemoteAddr: "192.0.2.1:25"}
	// uuencode of "MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8" (evil.exe).
	const data = "13%J0``,````$````__\\``+@`\r\n"
	for _, c := range []struct{ body, begin, name string }{
		{"begin 755 evil.exe\r\n" + data + "`\r\nend\r\n", "begin 755 evil.exe", "evil.exe"},
		{"begin 644 invoice.exe .\r\n\r\n" + data + "`\r\nend\r\n", "begin 644 invoice.exe .", "invoice.exe"},
		{"begin 644 x.library-ms\r\n13%J0``,````$````__\\``+@` x\r\n`\r\nend\r\n", "begin 644 x.library-ms", "x.library-ms"},
		{"begin 644 Q4 report.url\r\n`\r\n" + data + "end\r\n", "begin 644 Q4 report.url", "Q4 report.url"},
		{"=ybegin size=4 name=invoice.exe\r\nwv\x9a\xba\r\n=yend size=4\r\n", "=ybegin size=4", "invoice.exe"},
		{"(This file must be converted with BinHex 4.0)\r\n:$f*TEQKPH#jdCA0d,R0TG!:\r\n", "(This file", "attachment.hqx"},
		{"begin 0600 Monday.\r\n", "begin 0600 Monday.", ""},
	} {
		got = nil
		raw := "From: a@ext.org\r\nTo: u@example.com\r\nSubject: hi\r\nDKIM-Signature: v=1; d=ext.org; s=s; b=x\r\nContent-Type: text/plain\r\n\r\nsee below\r\n\r\n" + c.body + "thanks\r\n"
		out, err := proc.Process(context.Background(), env, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		text := relayedText(t, out)
		// A body with no charset that is not UTF-8 (the yEnc data) keeps
		// its bytes; the banner goes in a part of its own, before it.
		want := "see below\r\n\r\n" + strings.Replace(c.body, c.begin, " "+c.begin, 1) + "thanks\r\n"
		if ok := strings.HasPrefix(text, want); !ok && !(c.begin == "=ybegin size=4" && strings.HasSuffix(text, "\r\n"+want)) {
			t.Errorf("%q: relayed text\n%q\nwant prefix\n%q", c.begin, text, want)
		}
		switch {
		case c.name == "" && len(got) > 0 && got[0].Filename != "Monday":
			// Prose: a harmless junk copy at most, never the whole message.
			t.Errorf("%q: quarantined %+v", c.begin, got[0])
		case c.name != "" && (len(got) != 1 || got[0].Filename != c.name):
			t.Errorf("%q: quarantined %d, want a copy named %q", c.begin, len(got), c.name)
		}
		if parsed, _ := mimeproc.Parse(out); parsed.Header.Get("DKIM-Signature") != "" || parsed.Header.Get("X-SecMail-Original-DKIM-Signature") == "" {
			t.Errorf("%q: not treated as modified", c.begin)
		}
	}
	got = nil
	raw := "From: a@ext.org\r\nTo: u@example.com\r\nSubject: hi\r\nContent-Type: text/plain\r\n\r\nWe begin 644 tests tomorrow.\r\nend\r\n"
	out, err := proc.Process(context.Background(), env, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 || !strings.Contains(string(out), "\r\n\r\nWe begin 644 tests tomorrow.\r\nend\r\n") {
		t.Fatalf("ordinary text: quarantined %d\n%s", len(got), out)
	}
}

// linkRecorder quarantines through a real service and keeps the links.
type linkRecorder struct {
	svc   *service.Service
	links *[]service.Link
}

func (r linkRecorder) Quarantine(ctx context.Context, m *model.Message, ex []*mimeproc.Extracted) ([]service.Link, error) {
	l, err := r.svc.Quarantine(ctx, m, ex)
	*r.links = append(*r.links, l...)
	return l, err
}

// The decoded copy of an embedded file gets the blocked-extension verdict
// of the configured list, by its cleaned name.
func TestEncodedCopyBlockedExtension(t *testing.T) {
	obj, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(store.NewMemory(), obj, queue.NewMemory(), service.Options{
		PublicBaseURL: "https://sec-mail.example.com", LinkTTL: time.Hour, AnalysisTimeout: time.Minute, MaxAttempts: 3,
		BlockedExtensions: []string{"exe", "library-ms", "xll", "mht", "settingcontent-ms", "html"},
	}, log)
	var links []service.Link
	proc := NewProcessor(linkRecorder{svc, &links}, ProcessorOptions{Hostname: "gw.example.com", GatewayID: "gw", LinkTTL: time.Hour,
		Rewrite: mimeproc.Options{Blocked: svc.IsBlockedFilename}}, log)
	env := Envelope{MailFrom: "a@ext.org", RcptTo: []string{"u@example.com"}, RemoteAddr: "192.0.2.1:25"}
	for name, blocked := range map[string]bool{
		"evil.exe": true, "invoice.exe .": true, "evil.exe . ": true, "evil.html .": true, "x.library-ms": true,
		"my file.xll": true, "my page.mht": true, "a.settingcontent-ms": true, "Q4 report.url": false, "notes.txt": false,
	} {
		links = nil
		raw := "From: a@ext.org\r\nTo: u@example.com\r\nSubject: hi\r\n\r\nsee\r\nbegin 644 " + name + "\r\n#35H*\r\n`\r\nend\r\n"
		if _, err := proc.Process(context.Background(), env, []byte(raw)); err != nil {
			t.Fatal(err)
		}
		if len(links) != 1 || (links[0].Status == model.StatusMalicious) != blocked {
			t.Errorf("%q: %+v", name, links)
		}
	}
}

// relayedText is the decoded text of every leaf of a relayed message.
func relayedText(t *testing.T, out []byte) string {
	t.Helper()
	root, err := mimeproc.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	var walk func(p *mimeproc.Part)
	walk = func(p *mimeproc.Part) {
		if p.IsMultipart() {
			for _, c := range p.Children {
				walk(c)
			}
			return
		}
		b.Write(p.DecodeBody())
	}
	walk(root)
	return b.String()
}
