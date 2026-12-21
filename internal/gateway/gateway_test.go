package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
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
	if n := len(parsed.Header.Values("DKIM-Signature")); n != 1 {
		t.Fatalf("want only the gateway DKIM signature, got %d", n)
	}

	// Gateway DKIM signature must verify.
	pubDER, _ := x509.MarshalPKIXPublicKey(h.pub)
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(got.data), &dkim.VerifyOptions{
		LookupTXT: func(d string) ([]string, error) {
			if d != "sel._domainkey.example.com" {
				return nil, errors.New("unexpected lookup " + d)
			}
			return []string{"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pubDER)}, nil
		},
	})
	if err != nil || len(vs) != 1 || vs[0].Err != nil {
		t.Fatalf("gateway DKIM signature invalid: %v %+v", err, vs)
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
		"gw.example.com; dkim=pass":  "gw.example.com",
		"  GW.Example.com ; x":       "gw.example.com",
		"gw.example.com 1; spf=pass": "gw.example.com",
		"other.host; dkim=fail":      "other.host",
		"gw.example.com":             "gw.example.com",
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
