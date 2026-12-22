package gateway

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"

	"github.com/yiyuhki/p2/internal/dkimutil"
	"github.com/yiyuhki/p2/internal/dmarc"
	"github.com/yiyuhki/p2/internal/mimeproc"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/service"
	"github.com/yiyuhki/p2/internal/spfutil"
)

// recQ records the names of the quarantined files.
type recQ struct {
	mu    sync.Mutex
	names []string
}

func (q *recQ) Quarantine(ctx context.Context, m *model.Message, atts []*mimeproc.Extracted) ([]service.Link, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, a := range atts {
		q.names = append(q.names, a.Filename)
	}
	return linkQ{}.Quarantine(ctx, m, atts)
}

func (q *recQ) take() []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := q.names
	q.names = nil
	return n
}

// smtpInbound is the inbound proxy behind a real SMTP listener, relaying to
// a fake upstream. DMARC is enforced; attacker.org passes SPF from here.
func smtpInbound(t *testing.T, key *rsa.PrivateKey) (addr string, up *upstream, q *recQ) {
	t.Helper()
	res := spfResolver{txt: map[string][]string{
		"attacker.org":           {"v=spf1 ip4:127.0.0.0/8 -all"},
		"_dmarc.bank.example":    {"v=DMARC1; p=reject"},
		"_dmarc.nosub.example":   {"v=DMARC1; p=reject; sp=none"},
		"_dmarc.onlysub.example": {"v=DMARC1; p=none; sp=reject"},
	}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	q = &recQ{}
	proc := NewProcessor(q, ProcessorOptions{
		Hostname: "gw.example.com", GatewayID: "test-gw", LinkTTL: time.Hour,
		Rewrite: mimeproc.Options{KeepInlineImages: true}, StripOrigDKIM: true,
		VerifySPF: true, VerifyDMARC: true, EnforceDMARC: true, VerifyDKIM: true,
		SPF: spfutil.New(res, 0), DMARC: dmarc.New(res, 0),
		LookupTXT: func(string) ([]string, error) {
			return []string{"v=DKIM1; k=rsa; p=" + pubKeyB64(t, &key.PublicKey)}, nil
		},
		Signer: dkimutil.NewSigner("example.com", "sel", key),
	}, log)
	up = &upstream{}
	be := NewBackend(proc, BackendOptions{Upstream: UpstreamOptions{Addr: serve(t, up), Timeout: 5 * time.Second}}, log)
	return serve(t, be), up, q
}

// submit sends msg as it is, byte for byte, in one DATA or in BDAT chunks of
// size chunk, and returns the final reply.
func submit(t *testing.T, addr, msg string, chunk int) string {
	t.Helper()
	rc := dialRaw(t, addr)
	rc.cmd("250", "EHLO client")
	rc.cmd("250", "MAIL FROM:<a@attacker.org>")
	rc.cmd("250", "RCPT TO:<u@example.com>")
	if chunk == 0 {
		rc.cmd("354", "DATA")
		io.WriteString(rc.c, strings.ReplaceAll(msg, "\r\n.", "\r\n.."))
		if !strings.HasSuffix(msg, "\r\n") {
			io.WriteString(rc.c, "\r\n")
		}
		io.WriteString(rc.c, ".\r\n")
		return rc.reply()
	}
	for {
		n, last := min(chunk, len(msg)), ""
		if n == len(msg) {
			last = " LAST"
		}
		fmt.Fprintf(rc.c, "BDAT %d%s\r\n%s", n, last, msg[:n])
		line := rc.reply()
		if msg = msg[n:]; last != "" || !strings.HasPrefix(line, "250") {
			return line
		}
	}
}

var transports = map[string]int{"DATA": 0, "BDAT": 1 << 20, "BDAT-split": 7}

// lenientParts returns the header of every part the most lenient client would
// find in a relayed message: after every line (CR, LF and CRLF end one) that
// starts with "--" and (the first 80 characters of) any boundary declared in
// the message, close delimiters aside, up to the next empty line.
func lenientParts(msg string) (headers []string) {
	lines := strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(msg), "\n")
	var bounds []string
	for _, l := range lines {
		if _, b, ok := strings.Cut(l, "boundary="); ok {
			b, _, _ = strings.Cut(b, ";")
			b = strings.Trim(b, `" `)
			bounds = append(bounds, "--"+b[:min(len(b), 80)])
		}
	}
	in := false
	for _, l := range lines {
		for _, b := range bounds {
			if rest, ok := strings.CutPrefix(l, b); ok && strings.HasPrefix(rest, "--") {
				in = false
			} else if ok {
				headers, in = append(headers, ""), true
			}
		}
		if in = in && l != ""; in {
			headers[len(headers)-1] += l + "\n"
		}
	}
	return headers
}

// dump keeps a relayed message in $SECMAIL_DUMP_DIR, to look at it with
// another MIME parser.
func dump(t *testing.T, name string, msg []byte) {
	if dir := os.Getenv("SECMAIL_DUMP_DIR"); dir != "" {
		name = strings.Map(func(r rune) rune {
			if r == ' ' || r == ',' || r == '/' {
				return '_'
			}
			return r
		}, name)
		if err := os.WriteFile(dir+"/"+name+".eml", msg, 0o600); err != nil {
			t.Error(err)
		}
	}
}

const (
	attackHead  = "From: a@attacker.org\r\nTo: u@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
	attackMixed = attackHead + "Content-Type: multipart/mixed; boundary="
	evilPart    = "Content-Type: application/octet-stream; name=evil.exe\r\nContent-Disposition: attachment; filename=evil.exe\r\n\r\nMZEVIL\r\n"
)

// HIGH regression: bare CR and LF were turned into CRLF only when the
// processed message was relayed, so the checks saw a different message than
// the upstream: a delimiter or header field behind a bare CR/LF was not
// inspected but took effect downstream. And a line that only starts like a
// delimiter ("--B20" for "B2") is one to Dovecot. Every line that parsers
// disagree on is covered end to end, over DATA and BDAT.
func TestInspectedBytesAreRelayedBytes(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	addr, up, q := smtpInbound(t, key)
	const (
		mix  = attackMixed + "B2\r\n\r\n"
		text = "--B2\r\nContent-Type: text/plain\r\n\r\nhello"
		html = "--B2\r\nContent-Type: text/html\r\n\r\n<p>x</p>"
		pdf  = "--B2\r\nContent-Type: application/pdf; name=a.pdf\r\n\r\n%PDF\r\n"
		end  = "--B2--\r\n"
	)
	long := strings.Repeat("L", 80)
	evilLF, evilCR := strings.ReplaceAll(evilPart, "\r\n", "\n"), strings.ReplaceAll(evilPart, "\r\n", "\r")
	type tc struct {
		msg string
		// quarantined: evil.exe (or the whole message) must have been taken
		// out; otherwise it only has to stay out of every parser's parts.
		quarantined bool
	}
	cases := map[string]tc{
		"text, bare LF":           {mix + text + "\n--B2\n" + evilLF + "\r\n" + end, true},
		"text, bare CR":           {mix + text + "\r--B2\r" + evilCR + "\r\n" + end, true},
		"html, bare LF, modified": {mix + html + "\n--B2\n" + evilLF + "\r\n" + pdf + end, true},
		"html, bare CR, modified": {mix + html + "\r--B2\r" + evilCR + "\r\n" + pdf + end, true},
		"header Content-Type behind CR": {attackHead + "X: a\rContent-Type: multipart/mixed; boundary=B2\r\nContent-Type: text/plain\r\n\r\n--B2\r\n" +
			evilPart + end, true},
		"part header behind CR": {mix + "--B2\r\nX: a\rContent-Disposition: attachment; filename=evil.exe\r\n" +
			"Content-Type: text/plain\r\n\r\nMZEVIL\r\n" + end, true},
		"epilogue":          {mix + text + "\r\n" + end + "--B2\r\n" + evilPart + end, false},
		"epilogue, bare CR": {mix + text + "\r\n" + end + "x\r--B2\r" + evilCR + "\r\n" + end, false},
		"80 characters":     {strings.ReplaceAll(mix+text+"\r\n--"+long+"Z\r\n"+evilPart+end, "B2", long+"12345"), false},
		"NUL, part header":  {mix + text + "\r\n--B2\r\nContent-Type: text/plain\r\nContent-Disposition\x00: attachment; filename=evil.exe\r\n\r\nMZEVIL\r\n" + end, true},
		"NUL, part header value": {mix + text + "\r\n--B2\r\nContent-Type: text/plain\r\nContent-Disposition: attach\x00ment; filename=evil.exe\r\n\r\nMZEVIL\r\n" +
			end, true},
	}
	for name, suffix := range map[string]string{"longer": "0", "space": " x", "colon": ":", "NUL": "\x00", "form feed": "\f"} {
		line := "--B2" + suffix + "\r\n" + evilPart
		cases["body, "+name] = tc{mix + text + "\r\n" + line + end, false}
		cases["body, modified, "+name] = tc{mix + html + "\r\n" + line + pdf + end, false}
		cases["preamble, "+name] = tc{mix + line + text + "\r\n" + end, false}
		cases["epilogue, "+name] = tc{mix + text + "\r\n" + end + line, false}
	}
	for name, tc := range cases {
		for mode, chunk := range transports {
			t.Run(name+"/"+mode, func(t *testing.T) {
				q.take()
				if r := submit(t, addr, tc.msg, chunk); !strings.HasPrefix(r, "250") {
					t.Fatalf("reply %q", r)
				}
				out := up.last(t).data
				dump(t, "attack-"+name+"-"+mode, out)
				names := strings.Join(q.take(), ",")
				if tc.quarantined && (!strings.Contains(names, "evil.exe") && !strings.Contains(names, ".eml") || bytes.Contains(out, []byte("MZEVIL"))) {
					t.Errorf("nothing quarantined (%q), relayed:\n%q", names, out)
				}
				for _, p := range lenientParts(string(out)) {
					if strings.Contains(p, "evil.exe") {
						t.Errorf("a client can open evil.exe:\n%q\nin\n%q", p, out)
					}
				}
			})
		}
	}
}

// The same ordering hid header fields behind a bare CR from the DMARC check
// and from the removal of forged Authentication-Results.
func TestHeaderFieldBehindBareCR(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	addr, up, _ := smtpInbound(t, key)
	for mode, chunk := range transports {
		for _, from := range []string{
			"X: a\rFrom: CEO <ceo@bank.example>\r\rX: b\r\nFrom: a@attacker.org\r\n\r\nhi\r\n",
			"X: a\nFrom: CEO <ceo@bank.example>\n\nX: b\r\nFrom: a@attacker.org\r\n\r\nhi\r\n",
			"X: a\rFrom: CEO <ceo@bank.example>\r\nFrom: a@attacker.org\r\n\r\nhi\r\n",
		} {
			if r := submit(t, addr, from, chunk); !strings.HasPrefix(r, "550") {
				t.Errorf("%s: %q: spoofed From accepted: %q", mode, from, r)
			}
		}
		msg := "X: a\rAuthentication-Results: gw.example.com; dmarc=pass forged\r\nFrom: a@attacker.org\r\n\r\nhi\r\n"
		if r := submit(t, addr, msg, chunk); !strings.HasPrefix(r, "250") {
			t.Fatalf("%s: %q", mode, r)
		}
		if out := string(up.last(t).data); strings.Contains(out, "forged") {
			t.Errorf("%s: forged Authentication-Results relayed:\n%s", mode, out)
		}
	}
}

// HIGH regression: Dovecot drops a NUL in a header, so "From\x00:" is a From
// field there and was an unknown one here. Such mail is refused; a NUL in a
// body is not.
func TestNULInHeaderRejected(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	addr, up, _ := smtpInbound(t, key)
	for mode, chunk := range transports {
		for _, h := range []string{
			"Content-Type\x00: multipart/mixed; boundary=B\r\n", "Content-Type: multi\x00part/mixed; boundary=B\r\n",
			"From\x00: ceo@bank.example\r\n", "Authentication-Results\x00: gw.example.com; dmarc=pass\r\n",
			"Subject: a\x00b\r\n", "X: a\r\x00\r\n", "\x00\r\n",
		} {
			if r := submit(t, addr, "From: a@attacker.org\r\n"+h+"\r\nhi\r\n", chunk); !strings.HasPrefix(r, "550") {
				t.Errorf("%s: %q: %q", mode, h, r)
			}
		}
		body := "\r\nhi \x00 there\r\n\r\n\x00\r\n"
		if r := submit(t, addr, "From: a@attacker.org\r\nSubject: s\r\n"+body, chunk); !strings.HasPrefix(r, "250") {
			t.Errorf("%s: NUL in the body: %q", mode, r)
		} else if out := up.last(t).data; !bytes.HasSuffix(out, []byte(body)) {
			t.Errorf("%s: NUL in the body: relayed %q", mode, out)
		}
	}
}

// End to end sp= (see dmarc.TestDMARCSubdomainPolicy).
func TestDMARCSubdomainPolicyEnforced(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	addr, _, _ := smtpInbound(t, key)
	for from, want := range map[string]string{
		"a@nosub.example": "550", "a@sub.nosub.example": "250",
		"a@onlysub.example": "250", "a@sub.onlysub.example": "550",
	} {
		if r := submit(t, addr, "From: "+from+"\r\n\r\nhi\r\n", 0); !strings.HasPrefix(r, want) {
			t.Errorf("From %s: %q, want %s", from, r, want)
		}
	}
}

// Ordinary CRLF mail is relayed byte for byte through the real listener, and
// its DKIM signature (simple/simple) verifies both at the gateway and at the
// next hop.
func TestOrdinaryMailByteExactOverSMTP(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	addr, up, q := smtpInbound(t, key)
	msgs := corpus(t)
	msgs["dots"] = []byte("From: a@attacker.org\r\nSubject: s\r\n\r\n.\r\n..x\r\n.y\r\n\r\n\r\n")
	msgs["footer"] = []byte(attackMixed + "B\r\n\r\n--B \r\n\r\nx --B\r\n -- B\r\n--B-- \r\n\r\n-- \r\nfooter\r\n")
	nested := func(outer, inner string) []byte {
		return []byte(attackMixed + outer + "\r\n\r\n--" + outer + "\r\nContent-Type: multipart/alternative; boundary=" + inner +
			"\r\n\r\n--" + inner + "\r\nContent-Type: text/plain\r\n\r\nx\r\n--" + inner + "\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--" +
			inner + "--\r\n\r\n--" + outer + "\r\nContent-Type: text/plain\r\n\r\ny\r\n--" + outer + "--\r\n")
	}
	msgs["nested B2 B20"], msgs["nested B20 B2"] = nested("B2", "B20"), nested("B20", "B2")
	for name, raw := range msgs {
		if bytes.Contains(bytes.ReplaceAll(raw, []byte("\r\n"), nil), []byte("\n")) {
			continue // LF-only: becomes CRLF
		}
		if !bytes.HasSuffix(raw, []byte("\r\n")) {
			raw = append(raw[:len(raw):len(raw)], "\r\n"...) // as DATA ends it
		}
		var signed bytes.Buffer
		if err := dkim.Sign(&signed, bytes.NewReader(raw), &dkim.SignOptions{
			Domain: "example.com", Selector: "sel", Signer: key, Hash: crypto.SHA256,
			HeaderCanonicalization: dkim.CanonicalizationSimple, BodyCanonicalization: dkim.CanonicalizationSimple,
			HeaderKeys: []string{"From", "To", "Subject", "Date", "Message-Id", "Mime-Version", "Content-Type"},
		}); err != nil {
			t.Fatal(err)
		}
		for mode, chunk := range transports {
			if r := submit(t, addr, signed.String(), chunk); !strings.HasPrefix(r, "250") {
				t.Fatalf("%s/%s: %q", name, mode, r)
			}
			out := up.last(t).data
			dump(t, "ordinary-"+name+"-"+mode, out)
			if got := q.take(); len(got) != 0 {
				t.Errorf("%s/%s: quarantined %v", name, mode, got)
			}
			// (The gateway's own fields go on top; the signature is on
			// top of raw.)
			if !bytes.HasSuffix(out, signed.Bytes()) {
				t.Errorf("%s/%s: not relayed byte for byte:\n%q\n%q", name, mode, signed.Bytes(), out)
			}
			if !bytes.Contains(out, []byte("dkim=pass")) {
				t.Errorf("%s/%s: DKIM did not verify at the gateway:\n%s", name, mode, out)
			}
			if vs := verifyGatewayDKIM(t, out, &key.PublicKey); len(vs) != 1 || vs[0].Err != nil {
				t.Errorf("%s/%s: DKIM does not verify after relay: %+v", name, mode, vs)
			}
		}
	}
}

func TestCanonicalLines(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "a\r\nb\r\n": "a\r\nb\r\n", "a\rb\nc\r\r\nd": "a\r\nb\r\nc\r\n\r\nd\r\n", "a\r": "a\r\n",
	} {
		if got := string(canonicalLines([]byte(in))); got != want {
			t.Errorf("canonicalLines(%q) = %q, want %q", in, got, want)
		}
	}
	clean := []byte("a\r\nb\r\n")
	if got := canonicalLines(clean); &got[0] != &clean[0] {
		t.Error("clean message copied")
	}
}
