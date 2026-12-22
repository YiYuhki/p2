package dlp

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yiyuhki/p2/internal/mimeproc"
)

func readSigFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../mimeproc/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// nestedAmbiguous builds levels message/rfc822 levels deep, each level's
// root carrying variants+1 Content-Type fields. variant(i) is the parameter
// added to the i-th extra field.
func nestedAmbiguous(levels, variants int, variant func(i int) string) string {
	msg := "From: x@corp.example\nContent-Type: text/plain\n\nhello\n"
	filler := strings.Repeat("lorem ipsum dolor sit amet\n", 70)
	for n := 1; n <= levels; n++ {
		b := fmt.Sprintf("B%d", n)
		var h strings.Builder
		h.WriteString("From: x@corp.example\nContent-Type: multipart/mixed; boundary=" + b + "\n")
		for i := 1; i <= variants; i++ {
			h.WriteString("Content-Type: multipart/mixed; boundary=" + b + "; " + variant(i) + "\n")
		}
		msg = h.String() + "\n--" + b + "\nContent-Type: text/plain\n\n" + filler +
			"--" + b + "\nContent-Type: message/rfc822\n\n" + msg + "\n--" + b + "--\n"
	}
	return msg
}

func scanBounded(t *testing.T, raw string) *Report {
	t.Helper()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	rep := scanRaw(t, raw)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	// About 0.3s under -race. The allocation bound below is the tight one;
	// this catches the exponential case (minutes) even on a busy machine.
	if took > 10*time.Second {
		t.Errorf("scan of a %d-byte message took %v", len(raw), took)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
		t.Errorf("scan of a %d-byte message allocated %d MiB", len(raw), alloc>>20)
	}
	return rep
}

// Regression (H1): the alternative-interpretation budget was per entity and
// each alternative re-walked the whole subtree, so 33 dummy-parameter
// variants at 4 message levels meant 33^4 walks (minutes, ~1 GB for 8 KB).
func TestAmbiguousHeadersNotExponential(t *testing.T) {
	// Variants that differ only in an unused parameter are one
	// interpretation: nothing is truncated.
	raw := nestedAmbiguous(4, 32, func(i int) string { return fmt.Sprintf("x=%d", i) })
	rep := scanBounded(t, raw)
	if rep.Escalated {
		t.Errorf("equivalent variants must not exhaust the budget: %v", rep.Uninspectable)
	}
	if len(rep.Uninspectable) == 0 {
		t.Error("ambiguous parts must still be reported uninspectable")
	}

	// Variants that do change the interpretation (a filename) share one
	// budget per message; running out escalates.
	raw = nestedAmbiguous(4, 32, func(i int) string { return fmt.Sprintf("name=f%d.txt", i) })
	rep = scanBounded(t, raw)
	if !rep.Escalated {
		t.Errorf("exhausted budget must escalate: %v", rep.Uninspectable)
	}
	n := 0
	for _, u := range rep.Uninspectable {
		if strings.Contains(u, "모호한 MIME 헤더 (Content-*") {
			n++
		}
	}
	if n > 4 {
		t.Errorf("ambiguous entry must be reported once per part, got %d", n)
	}
}

func decoyMessage(decoys int) string {
	clean := base64.StdEncoding.EncodeToString([]byte("nothing to see\n"))
	secret := base64.StdEncoding.EncodeToString([]byte("주민번호 900101-1234567\n"))
	part := func(body string) string {
		return "--M\nContent-Type: text/plain\nContent-Transfer-Encoding: 7bit\nContent-Transfer-Encoding: base64\n\n" + body + "\n"
	}
	var b strings.Builder
	b.WriteString("From: a@corp.example\nContent-Type: multipart/mixed; boundary=\"M\"\n\n")
	for range decoys {
		b.WriteString(part(clean))
	}
	b.WriteString(part(secret) + "--M--\n")
	return b.String()
}

// Decoy ambiguous parts spending the budget must not let a later ambiguous
// part through: its last-value interpretation is still scanned, and when
// even that reserve is spent the report is escalated.
func TestAmbiguousDecoysCannotExhaustBudget(t *testing.T) {
	rep := scanRaw(t, decoyMessage(32))
	if _, ok := ids(rep.Findings)["kr_rrn"]; !ok && !rep.Escalated {
		t.Fatalf("32 decoys: real part neither scanned nor escalated: %+v", rep)
	}
	if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
		t.Fatalf("32 decoys: last-value interpretation of the real part not scanned")
	}
	rep = scanRaw(t, decoyMessage(200))
	if _, ok := ids(rep.Findings)["kr_rrn"]; !ok && !rep.Escalated {
		t.Fatalf("200 decoys: real part neither scanned nor escalated: %+v", rep)
	}
	if !rep.Escalated || len(rep.Uninspectable) == 0 {
		t.Fatalf("200 decoys: skipped interpretations must escalate: %+v", rep.Uninspectable)
	}
	// A single ambiguous part is fully scanned without escalation.
	if rep := scanRaw(t, decoyMessage(0)); rep.Escalated {
		t.Fatalf("one ambiguous part must not escalate: %v", rep.Uninspectable)
	}
}

// A cancelled scan stops and escalates instead of reporting a clean message.
func TestScanStopsOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep := newScanner(t).ScanMessage(ctx, []byte(strings.ReplaceAll(decoyMessage(5), "\n", "\r\n")))
	if !rep.Escalated || len(rep.Uninspectable) == 0 {
		t.Fatalf("cancelled scan must escalate: %+v", rep)
	}
}

// Regression (M1): a "signature" part only had to start with 0x30 (CMS) or
// an armor header line (PGP) to be skipped, so it could carry anything.
func TestForgedSignaturePartScanned(t *testing.T) {
	rrn := "주민번호 900101-1234567"
	genuinePGP := string(readSigFixture(t, "pgp-detached.asc"))
	forged := map[string]string{
		"cms-text": "Content-Type: application/pkcs7-signature; name=smime.p7s\n\n0 " + rrn + "\n",
		"cms-b64": "Content-Type: application/pkcs7-signature; name=smime.p7s\nContent-Transfer-Encoding: base64\n\n" +
			base64.StdEncoding.EncodeToString([]byte("0\x82 "+rrn)) + "\n",
		"pgp-text":  "Content-Type: application/pgp-signature; name=signature.asc\n\n-----BEGIN PGP SIGNATURE-----\n\n" + rrn + "\n-----END PGP SIGNATURE-----\n",
		"pgp-after": "Content-Type: application/pgp-signature; name=signature.asc\n\n" + genuinePGP + rrn + "\n",
		// A genuine signature whose armor header carries the data: the
		// signature is trusted, but its armor text is still scanned.
		"pgp-comment": "Content-Type: application/pgp-signature; name=signature.asc\n\n" +
			strings.Replace(genuinePGP, "-----\n\n", "-----\nComment: "+rrn+"\n\n", 1),
	}
	for name, sig := range forged {
		raw := "From: a@corp.example\nContent-Type: multipart/signed; protocol=\"x\"; boundary=\"S\"\n\n--S\nContent-Type: text/plain\n\nhello\n--S\n" +
			sig + "--S--\n"
		rep := scanRaw(t, raw)
		if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
			t.Errorf("%s: data in forged signature not found: %+v", name, rep)
		}
	}
}

// Regression (M2): every ambiguous part examined up to 4096 header
// combinations, each a full header copy and parse, and deduplication meant
// the budgets never limited that work: a 1 MB message with 8 parts of 4100
// Content-Type fields that differ only in an unused parameter took seconds.
// Field values are now parsed once, deduplicated and capped per field before
// they are combined. (Each part stays within mimeproc.MaxHeaderFields: a
// part over it fails the parse and is escalated, see
// TestOversizedPartHeaderEscalates.)
func TestAmbiguousManyFieldValuesFast(t *testing.T) {
	probe := func(param string) string {
		var b strings.Builder
		b.WriteString("From: a@corp.example\nContent-Type: multipart/mixed; boundary=\"M\"\n\n")
		for p := 0; p < 34; p++ {
			b.WriteString("--M\n")
			for i := 0; i < mimeproc.MaxHeaderFields-2; i++ {
				fmt.Fprintf(&b, "Content-Type: text/plain; "+param+"\n", p, i)
			}
			b.WriteString("Content-Transfer-Encoding: 7bit\nContent-Transfer-Encoding: base64\n\n")
			b.WriteString(base64.StdEncoding.EncodeToString([]byte("주민번호 900101-1234567\n")) + "\n")
		}
		b.WriteString("--M--\n")
		return strings.ReplaceAll(b.String(), "\n", "\r\n")
	}
	limit := 300 * time.Millisecond
	if raceEnabled {
		limit *= 10
	}
	for _, tc := range []struct {
		param    string
		escalate bool
	}{
		{"x=%d-%d", false},        // one effective value: nothing dropped
		{"name=f%d-%d.txt", true}, // thousands of distinct names: capped, escalated
	} {
		raw := probe(tc.param)
		if len(raw) < 1<<20 {
			t.Fatalf("probe is %d bytes, want >= 1 MB", len(raw))
		}
		start := time.Now()
		rep := newScanner(t).ScanMessage(context.Background(), []byte(raw))
		took := time.Since(start)
		t.Logf("%s: scan of %d bytes took %v", tc.param, len(raw), took)
		if took > limit {
			t.Errorf("%s: scan took %v, want < %v", tc.param, took, limit)
		}
		if rep.Escalated != tc.escalate {
			t.Errorf("%s: escalated = %v, want %v: %v", tc.param, rep.Escalated, tc.escalate, rep.Uninspectable)
		}
		if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
			t.Errorf("%s: base64 interpretation not scanned: %+v", tc.param, rep.Findings)
		}
	}
}

// A part header over mimeproc.MaxHeaderFields (here 4100 Content-Type fields,
// which used to be parsed in full) is not parsed: the message is escalated
// and scanned as raw text.
func TestOversizedPartHeaderEscalates(t *testing.T) {
	var b strings.Builder
	b.WriteString("From: a@corp.example\r\nContent-Type: multipart/mixed; boundary=\"M\"\r\n\r\n--M\r\n")
	for i := 0; i <= mimeproc.MaxHeaderFields; i++ {
		fmt.Fprintf(&b, "Content-Type: text/plain; x=%d\r\n", i)
	}
	b.WriteString("\r\n주민번호 900101-1234567\r\n--M--\r\n")
	rep := newScanner(t).ScanMessage(context.Background(), []byte(b.String()))
	if !rep.Escalated {
		t.Fatalf("oversized part header not escalated: %v", rep.Uninspectable)
	}
	if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
		t.Errorf("raw text not scanned: %+v", rep.Findings)
	}
}
