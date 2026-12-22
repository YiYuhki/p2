package mimeproc

import (
	"bytes"
	"encoding/base64"
	"io"
	"math/rand"
	"mime/quotedprintable"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
)

func utf16le(s string) string {
	var b strings.Builder
	for _, u := range utf16.Encode([]rune(s)) {
		b.WriteByte(byte(u))
		b.WriteByte(byte(u >> 8))
	}
	return b.String()
}

// assertNoReadingHasBeginLine checks every text/plain leaf of a relayed
// message: no begin line in its body as transmitted, decoded, or read in
// its declared charset.
func assertNoReadingHasBeginLine(t *testing.T, what, out string) {
	t.Helper()
	assertNoEncodedLines(t, what, out)
	p, err := Parse([]byte(out))
	if err != nil {
		t.Fatalf("%s: reparse: %v", what, err)
	}
	var walk func(*Part)
	walk = func(p *Part) {
		for _, c := range p.Children {
			walk(c)
		}
		if mt, _ := p.MediaType(); !p.IsMultipart() && mt == "text/plain" && textHasEncodedReading(p) {
			t.Errorf("%s: begin line in a reading of %q", what, p.Body)
		}
	}
	walk(p)
}

func hasAttachment(res *Result, name string, data []byte) bool {
	for _, a := range res.Attachments {
		if a.Filename == name && bytes.Equal(a.Data, data) {
			return true
		}
	}
	return false
}

func utf16Part(body string) string {
	return "From: a@b.c\r\nContent-Type: text/plain; charset=utf-16le\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString([]byte(body)) + "\r\n"
}

// A begin line in the UTF-16 reading of a text is defanged and its file
// quarantined however many begin lines the bytes as they are have, and
// however poorly the charset fits the data (ToUTF8 refuses it).
func TestCharsetReadingBeginLinesDefanged(t *testing.T) {
	evil := utf16le(lf2crlf("\n" + uuencode("evil.exe", testExe)))
	ascii := "begin 644 x\nend\nbegin 644 y\nend\n"
	if len(ascii) != 32 {
		t.Fatal(len(ascii))
	}
	cases := map[string]string{
		// (a) more begin lines in the bytes as they are than in the
		// charset reading
		"more raw lines": ascii + evil,
		// (b) a reading ToUTF8 rejects (mostly U+FFFD)
		"lone surrogates": evil + strings.Repeat("\x00\xd8", 40),
		"both":            ascii + evil + strings.Repeat("\x00\xd8", 200),
	}
	if _, err := ToUTF8("utf-16le", []byte(cases["lone surrogates"])); err == nil {
		t.Fatal("repro (b): ToUTF8 accepts the text")
	}
	for what, body := range cases {
		res, out, got := extractText(t, utf16Part(body), Options{})
		if !hasAttachment(res, "evil.exe", testExe) {
			t.Errorf("%s: evil.exe not quarantined: %v", what, names(res))
		}
		if !strings.Contains(got, "\r\n begin 644 evil.exe\r\n") {
			t.Errorf("%s: not defanged: %q", what, got)
		}
		if !strings.Contains(out, "charset=utf-8") || !strings.Contains(out, "quoted-printable") {
			t.Errorf("%s: not rewritten in UTF-8 quoted-printable:\n%s", what, out)
		}
		assertNoReadingHasBeginLine(t, what, out)
	}
}

// An ASCII-compatible charset keeps its charset: defanging the bytes
// defangs its reading too.
func TestCharsetReadingASCIICompatibleKept(t *testing.T) {
	raw := "From: a@b.c\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\nhi\r\n" + lf2crlf(uuencode("a.exe", testExe))
	res, out, _ := extractText(t, raw, Options{})
	if !strings.Contains(out, "charset=iso-8859-1") || res.Defanged != 1 || len(res.Attachments) != 1 {
		t.Errorf("%+v\n%s", res, out)
	}
}

// Defanging the bytes can realign a UTF-16 reading into a begin line: the
// part is then quarantined whole.
func TestDefangRealigningCharsetReadingQuarantined(t *testing.T) {
	body := "begin 644 a\n" + "\x00" + utf16le("\nbegin 644 b.exe\n"+uuencode("b.exe", testExe))
	if HasEncodedLine(CharsetReading("utf-16le", []byte(body))) {
		t.Fatal("test text: the original reading already has a begin line")
	}
	if !HasEncodedLine(CharsetReading("utf-16le", []byte(" "+body))) {
		t.Fatal("test text: defanging does not realign")
	}
	raw := "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\nContent-Type: text/plain\r\n\r\nhi\r\n--M\r\n" +
		"Content-Type: text/plain; charset=utf-16le\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString([]byte(body)) + "\r\n--M--\r\n"
	res, out, _ := extractText(t, raw, Options{})
	if !hasName(res, "ambiguous-part.eml") {
		t.Errorf("not quarantined whole: %v", names(res))
	}
	assertNoReadingHasBeginLine(t, "realigned", out)
}

// A validly signed message whose UTF-16 text has a begin line is not
// passed through.
func TestSignedPassthroughRefusedForCharsetBeginLines(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte(utf16le("see\r\n" + lf2crlf(uuencode("evil.exe", testExe)))))
	raw := "From: a@b.c\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n--B\r\n" +
		"Content-Type: text/plain; charset=utf-16le\r\nContent-Transfer-Encoding: base64\r\n\r\n" + enc + "\r\n" +
		"--B\r\nContent-Type: application/pgp-signature\r\n\r\n" + lf2crlf(pgpSig) + "\r\n--B--\r\n"
	if !hasEncodedText(mustParse(t, []byte(raw))) {
		t.Error("hasEncodedText: no begin line seen")
	}
	res, out, _ := extractText(t, raw, Options{SignedPassthrough: true})
	if res.Skipped != "" || !hasAttachment(res, "evil.exe", testExe) {
		t.Errorf("%+v %v", res, names(res))
	}
	assertNoReadingHasBeginLine(t, "signed", out)
	// Without the begin line it still passes through.
	ok := strings.Replace(raw, enc, base64.StdEncoding.EncodeToString([]byte(utf16le("hello\r\n"))), 1)
	if res, _, _ := extractText(t, ok, Options{SignedPassthrough: true}); res.Skipped != "signed" {
		t.Errorf("plain UTF-16 signed mail not passed through: %+v", res)
	}
}

// encodeQP lines are at most 76 characters, also after a first character
// is encoded, and none starts with '-' or a begin line.
func TestEncodeQPLineLength(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	ins := []string{
		strings.Repeat("-", 200),
		strings.Repeat("-", 75) + "\r\n" + strings.Repeat("-", 76) + "\r\n" + strings.Repeat("-", 77),
		strings.Repeat("=", 100),
		strings.Repeat("a", 75) + "begin 644 evil.exe" + strings.Repeat("x", 80) + "\r\n",
		strings.Repeat("\xea\xb0\x80", 40) + "\n-x \t\n\n",
		"trailing  \r\nbare\rcr",
	}
	alphabet := []byte("ab -=\t\r\n\xea(begin 644 x")
	for range 300 {
		b := make([]byte, rng.Intn(400))
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		ins = append(ins, string(b))
	}
	for _, s := range ins {
		enc := encodeQP([]byte(s))
		forEachLine(enc, func(line []byte, _ int) bool {
			if len(line) > 76 {
				t.Errorf("%q: line of %d: %q", s, len(line), line)
			}
			if k, _ := encodedBegin(line); k != 0 || bytes.HasPrefix(line, []byte("-")) {
				t.Errorf("%q: line %q", s, line)
			}
			return true
		})
		// The text is unchanged (line breaks as CRLF).
		want := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n"), "\n", "\r\n")
		if got := string(decodeQPLenient(enc)); got != want {
			t.Errorf("%q: decodes to %q", s, got)
		}
		std, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(enc)))
		if err != nil || string(std) != want {
			t.Errorf("%q: standard decoder: %q %v", s, std, err)
		}
	}
}

// On valid quoted-printable, decodeQPLenient is mime/quotedprintable's
// Reader.
func TestDecodeQPLenientMatchesStandard(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	ins := []string{
		"a  \r\nb\t\nc = \r\nd=\ne=3D=3d\r\n", "end=", "x=  ", "trailing \t", "\r\n\r\n", "=\r\n=\r\n",
		"a\r\r\nb", "soft=\t\r\nnext",
	}
	text := []byte("ab -=\t\r\n\xea\x00(")
	for range 500 {
		b := make([]byte, rng.Intn(300))
		for i := range b {
			b[i] = text[rng.Intn(len(text))]
		}
		var buf bytes.Buffer
		w := quotedprintable.NewWriter(&buf)
		w.Write(b)
		w.Close()
		ins = append(ins, buf.String(), string(encodeQP(b)))
	}
	for _, s := range ins {
		std, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(s)))
		if err != nil {
			t.Fatalf("%q: not valid: %v", s, err)
		}
		if got := decodeQPLenient([]byte(s)); !bytes.Equal(got, std) {
			t.Errorf("%q: %q, standard %q", s, got, std)
		}
	}
}

// A uuencode transfer encoding: the first non-empty file is the part, and
// every other non-empty file is quarantined too.
func TestUUTransferEncodingAllBlocks(t *testing.T) {
	second := uuencode("second.doc", testExe)
	third := uuencode("third.exe", []byte("MZ third"))
	for what, body := range map[string]string{
		"empty first": "begin 644 first.txt\nend\n" + second,
		"two files":   "begin 644 first.txt\nend\n" + second + "text\n" + third,
	} {
		for _, ct := range []string{"application/octet-stream", "text/plain"} {
			raw := "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\nContent-Type: text/plain\r\n\r\nhi\r\n--M\r\n" +
				"Content-Type: " + ct + "\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n" + lf2crlf(body) + "--M--\r\n"
			res, out, _ := extractText(t, raw, Options{})
			if !hasAttachment(res, "second.doc", testExe) {
				t.Errorf("%s %s: second.doc lost: %v", what, ct, names(res))
			}
			if what == "two files" && attachmentWith(res, []byte("MZ third")) == nil {
				t.Errorf("%s %s: third.exe lost: %v", what, ct, names(res))
			}
			assertNoEncodedLines(t, what, out)
		}
	}
	p := mustParse(t, []byte("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n"+
		lf2crlf("begin 644 first.txt\nend\n"+second)))
	if !bytes.Equal(p.DecodeBody(), testExe) || p.Filename() != "second.doc" {
		t.Errorf("DecodeBody %q, Filename %q", p.DecodeBody(), p.Filename())
	}
}

// Files already quarantined from another reading do not use up the
// per-message budget when they come again.
func TestDuplicateBlocksDoNotConsumeBudget(t *testing.T) {
	a := uuencode("a.exe", []byte("MZ a"))
	opts := Options{encoded: &encodedBudget{left: MaxEncodedFiles}}
	res := &Result{}
	seen := map[[32]byte]bool{}
	quarantineEncoded([]byte(a), opts, res, seen, false)
	quarantineEncoded([]byte(strings.Repeat(a, MaxEncodedFiles+5)+uuencode("c.exe", []byte("MZ c"))), opts, res, seen, true)
	if len(res.Attachments) != 2 || attachmentWith(res, []byte("MZ c")) == nil || opts.encoded.overflow != nil {
		t.Errorf("%v overflow=%v", names(res), opts.encoded.overflow != nil)
	}
}

// ---- banner ----

func bannerPart(t *testing.T, raw string) (*Part, string) {
	t.Helper()
	root := mustParse(t, []byte(raw))
	InsertBanner(root, banner)
	out, err := root.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return mustParse(t, out), string(out)
}

func findLeaf(p *Part, mt string) *Part {
	if !p.IsMultipart() {
		if m, _ := p.MediaType(); m == mt {
			return p
		}
		return nil
	}
	for _, c := range p.Children {
		if l := findLeaf(c, mt); l != nil {
			return l
		}
	}
	return nil
}

// A text the banner cannot be added to without changing it (an unknown
// or "replacement" charset, decoding errors, no charset and not UTF-8)
// is kept byte-identical; the banner goes in its own part.
func TestBannerKeepsUndecodableText(t *testing.T) {
	euckr := "\xc7\xd1\xb1\xdb \xc5\xd8\xbd\xba\xc6\xae\r\n" // 한글 텍스트
	for what, part := range map[string]string{
		"unknown-8bit": "Content-Type: text/plain; charset=unknown-8bit\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + euckr,
		"iso-2022-kr":  "Content-Type: text/plain; charset=iso-2022-kr\r\n\r\n\x1b$)C\x0e\x47\x51\x0f\r\n",
		"hz-gb-2312":   "Content-Type: text/plain; charset=hz-gb-2312\r\n\r\n~{<:Ky~}\r\n",
		"errors":       "Content-Type: text/plain; charset=euc-kr\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + euckr + "\xff\xff\r\n",
		"no charset":   "Content-Type: text/plain\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + euckr,
		"html no charset": "Content-Type: text/html\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<html><body>" + euckr +
			"</body></html>\r\n",
	} {
		raw := "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n" + part + "\r\n--M--\r\n"
		orig := mustParse(t, []byte(raw)).Children[0]
		p, out := bannerPart(t, raw)
		mt, _ := orig.MediaType()
		var kept *Part
		for _, c := range p.Children {
			if !c.IsMultipart() {
				kept = c
			}
		}
		if kept == nil || !bytes.Equal(kept.Body, orig.Body) || kept.Header.Get("Content-Type") != orig.Header.Get("Content-Type") {
			t.Errorf("%s: %s part changed:\n%s", what, mt, out)
		}
		if !strings.Contains(decodedText(t, out), banner.Text) {
			t.Errorf("%s: no banner part:\n%s", what, out)
		}
	}
}

// Text with no charset that is UTF-8 (8bit or base64), and HTML whose
// <meta> names the charset, gets the banner in place with its text intact.
func TestBannerNoCharset(t *testing.T) {
	han := "\xed\x95\x9c\xea\xb8\x80 \xed\x85\x8d\xec\x8a\xa4\xed\x8a\xb8" // 한글 텍스트
	for what, c := range map[string]struct{ part, mt, want string }{
		"utf-8 8bit":   {"Content-Type: text/plain\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + han + "\r\n", "text/plain", han},
		"utf-8 base64": {"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString([]byte(han+"\r\n")) + "\r\n", "text/plain", han},
		"ascii":        {"Content-Type: text/plain\r\n\r\nhello\r\n", "text/plain", "hello"},
		"meta utf-8": {"Content-Type: text/html\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<html><head><meta charset=\"utf-8\"></head><body>" +
			han + "</body></html>\r\n", "text/html", han},
		"meta euc-kr": {"Content-Type: text/html\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=euc-kr\"></head><body>" +
			"\xc7\xd1\xb1\xdb \xc5\xd8\xbd\xba\xc6\xae</body></html>\r\n", "text/html", han},
	} {
		raw := "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n" + c.part + "\r\n--M--\r\n"
		p, out := bannerPart(t, raw)
		if len(p.Children) != 1 {
			t.Errorf("%s: banner not in place:\n%s", what, out)
			continue
		}
		l := findLeaf(p, c.mt)
		if l == nil {
			t.Fatalf("%s: no %s:\n%s", what, c.mt, out)
		}
		txt := string(l.DecodeBody())
		want := banner.Text
		if c.mt == "text/html" {
			want = banner.HTML
		}
		if !strings.Contains(txt, c.want) || !strings.Contains(txt, want) || !strings.Contains(l.Header.Get("Content-Type"), "utf-8") {
			t.Errorf("%s: %q\n%s", what, txt, out)
		}
	}
}

// One body of a multipart/alternative the banner cannot be appended to
// (utf-8 labelled text with stray latin-1 bytes) while the other takes
// it: the refused leaf is wrapped in place in a multipart/mixed of itself,
// byte-identical, and a banner of its own type, so both views show it.
func TestBannerWrapsRefusedAlternativeBody(t *testing.T) {
	const okPlain = "Content-Type: text/plain; charset=us-ascii\r\n\r\nplain body\r\n"
	const okHTML = "Content-Type: text/html; charset=us-ascii\r\n\r\n<html><body><p>html body</p></body></html>\r\n"
	const badPlain = "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\ncaf\xe9 au\xa0lait\r\n"
	const badHTML = "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<html><body><p>caf\xe9\xa0</p></body></html>\r\n"
	for what, c := range map[string]struct {
		plain, html      string
		wrapPlain, wrapH bool
	}{
		"plain ok, html refused": {okPlain, badHTML, false, true},
		"plain refused, html ok": {badPlain, okHTML, true, false},
	} {
		raw := "From: a@b.c\r\nContent-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\n" + c.plain + "--A\r\n" + c.html + "--A--\r\n"
		orig := mustParse(t, []byte(raw))
		p, out := bannerPart(t, raw)
		if mt, _ := p.MediaType(); mt != "multipart/alternative" || len(p.Children) != 2 {
			t.Fatalf("%s: structure changed:\n%s", what, out)
		}
		for i, wrap := range []bool{c.wrapPlain, c.wrapH} {
			want, isHTML := banner.Text, i == 1
			leafType := "text/plain"
			if isHTML {
				want, leafType = banner.HTML, "text/html"
			}
			got := p.Children[i]
			if !wrap {
				if got.IsMultipart() || !strings.Contains(string(got.DecodeBody()), want) {
					t.Errorf("%s: %s banner not in place:\n%s", what, leafType, out)
				}
				continue
			}
			if mt, _ := got.MediaType(); mt != "multipart/mixed" || len(got.Children) != 2 {
				t.Fatalf("%s: %s not wrapped:\n%s", what, leafType, out)
			}
			kept, ban := got.Children[0], got.Children[1]
			o := orig.Children[i]
			if !bytes.Equal(kept.Body, o.Body) || kept.Header.Get("Content-Type") != o.Header.Get("Content-Type") ||
				kept.Header.Get("Content-Transfer-Encoding") != o.Header.Get("Content-Transfer-Encoding") {
				t.Errorf("%s: %s changed:\n%s", what, leafType, out)
			}
			if mt, params := ban.MediaType(); mt != leafType || params["charset"] != "utf-8" || !strings.Contains(string(ban.DecodeBody()), want) {
				t.Errorf("%s: banner leaf %s %v:\n%s", what, mt, params, out)
			}
		}
	}

	// Both refused: the banner goes in its own part, both bodies untouched.
	raw := "From: a@b.c\r\nContent-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\n" + badPlain + "--A\r\n" + badHTML + "--A--\r\n"
	orig := mustParse(t, []byte(raw))
	p, out := bannerPart(t, raw)
	if mt, _ := p.MediaType(); mt != "multipart/mixed" || len(p.Children) != 2 {
		t.Fatalf("both refused: no banner part:\n%s", out)
	}
	alt := p.Children[1]
	for i := range orig.Children {
		if alt.IsMultipart() && i < len(alt.Children) && bytes.Equal(alt.Children[i].Body, orig.Children[i].Body) && !alt.Children[i].IsMultipart() {
			continue
		}
		t.Errorf("both refused: body %d changed:\n%s", i, out)
	}
	if b := findLeaf(p.Children[0], "text/html"); b == nil || !strings.Contains(string(b.DecodeBody()), banner.HTML) {
		t.Errorf("both refused: no html banner:\n%s", out)
	}
}

// A refused text/html body that is the root of a multipart/related (the
// first child, or the one start names, through a chain of relateds) is
// not wrapped alone, which would leave the related without its root:
// the outermost such related is wrapped whole, as mixed[related as it
// was, banner]. start still names a direct child of the related, that
// child is of the related's type, the cid reference resolves and the HTML
// is byte-identical.
func TestBannerWrapKeepsRelatedRoot(t *testing.T) {
	const html = "<html><body><p>caf\xff</p><img src=\"cid:i@x\"></body></html>\r\n"
	htmlPart := "Content-Type: text/html; charset=utf-8\r\nContent-ID: <h@x>\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + html
	png := "Content-Type: image/png\r\nContent-ID: <i@x>\r\nContent-Transfer-Encoding: base64\r\n\r\n" + pngB64 + "\r\n"
	related := func(params, b string, parts ...string) string {
		s := "Content-Type: multipart/related; boundary=" + b + params + "\r\n\r\n"
		for _, p := range parts {
			s += "--" + b + "\r\n" + p
		}
		return s + "--" + b + "--\r\n"
	}
	for what, rel := range map[string]string{
		"start":           related(`; type="text/html"; start="<h@x>"`, "R", htmlPart, png),
		"first child":     related(`; type="text/html"`, "R", htmlPart, png),
		"start not first": related(`; type="text/html"; start="<h@x>"`, "R", png, htmlPart),
		"nested":          related(`; type="multipart/related"`, "Q", related(`; type="text/html"; start="<h@x>"`, "R", htmlPart, png)),
	} {
		raw := "From: a@b.c\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n" +
			"Content-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n\r\nplain body\r\n--A\r\n" + rel + "--A--\r\n--M\r\n" +
			"Content-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" + pdfB64 + "\r\n--M--\r\n"
		res, out := rewrite(t, []byte(raw), Options{KeepInlineImages: true})
		if len(res.Attachments) != 1 {
			t.Fatalf("%s: attachments %d", what, len(res.Attachments))
		}
		p := mustParse(t, []byte(out))
		alt := p.Children[0]
		if mt, _ := alt.MediaType(); mt != "multipart/alternative" || len(alt.Children) != 2 {
			t.Fatalf("%s: alternative changed:\n%s", what, out)
		}
		if !strings.Contains(string(alt.Children[0].DecodeBody()), banner.Text) {
			t.Errorf("%s: no plain banner:\n%s", what, out)
		}
		view := alt.Children[1]
		if mt, _ := view.MediaType(); mt != "multipart/mixed" || len(view.Children) != 2 {
			t.Fatalf("%s: html view not wrapped:\n%s", what, out)
		}
		if mt, params := view.Children[1].MediaType(); mt != "text/html" || params["charset"] != "utf-8" ||
			!strings.Contains(string(view.Children[1].DecodeBody()), banner.HTML) {
			t.Errorf("%s: banner leaf:\n%s", what, out)
		}
		// Every related on the way down keeps start and type for its root.
		r := view.Children[0]
		for {
			mt, params := r.MediaType()
			if mt != "multipart/related" {
				t.Fatalf("%s: related not kept whole (%s):\n%s", what, mt, out)
			}
			i := relatedRootIndex(r)
			if s := params["start"]; s != "" && trimContentID(r.Children[i].Header.Get("Content-ID")) != trimContentID(s) {
				t.Fatalf("%s: start %s names no direct child:\n%s", what, s, out)
			}
			if rt, _ := r.Children[i].MediaType(); rt != params["type"] {
				t.Fatalf("%s: root %s, type %s:\n%s", what, rt, params["type"], out)
			}
			if rt, _ := r.Children[i].MediaType(); rt == "text/html" {
				if string(r.Children[i].Body)+"\r\n" != html {
					t.Errorf("%s: html changed: %q", what, r.Children[i].Body)
				}
				found := false
				for _, c := range r.Children {
					found = found || trimContentID(c.Header.Get("Content-ID")) == "i@x"
				}
				if !found {
					t.Errorf("%s: cid:i@x does not resolve:\n%s", what, out)
				}
				break
			}
			r = r.Children[i]
		}
	}
}

// Only a text part a view displays is wrapped: an inline text/html beside
// the plain body, which takes the banner, stays as it is, so the banner
// shows once. (A refused top-level body beside an inline text/plain: see
// TestBannerInEveryDisplayedView.)
func TestBannerWrapsOnlyDisplayedBodies(t *testing.T) {
	const okPlain = "Content-Type: text/plain; charset=us-ascii\r\n\r\nplain body\r\n"
	const odd = "Content-Type: text/html; charset=unknown-8bit\r\nContent-Disposition: inline\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<p>caf\xe9</p>\r\n"
	for what, c := range map[string]struct {
		parts      []string
		wrapped    int // index of the wrapped child of the root, or -1
		htmlBanner bool
	}{
		"inline html beside the body":        {[]string{okPlain, odd}, -1, false},
		"inline html in an inner mixed":      {[]string{okPlain, "Content-Type: multipart/mixed; boundary=N\r\n\r\n--N\r\n" + odd + "--N--\r\n"}, -1, false},
		"inline html in another alternative": {[]string{okPlain, "Content-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\n" + odd + "--A--\r\n"}, -1, false},
	} {
		raw := "From: a@b.c\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n"
		for _, p := range c.parts {
			raw += "--M\r\n" + p
		}
		raw += "--M\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" + pdfB64 + "\r\n--M--\r\n"
		orig := mustParse(t, []byte(raw))
		_, out := rewrite(t, []byte(raw), Options{})
		p := mustParse(t, []byte(out))
		if len(p.Children) != len(c.parts) {
			t.Fatalf("%s: banner part added:\n%s", what, out)
		}
		if n := strings.Count(decodedText(t, out), banner.Text); n != 1 {
			t.Errorf("%s: %d text banners:\n%s", what, n, out)
		}
		if got := strings.Contains(decodedText(t, out), banner.HTML); got != c.htmlBanner {
			t.Errorf("%s: html banner %v:\n%s", what, got, out)
		}
		for i := range c.parts {
			got, o := p.Children[i], orig.Children[i]
			if i == c.wrapped {
				if mt, _ := got.MediaType(); mt != "multipart/mixed" || len(got.Children) != 2 || !bytes.Equal(got.Children[0].Body, o.Body) {
					t.Errorf("%s: body %d not wrapped:\n%s", what, i, out)
				}
				continue
			}
			if o.IsMultipart() {
				got, o = findLeaf(got, "text/html"), findLeaf(o, "text/html")
			}
			if mt, _ := o.MediaType(); mt == "text/html" && (got == nil || got.IsMultipart() || !bytes.Equal(got.Body, o.Body)) {
				t.Errorf("%s: html part %d changed:\n%s", what, i, out)
			}
		}
	}
}

// clientShows reports whether a client preferring HTML (or plain text)
// picks p as an alternative: an HTML client takes the last alternative it
// can display (a text/plain or text/html leaf, or any multipart), a
// plain-text one the last that holds a text/plain body.
func clientShows(p *Part, html bool) bool {
	mt, _ := p.MediaType()
	if !p.IsMultipart() {
		if p.Disposition() == "attachment" {
			return false
		}
		return mt == "text/plain" || (html && mt == "text/html")
	}
	if html {
		return len(p.Children) > 0
	}
	for _, c := range p.Children {
		if clientShows(c, false) {
			return true
		}
	}
	return false
}

// clientView is the text a client preferring HTML (or plain text) shows
// for p: the last alternative it can show, the root of a related, the
// first child of a signed and every inline text part of a mixed.
func clientView(p *Part, html bool) string {
	mt, _ := p.MediaType()
	switch {
	case !p.IsMultipart():
		if p.Disposition() == "attachment" || !strings.HasPrefix(mt, "text/") {
			return ""
		}
		return string(p.DecodeBody()) + "\n"
	case mt == "multipart/alternative":
		for i := len(p.Children) - 1; i >= 0; i-- {
			if clientShows(p.Children[i], html) {
				return clientView(p.Children[i], html)
			}
		}
		return ""
	case mt == "multipart/related":
		return clientView(p.Children[relatedRootIndex(p)], html)
	case mt == "multipart/signed":
		return clientView(p.Children[0], html)
	}
	var sb strings.Builder
	for _, c := range p.Children {
		sb.WriteString(clientView(c, html))
	}
	return sb.String()
}

// The banner shows exactly once in the view of an HTML client and of a
// plain-text client, wherever the displayed body is: in a nested mixed or
// alternative, the root a related's start names, or refused beside an
// inline text part no view displays as the body (which is left alone).
func TestBannerInEveryDisplayedView(t *testing.T) {
	const okPlain = "Content-Type: text/plain; charset=us-ascii\r\n\r\nplain body\r\n"
	const okPlain2 = "Content-Type: text/plain; charset=us-ascii\r\n\r\nplain two\r\n"
	const okHTML = "Content-Type: text/html; charset=us-ascii\r\n\r\n<html><body><p>html body</p></body></html>\r\n"
	const badPlain = "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\ncaf\xff au lait\r\n"
	const badHTML = "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<html><body><p>caf\xff</p></body></html>\r\n"
	const calendar = "Content-Type: text/calendar; method=REQUEST; charset=utf-8\r\n\r\nBEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"
	const inlinePlain = "Content-Type: text/plain; charset=us-ascii\r\nContent-Disposition: inline\r\n\r\nnote\r\n"
	const pdfInline = "Content-Type: application/pdf; name=i.pdf\r\nContent-Disposition: inline; filename=i.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" + pdfB64 + "\r\n"
	const pdfAttach = "Content-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" + pdfB64 + "\r\n"
	n := 0
	multi := func(sub string, parts ...string) string {
		n++
		b := "B" + strconv.Itoa(n)
		s := "Content-Type: multipart/" + sub + "; boundary=" + b + "\r\n\r\n"
		for _, p := range parts {
			s += "--" + b + "\r\n" + p
		}
		return s + "--" + b + "--\r\n"
	}
	const resHTML = "Content-Type: text/html; charset=us-ascii\r\nContent-ID: <res@x>\r\n\r\n<html><body>resource</body></html>\r\n"
	const rootHTML = "Content-Type: text/html; charset=us-ascii\r\nContent-ID: <root@x>\r\n\r\n<html><body>root</body></html>\r\n"
	relStart := func() string {
		n++
		b := "R" + strconv.Itoa(n)
		return "Content-Type: multipart/related; boundary=" + b + "; type=\"text/html\"; start=\"<root@x>\"\r\n\r\n--" + b + "\r\n" +
			resHTML + "--" + b + "\r\n" + rootHTML + "--" + b + "--\r\n"
	}
	cases := []struct{ what, body string }{
		{"html refused in a nested mixed", multi("alternative", okPlain, multi("mixed", badHTML, pdfInline))},
		{"html refused first of a nested mixed with a second html", multi("mixed", multi("alternative", okPlain, multi("mixed", badHTML, pdfInline, okHTML)))},
		{"html refused in a nested alternative", multi("mixed", multi("alternative", okPlain, multi("alternative", okPlain2, badHTML)), pdfAttach)},
		{"related start names the second html", multi("mixed", multi("alternative", okPlain, relStart()), pdfAttach)},
		{"refused html beside an inline plain", multi("mixed", badHTML, inlinePlain, pdfAttach)},
		{"plain refused, html in a nested mixed", multi("mixed", multi("alternative", badPlain, multi("mixed", okHTML, pdfInline)), pdfAttach)},
		{"apple mail inline layout", multi("alternative", okPlain, multi("mixed", badHTML, pdfInline, okHTML))},
		{"nested alternative of one html", multi("mixed", multi("alternative", okPlain, multi("alternative", badHTML)), pdfAttach)},
		// LOW regression: the HTML view (the mixed, the last displayable
		// alternative) got no banner, findBodies took the html in the
		// mixed for not displayed and the plain alternative for the body.
		{"html after a calendar in the last alternative", multi("mixed", multi("alternative", okPlain, multi("mixed", calendar, okHTML)), pdfAttach)},
		{"alternative ends in a calendar", multi("mixed", multi("alternative", okPlain, okHTML, calendar), pdfAttach)},
		{"plain only in the first alternative", multi("mixed", multi("alternative", okPlain, multi("mixed", okHTML, calendar)), pdfAttach)},
		{"html-first alternative order", multi("mixed", multi("alternative", okHTML, okPlain), pdfAttach)},
	}
	for _, c := range cases {
		raw := "From: a@b.c\r\nMIME-Version: 1.0\r\n" + c.body
		res, out := rewrite(t, []byte(raw), Options{})
		if len(res.Attachments) == 0 {
			t.Fatalf("%s: no attachment extracted", c.what)
		}
		p := mustParse(t, []byte(out))
		for _, html := range []bool{true, false} {
			if got := strings.Count(clientView(p, html), "https://sec/d/x"); got != 1 {
				t.Errorf("%s: html client %v sees %d banners:\n%s", c.what, html, got, out)
			}
		}
		if c.what == "related start names the second html" {
			if strings.Contains(decodedText(t, out), "resource"+banner.HTML) || !strings.Contains(decodedText(t, out), "root"+banner.HTML) {
				t.Errorf("%s: banner not in the related root:\n%s", c.what, out)
			}
		}
		if c.what == "refused html beside an inline plain" && strings.Contains(decodedText(t, out), "note\r\n\r\n"+banner.Text) {
			t.Errorf("%s: banner in the inline plain:\n%s", c.what, out)
		}
	}
}

// A displayed body inside multipart/signed content is not changed (that
// would break the signature): the outermost signed is wrapped whole when
// the other body takes the banner, else a banner part is added.
func TestBannerKeepsSignedContent(t *testing.T) {
	const signed = "Content-Type: multipart/signed; boundary=S; protocol=\"application/pgp-signature\"\r\n\r\n--S\r\n" +
		"Content-Type: text/html; charset=us-ascii\r\n\r\n<html><body>signed</body></html>\r\n--S\r\n" +
		"Content-Type: application/pgp-signature\r\n\r\nsig\r\n--S--\r\n"
	raw := "From: a@b.c\r\nContent-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\n" +
		"Content-Type: text/plain; charset=us-ascii\r\n\r\nplain body\r\n--A\r\n" + signed + "--A--\r\n"
	orig := mustParse(t, []byte(raw))
	p, out := bannerPart(t, raw)
	for _, html := range []bool{true, false} {
		if got := strings.Count(clientView(p, html), "https://sec/d/x"); got != 1 {
			t.Errorf("html client %v sees %d banners:\n%s", html, got, out)
		}
	}
	view := p.Children[1]
	if mt, _ := view.MediaType(); mt != "multipart/mixed" || len(view.Children) != 2 {
		t.Fatalf("signed not wrapped:\n%s", out)
	}
	if !bytes.Contains([]byte(out), orig.Children[1].Raw) {
		t.Errorf("signed content changed:\n%s", out)
	}

	raw = "From: a@b.c\r\n" + signed
	p, out = bannerPart(t, raw)
	if mt, _ := p.MediaType(); mt != "multipart/mixed" || len(p.Children) != 2 || !strings.Contains(out, string(mustParse(t, []byte(raw)).Raw)) {
		t.Fatalf("signed root: no banner part or content changed:\n%s", out)
	}
}

// HTML rewritten to UTF-8 for the banner names utf-8 in its <meta>, not
// the charset it was in (Outlook's ks_c_5601-1987 here).
func TestBannerRewritesMetaCharset(t *testing.T) {
	euckr := "\xc7\xd1\xb1\xdb \xc5\xd8\xbd\xba\xc6\xae"
	han := "\xed\x95\x9c\xea\xb8\x80 \xed\x85\x8d\xec\x8a\xa4\xed\x8a\xb8"
	for what, head := range map[string]string{
		"http-equiv": `<meta http-equiv="Content-Type" content="text/html; charset=ks_c_5601-1987">`,
		"charset":    `<meta charset="ks_c_5601-1987">`,
		"both":       `<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=ks_c_5601-1987"><meta charset=ks_c_5601-1987>`,
	} {
		raw := "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n" +
			"Content-Type: text/html; charset=\"ks_c_5601-1987\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
			"<html><head>" + head + "<meta name=Generator content=\"Microsoft Word 15 (filtered medium)\"></head><body><p>" +
			euckr + "</p></body></html>\r\n--M--\r\n"
		p, out := bannerPart(t, raw)
		l := findLeaf(p, "text/html")
		if l == nil || len(p.Children) != 1 {
			t.Fatalf("%s: banner not in place:\n%s", what, out)
		}
		txt := string(l.DecodeBody())
		if strings.Contains(strings.ToLower(txt), "ks_c_5601") || metaCharset([]byte(txt)) != "utf-8" ||
			!strings.Contains(txt, han) || !strings.Contains(txt, banner.HTML) {
			t.Errorf("%s: %q", what, txt)
		}
	}
	if got := string(metaCharsetUTF8([]byte(strings.Repeat(" ", 1100) + `<meta charset="euc-kr">`))); !strings.Contains(got, "euc-kr") {
		t.Errorf("declaration past 1024 bytes rewritten: %q", got)
	}
}

// Vendor code-page labels htmlindex does not know read as the encoding
// they name (as in the Rust port).
func TestCharsetVendorAliases(t *testing.T) {
	for label, c := range map[string]struct{ in, want string }{
		"cp949":         {"\xc7\xd1", "한"},
		"ms949":         {"\xc7\xd1", "한"},
		"x-windows-949": {"\xc7\xd1", "한"},
		"UHC":           {"\xc7\xd1", "한"},
		"cp932":         {"\x82\xa0", "あ"},
		"cp936":         {"\xc4\xe3", "你"},
		"euc-cn":        {"\xc4\xe3", "你"},
		"cp950":         {"\xa4\xa4", "中"},
		"cp874":         {"\xa1", "ก"},
	} {
		got, err := ToUTF8(label, []byte(c.in))
		if err != nil || string(got) != c.want {
			t.Errorf("ToUTF8 %s: %q %v", label, got, err)
		}
		if got := CharsetReading(label, []byte(c.in)); string(got) != c.want {
			t.Errorf("CharsetReading %s: %q", label, got)
		}
	}
}

// No raw line of a banner part the gateway writes starts with a uuencode
// begin line, wherever the soft line breaks fall (a long attachment name
// in the banner).
func TestBannerLeavesHaveNoBeginLines(t *testing.T) {
	const okPlain = "Content-Type: text/plain; charset=us-ascii\r\n\r\nplain body\r\n"
	const okHTML = "Content-Type: text/html; charset=us-ascii\r\n\r\n<html><body><p>html body</p></body></html>\r\n"
	const badPlain = "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\ncaf\xe9\r\n"
	const badHTML = "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<p>caf\xe9</p>\r\n"
	for n := 0; n < 100; n++ {
		evil := strings.Repeat("A", n) + "begin 644 evil.exe"
		b := Banner{Text: evil, HTML: evil}
		for _, c := range [][2]string{{okPlain, badHTML}, {badPlain, okHTML}, {badPlain, badHTML}} {
			raw := "From: a@b.c\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\n" + c[0] + "--A\r\n" + c[1] + "--A--\r\n"
			root := mustParse(t, []byte(raw))
			InsertBanner(root, b)
			out, err := root.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(strings.ToLower(line), "begin") {
					t.Fatalf("%d: begin line:\n%s", n, out)
				}
			}
		}
	}
}
