package mimeproc

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// assertNoEncodedLines checks that nothing in the relayed message opens an
// embedded attachment in Thunderbird: no begin line in it as transmitted,
// nor in the decoded text of any text/plain leaf.
func assertNoEncodedLines(t *testing.T, what, out string) {
	t.Helper()
	if HasEncodedLine([]byte(out)) {
		t.Errorf("%s: begin line in the relayed message:\n%s", what, out)
	}
	p, err := Parse([]byte(out))
	if err != nil {
		t.Fatalf("%s: reparse: %v", what, err)
	}
	var walk func(*Part)
	walk = func(p *Part) {
		for _, c := range p.Children {
			walk(c)
		}
		if mt, _ := p.MediaType(); !p.IsMultipart() && mt == "text/plain" && HasEncodedLine(p.DecodeBody()) {
			t.Errorf("%s: begin line in the decoded text %q", what, p.DecodeBody())
		}
	}
	walk(p)
}

func attachmentWith(res *Result, data []byte) *Extracted {
	for _, a := range res.Attachments {
		if bytes.Equal(a.Data, data) {
			return a
		}
	}
	return nil
}

func signedText(hdr, body string) string {
	return "From: a@b.c\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n--B\r\n" + hdr + "\r\n" +
		body + "--B\r\nContent-Type: application/pgp-signature\r\n\r\n" + lf2crlf(pgpSig) + "\r\n--B--\r\n"
}

const mailHead = "From: a@example.com\nTo: b@example.org\nSubject: q\nMIME-Version: 1.0\n"

// A text/plain or untyped part with a uuencode transfer encoding is a file,
// even when its begin line has no name.
func TestUUTransferEncodingTextIsAttachment(t *testing.T) {
	for _, ct := range []string{"Content-Type: text/plain\n", ""} {
		for _, cte := range []string{"x-uuencode", "uuencode", "x-uue", "X-UUENCODE; x"} {
			for _, name := range []string{"", "evil.exe"} {
				what := ct + cte + " " + name
				hdr := ct + "Content-Transfer-Encoding: " + cte + "\n"
				raw := lf2crlf(mailHead + hdr + "\n" + uuencode(name, testExe))
				res, out, _ := extractText(t, raw, Options{})
				if len(res.Attachments) != 1 || !bytes.Equal(res.Attachments[0].Data, testExe) {
					t.Errorf("%s: not extracted: %+v", what, res)
				} else if name == "" && res.Attachments[0].Filename != "attachment.bin" {
					t.Errorf("%s: named %q", what, res.Attachments[0].Filename)
				}
				if strings.Contains(out, "begin 644") {
					t.Errorf("%s: relayed:\n%s", what, out)
				}
				if !hasEncodedText(mustParse(t, []byte(raw))) {
					t.Errorf("%s: hasEncodedText false", what)
				}
				// As a part of a multipart.
				mp := lf2crlf(mailHead + "Content-Type: multipart/mixed; boundary=M\n\n--M\nContent-Type: text/plain\n\nhi\n--M\n" + hdr + "\n" + uuencode(name, testExe) + "--M--\n")
				res, out, _ = extractText(t, mp, Options{})
				if attachmentWith(res, testExe) == nil || strings.Contains(out, "begin 644") {
					t.Errorf("%s (child): %+v\n%s", what, res, out)
				}
			}
		}
	}
	// Signed passthrough is refused for it.
	body := lf2crlf(uuencode("", testExe))
	if res, _, _ := extractText(t, signedText("Content-Transfer-Encoding: x-uuencode\r\n", body), Options{SignedPassthrough: true}); res.Skipped != "" || attachmentWith(res, testExe) == nil {
		t.Errorf("signed x-uuencode: %+v", res)
	}
}

// Thunderbird reads the begin lines of an untyped body as transmitted,
// whatever its transfer encoding: they are defanged there and the files
// quarantined, and the decoded text keeps what it was.
func TestRawBeginLinesUnderTransferEncoding(t *testing.T) {
	enc := uuencode("evil.exe", testExe)
	for _, ct := range []string{"", "Content-Type: text/plain\n"} {
		for _, cte := range []string{"base64", "Base64; x", "base64 (c)", "base64,"} {
			what := ct + cte
			raw := lf2crlf(mailHead + ct + "Content-Transfer-Encoding: " + cte + "\n\n" + enc)
			before := mustParse(t, []byte(raw)).DecodeBody()
			res, out, _ := extractText(t, raw, Options{})
			if a := attachmentWith(res, testExe); a == nil || a.Filename != "evil.exe" || res.Defanged == 0 {
				t.Errorf("%s: not quarantined: %+v", what, res)
			}
			assertNoEncodedLines(t, what, out)
			if after := mustParse(t, []byte(out)).DecodeBody(); !bytes.Equal(after, before) {
				t.Errorf("%s: decoded text changed: %q -> %q", what, before, after)
			}
			if !hasEncodedText(mustParse(t, []byte(raw))) {
				t.Errorf("%s: hasEncodedText false", what)
			}
		}
		for _, cte := range []string{"quoted-printable", "Quoted-Printable; x"} {
			// After a soft line break the decoded text has no begin line.
			what := ct + cte
			raw := lf2crlf(mailHead + ct + "Content-Transfer-Encoding: " + cte + "\n\nsee=\n" + enc + "bye\n")
			if HasEncodedLine(mustParse(t, []byte(raw)).DecodeBody()) {
				t.Fatalf("%s: test body has a decoded begin line", what)
			}
			res, out, body := extractText(t, raw, Options{})
			if a := attachmentWith(res, testExe); a == nil || a.Filename != "evil.exe" || res.Defanged != 1 {
				t.Errorf("%s: not quarantined: %+v", what, res)
			}
			assertNoEncodedLines(t, what, out)
			if !strings.HasPrefix(body, "see begin 644 evil.exe\r\n") || !strings.HasSuffix(body, "bye\r\n") {
				t.Errorf("%s: body %q", what, body)
			}
			if !hasEncodedText(mustParse(t, []byte(raw))) {
				t.Errorf("%s: hasEncodedText false", what)
			}
		}
	}
	// Not passed through signed.
	b64 := base64.StdEncoding.EncodeToString([]byte("hello\r\n"))
	for _, body := range []string{lf2crlf(enc), b64 + "\r\n" + lf2crlf(enc)} {
		res, out, _ := extractText(t, signedText("Content-Transfer-Encoding: base64\r\n", body), Options{SignedPassthrough: true})
		if res.Skipped != "" || attachmentWith(res, testExe) == nil {
			t.Errorf("signed: %+v", res)
		}
		assertNoEncodedLines(t, "signed", out)
	}
}

// Base64 is decoded as leniently as Thunderbird decodes it: no padding,
// or characters outside the alphabet, still reveal the begin line.
func TestBase64LenientBeginLines(t *testing.T) {
	text := "hi!\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n"
	enc := base64.StdEncoding.EncodeToString([]byte(text))
	for what, b := range map[string]string{
		"no padding": strings.TrimRight(enc, "="),
		"junk":       enc[:12] + "!" + enc[12:],
		"padding":    enc[:8] + "=" + enc[8:],
	} {
		raw := "From: a@b.c\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b + "\r\n"
		res, out, body := extractText(t, raw, Options{})
		if res.Defanged != 1 || len(res.Attachments) != 1 || res.Attachments[0].Filename != "evil.exe" || !strings.Contains(body, "\r\n begin 644 evil.exe") {
			t.Errorf("%s: %+v %q", what, res, body)
		}
		assertNoEncodedLines(t, what, out)
		if res, _, _ := extractText(t, signedText("Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n", b+"\r\n"), Options{SignedPassthrough: true}); res.Skipped != "" || res.Defanged != 1 {
			t.Errorf("%s: signed passthrough: %+v", what, res)
		}
	}
}

// A part of a multipart/digest without a Content-Type is message/rfc822
// (RFC 2046 5.1.5): an attached message, extracted as one.
func TestDigestChildIsMessage(t *testing.T) {
	raw := lf2crlf(`From: a@example.com
To: b@example.org
Subject: digest
MIME-Version: 1.0
Content-Type: multipart/digest; boundary=D

--D

From: x@example.com
Subject: inner
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=I

--I

hello
--I
Content-Type: application/x-msdownload; name=evil.exe
Content-Disposition: attachment; filename=evil.exe
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAA
--I--

--D
Content-Type: text/plain

typed text stays
--D--
`)
	p := mustParse(t, []byte(raw))
	if mt, _ := p.Children[0].MediaType(); mt != "message/rfc822" {
		t.Fatalf("digest child: %s", mt)
	}
	if mt, _ := p.Children[1].MediaType(); mt != "text/plain" {
		t.Fatalf("typed digest child: %s", mt)
	}
	if q, err := p.Children[0].Reparse(p.Children[0].Header); err != nil {
		t.Fatal(err)
	} else if mt, _ := q.MediaType(); mt != "message/rfc822" {
		t.Fatalf("reparsed digest child: %s", mt)
	}
	// Inside the attached message, an untyped part is text/plain again.
	inner, err := Parse(p.Children[0].DecodeBody())
	if err != nil {
		t.Fatal(err)
	}
	if mt, _ := inner.Children[0].MediaType(); mt != "text/plain" {
		t.Fatalf("part of the inner multipart/mixed: %s", mt)
	}

	res, out, body := extractText(t, raw, Options{})
	if strings.Contains(out, "evil.exe") || !hasName(res, "forwarded-message.eml") || len(res.Attachments) != 1 {
		t.Errorf("digest: %v\n%s", names(res), out)
	}
	if body != "typed text stays" {
		t.Errorf("typed part: %q", body)
	}
	// A blocked name inside it disables signed passthrough.
	blocked := func(n string) bool { return strings.HasSuffix(n, ".exe") }
	if anyBlockedOrConflicting(mustParse(t, []byte(raw)), Options{Blocked: blocked}) != true {
		t.Error("blocked name in a digest message not seen")
	}
}

func TestDecodeQPLenient(t *testing.T) {
	for in, want := range map[string]string{
		"a=3Db":          "a=b",
		"a=4a=4A":        "aJJ",
		"a=\r\nb":        "ab",
		"a=\nb":          "ab",
		"a= \t\r\nb":     "ab",
		"end=":           "end",
		"x=zz y=3":       "x=zz y=3",
		"x=\ry":          "xy", // "=" before a bare CR: a soft break
		"x= \ry":         "xy",
		"a  \r\nb\t\n":   "a\r\nb\n", // unencoded trailing white space
		"p\x0cq\x1b$B r": "p\x0cq\x1b$B r",
		"\xed\x95\x9c":   "\xed\x95\x9c",
	} {
		if got := string(decodeQPLenient([]byte(in))); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Quoted-printable is decoded to the end, whatever comes in it: the
// rewritten text keeps every line.
func TestQPRewriteKeepsText(t *testing.T) {
	for mid, kept := range map[string]string{
		"page\x0cbreak":                     "\r\npage\x0cbreak\r\n",
		"esc \x1b$B kanji":                  "\r\nesc \x1b$B kanji\r\n",
		"bare =\rcr":                        "\r\nbare cr\r\n",           // "=" before a bare CR: a soft break
		"x = \t":                            "\r\nx more important text", // a soft line break
		"raw \xed\x95\x9c\xea\xb8\x80 utf8": "\r\nraw \xed\x95\x9c\xea\xb8\x80 utf8\r\n",
	} {
		raw := "From: a@example.com\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
			"Meeting notes\r\nbegin 1400 sharp in room 3\r\n" + mid + "\r\nmore important text\r\nfinal line\r\n"
		res, out, body := extractText(t, raw, Options{})
		if res.Defanged != 1 {
			t.Errorf("%q: defanged %d", mid, res.Defanged)
		}
		for _, want := range []string{"Meeting notes\r\n begin 1400 sharp in room 3\r\n", "more important text\r\nfinal line\r\n", kept} {
			if !strings.Contains(body, want) {
				t.Errorf("%q: %q lost: %q", mid, want, body)
			}
		}
		assertNoEncodedLines(t, mid, out)
	}
	// A begin line after a control character is seen (signed passthrough).
	qp := "page\x0cbreak\r\nbegin 644 a.exe\r\n#35H*\r\nend\r\n"
	p := mustParse(t, []byte("Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"+qp))
	if !hasEncodedText(p) {
		t.Error("begin line after a form feed not seen")
	}
	if res, _, _ := extractText(t, signedText("Content-Transfer-Encoding: quoted-printable\r\n", qp), Options{SignedPassthrough: true}); res.Skipped != "" || res.Defanged != 1 {
		t.Errorf("signed: %+v", res)
	}
}

// Empty blocks do not use up the copies allowed per message.
func TestEmptyEncodedBlocksNotCounted(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxEncodedFiles+10; i++ {
		b.WriteString("begin 644 e.exe\nend\n")
	}
	b.WriteString(uuencode("real.exe", testExe))
	res, out, _ := extractText(t, "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n"+lf2crlf(b.String()), Options{})
	if res.Defanged != MaxEncodedFiles+11 || len(res.Attachments) != 1 || res.Attachments[0].Filename != "real.exe" || !bytes.Equal(res.Attachments[0].Data, testExe) {
		t.Errorf("%d defanged, %v", res.Defanged, names(res))
	}
	assertNoEncodedLines(t, "empty blocks", out)
}

// Begin lines that only the declared charset reveals are defanged in the
// text read in it (rewritten in UTF-8), also after the banner is added.
func TestCharsetRevealedBeginLines(t *testing.T) {
	utf16 := func(s string) []byte {
		var b []byte
		for _, c := range []byte(s) {
			b = append(b, c, 0)
		}
		return b
	}
	text := "hi\r\n" + lf2crlf(uuencode("evil.exe", testExe)) + "bye\r\n"
	raw := "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\nContent-Type: text/plain; charset=utf-16le\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString(utf16(text)) + "\r\n--M--\r\n"
	p := mustParse(t, []byte(raw))
	res, err := Extract(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if a := attachmentWith(res, testExe); a == nil || a.Filename != "evil.exe" || res.Defanged != 1 {
		t.Errorf("utf-16: %+v", res)
	}
	InsertBanner(p, Banner{Text: "banner", HTML: "<p>banner</p>"})
	out, err := p.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	assertNoEncodedLines(t, "utf-16", string(out))
	if got := decodedText(t, string(out)); !strings.Contains(got, "hi\r\n begin 644 evil.exe\r\n") || !strings.Contains(got, "bye\r\n") {
		t.Errorf("utf-16 text: %q", got)
	}

	// A line that reads "--M" (the enclosing boundary) after conversion
	// does not split the message when the text is re-encoded; neither
	// does an UTF-7 one, which is never converted.
	forged := "--M\r\nContent-Type: application/x-msdownload; name=evil.exe\r\n\r\nMZ\r\n"
	for what, part := range map[string]string{
		"utf-16": "Content-Type: text/plain; charset=utf-16le\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(utf16("hi\r\n"+forged)) + "\r\n",
		"utf-7":  "Content-Type: text/plain; charset=utf-7\r\n\r\nhi\r\n+AC0ALQ-M\r\nContent-Type: application/x-msdownload; name=evil.exe\r\n\r\nMZ\r\n+AGI-egin 644 evil.exe\r\n#35H*\r\nend\r\n",
	} {
		p := mustParse(t, []byte("From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n"+part+"--M--\r\n"))
		if _, err := Extract(p, Options{}); err != nil {
			t.Fatal(err)
		}
		InsertBanner(p, Banner{Text: "banner", HTML: "<p>banner</p>"})
		out, err := p.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		re := mustParse(t, out)
		var walk func(*Part)
		walk = func(q *Part) {
			for _, c := range q.Children {
				walk(c)
			}
			if !q.IsMultipart() && len(q.Filenames()) > 0 {
				t.Errorf("%s: forged part %q in\n%s", what, q.Filenames(), out)
			}
		}
		walk(re)
		assertNoEncodedLines(t, what, string(out))
	}
}

// The quoted-printable encoder never starts a line with '-' or a begin
// line; the text is unchanged.
func TestEncodeQPSafeLineStarts(t *testing.T) {
	for _, s := range []string{
		"--M\r\nx\r\n-- \r\n",
		strings.Repeat("a", 70) + "begin 644 evil.exe\r\n",
		strings.Repeat("a", 75) + "--M--\r\n",
		strings.Repeat("b", 73) + "(This file must be converted with BinHex 4.0)\r\n",
	} {
		enc := encodeQP([]byte(s))
		forEachLine(enc, func(line []byte, _ int) bool {
			if k, _ := encodedBegin(line); k != 0 || bytes.HasPrefix(line, []byte("-")) {
				t.Errorf("%q: line %q", s, line)
			}
			return true
		})
		if got := string(decodeQPLenient(enc)); got != s {
			t.Errorf("%q: decodes to %q", s, got)
		}
	}
}
