package mimeproc

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// testExe is a small "executable" used as uuencode / yEnc payload.
var testExe = []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8" + strings.Repeat("payload ", 12))

// lf2crlf turns LF line endings into CRLF.
func lf2crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

// extractText runs Extract on raw and returns the result, the relayed
// message and the decoded body of its first text/plain leaf.
func extractText(t *testing.T, raw string, opts Options) (*Result, string, string) {
	t.Helper()
	p := mustParse(t, []byte(raw))
	res, err := Extract(p, opts)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	out, err := p.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	var walk func(*Part) bool
	walk = func(p *Part) bool {
		if p.IsMultipart() {
			for _, c := range p.Children {
				if walk(c) {
					return true
				}
			}
			return false
		}
		if mt, _ := p.MediaType(); mt == "text/plain" {
			body = string(p.DecodeBody())
			return true
		}
		return false
	}
	walk(p)
	return res, string(out), body
}

// defanged is text with DefangPrefix in front of every line starting with
// one of the given begin lines.
func defanged(text string, begins ...string) string {
	for _, b := range begins {
		text = strings.ReplaceAll(text, "\n"+b, "\n"+DefangPrefix+b)
		if strings.HasPrefix(text, b) {
			text = DefangPrefix + text
		}
	}
	return text
}

// lowerShift moves every uuencoded character in ' '..'?' up by 64 to the
// lowercase range: Thunderbird's DEC(c) = (c - ' ') & 077 decodes it the
// same.
func lowerShift(line string) string {
	b := []byte(line)
	for i, c := range b {
		if c > ' ' && c < '@' {
			b[i] = c + 64
		}
	}
	return string(b)
}

// uuShifted is uuencode(name, data) with every data line lowercase-shifted.
func uuShifted(name string, data []byte) string {
	lines := strings.SplitAfter(uuencode(name, data), "\n")
	for i := 1; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "end") && lines[i] != "" {
			lines[i] = lowerShift(lines[i])
		}
	}
	return strings.Join(lines, "")
}

// uuVariants returns uuencode(name, data) as variants Thunderbird still
// decodes to data: blank, zero-length and junk lines, trailing characters,
// no end line, lowercase-shifted data.
func uuVariants(name string, data []byte) map[string]string {
	lines := strings.SplitAfter(uuencode(name, data), "\n")
	with := func(i int, l string) string {
		return strings.Join(lines[:i], "") + l + strings.Join(lines[i:], "")
	}
	trailing := append([]string(nil), lines...)
	trailing[1] = strings.TrimSuffix(trailing[1], "\n") + " x\n"
	return map[string]string{
		"plain":         uuencode(name, data),
		"blank line":    with(1, "\n"),
		"trailing":      strings.Join(trailing, ""),
		"zero-length":   with(1, "`\n"),
		"blank+zero":    with(1, "\n`\n\n"),
		"no end line":   strings.TrimSuffix(with(1, "\n"), "`\nend\n"),
		"END cut here":  strings.Replace(with(1, "\n"), "`\nend\n", "END------- Cut Here-----\n", 1),
		"lowercase pad": strings.ReplaceAll(with(1, "\n"), "`", " "),
		"lowercase":     uuShifted(name, data),
	}
}

func TestDefangEncodedLines(t *testing.T) {
	for in, want := range map[string]string{
		"hi\nbegin 644 a.exe\n#35H*\nend\n":                       "hi\n begin 644 a.exe\n#35H*\nend\n",
		"begin 0600 Monday.\r\nok\r\n":                            " begin 0600 Monday.\r\nok\r\n",
		"begin\t644\tx\n":                                         " begin\t644\tx\n",
		"begin  0755 \n":                                          " begin  0755 \n",
		"a\rbegin 644 x\r\n":                                      "a\r begin 644 x\r\n", // bare CR ends a line
		"=ybegin line=128 size=2 name=a\nxx\n":                    " =ybegin line=128 size=2 name=a\nxx\n",
		"=ybegin of the story\n":                                  " =ybegin of the story\n",
		"(This file must be converted with BinHex":                " (This file must be converted with BinHex",
		"x\n(This file must be converted with BinHex 5.0)\n:a:\n": "x\n (This file must be converted with BinHex 5.0)\n:a:\n",
		// Not at column 0, or not Thunderbird's form: unchanged.
		"We begin 644 tests.\n": "We begin 644 tests.\n",
		" begin 644 x\n":        " begin 644 x\n",
		"begin 64 x\nbegin 77777 x\nbegin 644\nbeginning 644 x\nbegin 6448x\n": "begin 64 x\nbegin 77777 x\nbegin 644\nbeginning 644 x\nbegin 6448x\n",
		"=ybegin\n": "=ybegin\n",
		"see (This file must be converted with BinHex 4.0)\n": "see (This file must be converted with BinHex 4.0)\n",
	} {
		got, n := DefangEncodedLines([]byte(in), DefangPrefix)
		if string(got) != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
		if (n > 0) != (in != want) || HasEncodedLine([]byte(in)) != (n > 0) {
			t.Errorf("%q: %d lines", in, n)
		}
		if again, m := DefangEncodedLines(got, DefangPrefix); m != 0 || string(again) != string(got) {
			t.Errorf("%q: defanged text still has begin lines", in)
		}
	}
}

// A uuencode / yEnc / BinHex begin line in a kept text part is defanged in
// place, the rest of the body is byte-identical (after the transfer
// encoding, which is kept, as is the charset), and a decoded copy is
// extracted.
func TestEmbeddedFileDefangedAndCopied(t *testing.T) {
	text := "Hello,\n\nsee below.\n\n" + uuencode("invoice.exe", testExe) + "bye\n"
	want := lf2crlf(defanged(text, "begin 644 invoice.exe"))
	for _, cte := range []string{"", "7bit", "8bit", "quoted-printable", "base64"} {
		body := lf2crlf(text)
		hdr := "From: a@b.c\r\nContent-Type: text/plain; charset=iso-8859-1\r\n"
		switch cte {
		case "quoted-printable":
			body = string(encodeQP([]byte(body)))
		case "base64":
			body = base64.StdEncoding.EncodeToString([]byte(body)) + "\r\n"
		}
		if cte != "" {
			hdr += "Content-Transfer-Encoding: " + cte + "\r\n"
		}
		res, out, got := extractText(t, hdr+"\r\n"+body, Options{})
		if got != want {
			t.Errorf("%s: body\n%q\nwant\n%q", cte, got, want)
		}
		if cte == "" || cte == "7bit" || cte == "8bit" {
			if !strings.HasSuffix(out, "\r\n\r\n"+want) {
				t.Errorf("%s: raw body not byte-identical:\n%s", cte, out)
			}
		}
		if !strings.Contains(out, "charset=iso-8859-1") || (cte != "" && !strings.Contains(out, "Content-Transfer-Encoding: "+cte)) {
			t.Errorf("%s: headers changed:\n%s", cte, out)
		}
		if res.Defanged != 1 || len(res.Attachments) != 1 || res.Attachments[0].Filename != "invoice.exe" ||
			string(res.Attachments[0].Data) != string(testExe) {
			t.Errorf("%s: %+v", cte, res)
		}
	}

	// yEnc and BinHex.
	for _, c := range []struct{ block, begin, name string }{
		{yencode("evil.exe", testExe), "=ybegin ", "evil.exe"},
		{"=ybegin size=6 name=evil.exe\n" + strings.Split(yencode("x", testExe), "\n")[1] + "\n=yend\n", "=ybegin ", "evil.exe"},
		{"(This file must be converted with BinHex 4.0)\n\n:$f*TEQKPH#jdCA0d,R0TG!:\n", "(This file", "attachment.hqx"},
	} {
		text := "see below\n" + c.block + "thanks\n"
		res, _, got := extractText(t, "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n"+lf2crlf(text), Options{})
		if want := lf2crlf(defanged(text, c.begin)); got != want {
			t.Errorf("%q: body %q, want %q", c.block, got, want)
		}
		if len(res.Attachments) != 1 || res.Attachments[0].Filename != c.name || res.Defanged != 1 {
			t.Errorf("%q: %+v", c.block, res)
		}
	}

	// A part without a Content-Type is text/plain; HTML is left alone.
	res, _, got := extractText(t, "From: a@b.c\r\n\r\nsee\r\nbegin 644 evil.exe\r\n#35H*\r\nend\r\n", Options{})
	if got != "see\r\n begin 644 evil.exe\r\n#35H*\r\nend\r\n" || len(res.Attachments) != 1 {
		t.Errorf("no Content-Type: %q %+v", got, res)
	}
	html := "From: a@b.c\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\nbegin 644 invoice.exe\r\n#35H*\r\nend\r\n"
	if res, out, _ := extractText(t, html, Options{}); res.Defanged != 0 || len(res.Attachments) != 0 || !strings.HasSuffix(out, "\r\nbegin 644 invoice.exe\r\n#35H*\r\nend\r\n") {
		t.Errorf("html changed: %+v\n%s", res, out)
	}
	// format=flowed: two spaces, one of them space-stuffing.
	if _, _, got := extractText(t, "From: a@b.c\r\nContent-Type: text/plain; format=flowed\r\n\r\nbegin 644 a.exe\r\n#35H*\r\nend\r\n", Options{}); got != "  begin 644 a.exe\r\n#35H*\r\nend\r\n" {
		t.Errorf("flowed: %q", got)
	}
	// An x-uuencode transfer encoding is a named attachment, decoded.
	p := mustParse(t, []byte("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n"+lf2crlf(uuencode("evil.exe", testExe))))
	if p.Filename() != "evil.exe" || !hasExt(p.Filenames(), ".exe") || string(p.DecodeBody()) != string(testExe) {
		t.Errorf("x-uuencode: %q %q %q", p.Filename(), p.Filenames(), p.DecodeBody())
	}
}

// Names and data that slipped past the old "is this real uuencode" guess
// are defanged, and the copy carries the name Windows would save.
func TestThunderbirdBypassesDefangedAndExtracted(t *testing.T) {
	for raw, want := range map[string]string{
		"invoice.exe .":       "invoice.exe",
		"invoice.exe. .":      "invoice.exe",
		"evil.exe .":          "evil.exe",
		"evil.html .":         "evil.html",
		"evil.exe . ":         "evil.exe",
		"x.library-ms":        "x.library-ms",
		"a.settingcontent-ms": "a.settingcontent-ms",
		"Q4 report.url":       "Q4 report.url",
		"my file.xll":         "my file.xll",
		"my page.mht":         "my page.mht",
	} {
		for variant, block := range uuVariants(raw, testExe) {
			text := "Hello,\n\n" + block + "\nbye\n"
			res, _, got := extractText(t, "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n"+lf2crlf(text), Options{})
			if wantBody := lf2crlf(defanged(text, "begin 644 ")); got != wantBody {
				t.Errorf("%q %s: body %q", raw, variant, got)
			}
			if len(res.Attachments) != 1 || res.Attachments[0].Filename != want ||
				!strings.HasPrefix(string(res.Attachments[0].Data), string(testExe)) {
				t.Errorf("%q %s: %+v", raw, variant, res.Attachments)
			}
		}
	}
	// A NUL in the name (quoted-printable "=00") is dropped.
	qp := "From: a@b.c\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nsee\r\nbegin=20644 evil.exe=00\r\n#35H*\r\nend\r\n"
	res, _, got := extractText(t, qp, Options{})
	if !strings.Contains(got, "\r\n begin 644 evil.exe\x00\r\n") || len(res.Attachments) != 1 || res.Attachments[0].Filename != "evil.exe" {
		t.Errorf("qp NUL: %q %+v", got, res.Attachments)
	}
	// Lowercase-shifted data decodes as Thunderbird decodes it.
	if fs := EncodedFiles([]byte(uuShifted("a.exe", testExe))); len(fs) != 1 || string(fs[0].Data) != string(testExe) {
		t.Errorf("lowercase: %+v", fs)
	}
}

// Prose that happens to look like a begin line costs one indented line:
// nothing else in the body changes and the message is not quarantined.
func TestProseBeginLineOnlyIndented(t *testing.T) {
	for _, c := range []struct{ text, begin string }{
		{"Hi team,\n\nThe meeting will\nbegin 1400 sharp.\n------\nAgenda:\n1. Budget\n2. Hiring\n\n-- \nKim Minsu\n", "begin 1400 sharp."},
		{"We will\nbegin 2026 strong.\nPlease review the plan.\n", "begin 2026 strong."},
		{"Classes\nbegin 0600 Monday.\n", "begin 0600 Monday."},
		{"Attached:\nbegin 2026 report.pdf\nThanks\n", "begin 2026 report.pdf"},
	} {
		res, _, got := extractText(t, "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n"+lf2crlf(c.text), Options{})
		if want := lf2crlf(defanged(c.text, c.begin)); got != want {
			t.Errorf("%q: body %q, want %q", c.begin, got, want)
		}
		if res.Defanged != 1 {
			t.Errorf("%q: %+v", c.begin, res)
		}
		for _, a := range res.Attachments {
			if a.Filename == "original-message.eml" || len(a.Data) == 0 {
				t.Errorf("%q: %+v", c.begin, a)
			}
		}
	}
	// Ordinary text is not touched at all.
	for _, s := range []string{"We begin 644 tests tomorrow.\nThe end\n", "  begin 644 x\n", "begin 12 things\n"} {
		raw := "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n" + lf2crlf(s)
		if res, out, _ := extractText(t, raw, Options{}); res.Defanged != 0 || len(res.Attachments) != 0 || out != raw {
			t.Errorf("%q changed: %+v\n%s", s, res, out)
		}
	}
}

// A signed message with such a line is not passed through: the line must
// be defanged, which removes the signature.
func TestSignedPassthroughRefusedForEncodedLines(t *testing.T) {
	signed := func(body string) string {
		return "From: a@b.c\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n" +
			body + "--B\r\nContent-Type: application/pgp-signature\r\n\r\n" + lf2crlf(pgpSig) + "\r\n--B--\r\n"
	}
	opts := Options{SignedPassthrough: true}
	if res, _, _ := extractText(t, signed("hello\r\nWe begin 644 tests.\r\n"), opts); res.Skipped != "signed" {
		t.Fatalf("plain signed mail not passed through: %+v", res)
	}
	for _, line := range []string{"begin 644 evil.exe\r\n#35H*\r\nend", "begin 0600 Monday.", "=ybegin line=128 size=2 name=a.txt\r\nxx\r\n=yend", "(This file must be converted with BinHex 4.0)\r\n:abc:"} {
		res, out, got := extractText(t, signed("see\r\n"+line+"\r\n"), opts)
		if res.Skipped != "" || !res.SignatureRemoved || res.Defanged != 1 || !strings.Contains(got, "see\r\n "+strings.SplitN(line, "\r\n", 2)[0]) {
			t.Errorf("%q: %+v %q", line, res, got)
		}
		if strings.Contains(out, "multipart/signed") {
			t.Errorf("%q: signature kept:\n%s", line, out)
		}
	}
}

// More embedded blocks than MaxEncodedFiles per message: the rest of the
// text goes, undecoded, into one blob; every begin line is defanged.
func TestEncodedCopiesAreCapped(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxEncodedFiles+10; i++ {
		b.WriteString(uuencode("a.exe", []byte("MZ")))
	}
	res, _, got := extractText(t, "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n"+lf2crlf(b.String()), Options{})
	if res.Defanged != MaxEncodedFiles+10 || strings.Contains(got, "\r\nbegin") {
		t.Fatalf("defanged %d", res.Defanged)
	}
	if len(res.Attachments) != MaxEncodedFiles+1 || res.Attachments[MaxEncodedFiles].Filename != OverflowEncodedName ||
		strings.Count(string(res.Attachments[MaxEncodedFiles].Data), "begin 644") != 10 {
		t.Fatalf("%d attachments", len(res.Attachments))
	}
}

// yEnc variants and several blocks in one text decode as Thunderbird
// decodes them.
func TestEncodedFilesDecoding(t *testing.T) {
	enc := strings.TrimPrefix(yencode("evil.exe", testExe), "=ybegin line=128 size=9 name=evil.exe\n")
	for _, begin := range []string{
		"=ybegin line=128 size=6 name=evil.exe",
		"=ybegin size=6 name=evil.exe",
		"=ybegin part=1 line=128 size=6 name=evil.exe",
		"=ybegin line=128 size=6",
	} {
		fs := EncodedFiles([]byte("see below\n" + begin + "\n" + enc))
		if len(fs) != 1 || fs[0].Kind != EncodedYEnc || string(fs[0].Data) != string(testExe) {
			t.Errorf("yEnc %q: %+v", begin, fs)
		}
	}
	if fs := EncodedFiles([]byte("begin 644 a.exe\n#35H*\nend\ntext\nbegin 644 b.exe\n\ncsuHj\nend\n")); len(fs) != 2 || fs[1].Name != "b.exe" || string(fs[1].Data) != "MZ\n" {
		t.Errorf("two blocks: %+v", fs)
	}
	if fs := EncodedFiles([]byte("begin 644 a\n#35H*trailing junk\n\n`\nend\n")); len(fs) != 1 || string(fs[0].Data) != "MZ\n" {
		t.Errorf("trailing: %+v", fs)
	}
}

// Extra uuencode blocks in uuencode-CTE parts share the message's
// MaxEncodedFiles: the blocks beyond the budget go, undecoded, into the one
// overflow blob, and that, with the parts beyond MaxAttachments, into the last
// attachment.
func TestUUTransferExtraBlocksShareMessageBudget(t *testing.T) {
	block := "begin 644 a\r\n!80``\r\n`\r\nend\r\n"
	const parts, blocks = 9000, 65
	var b strings.Builder
	b.WriteString("From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n")
	body := strings.Repeat(block, blocks)
	for i := 0; i < parts; i++ {
		b.WriteString("--M\r\nContent-Type: a/b\r\nContent-Transfer-Encoding: x-uue\r\n\r\n" + body)
	}
	b.WriteString("--M--\r\n")
	res, _, _ := extractText(t, b.String(), Options{})
	last := res.Attachments[len(res.Attachments)-1]
	if n, overflow := len(res.Attachments), bytes.Count(last.Data, []byte("----- "+OverflowEncodedName)); n != MaxAttachments || last.Filename != OverflowName || overflow != 1 {
		t.Fatalf("%d attachments, last %q, %d overflow blobs", n, last.Filename, overflow)
	}
}

// The budget is per message, whatever kind of text or part holds the
// blocks: the quarantined objects stay bounded by the parts themselves
// plus MaxEncodedFiles plus one overflow blob.
func TestQuarantinedObjectsPerMessageBounded(t *testing.T) {
	block := uuencode("x.exe", []byte("MZ x"))
	many := lf2crlf(strings.Repeat(block, MaxEncodedFiles+3))
	var b strings.Builder
	b.WriteString("From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n")
	leaves := 0
	for i := 0; i < 20; i++ {
		b.WriteString("--M\r\nContent-Type: text/plain\r\n\r\n" + many)
		b.WriteString("--M\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n" + many)
		b.WriteString("--M\r\nContent-Type: multipart/signed; boundary=S" + strings.Repeat("x", i) +
			"; protocol=\"application/pgp-signature\"\r\n\r\n--S" + strings.Repeat("x", i) +
			"\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: x-uue\r\n\r\n" + many +
			"--S" + strings.Repeat("x", i) + "\r\nContent-Type: application/pgp-signature\r\n\r\n" + lf2crlf(pgpSig) +
			"\r\n--S" + strings.Repeat("x", i) + "--\r\n")
		leaves += 2
	}
	b.WriteString("--M--\r\n")
	res, _, _ := extractText(t, b.String(), Options{})
	if n := len(res.Attachments); n > leaves+MaxEncodedFiles+1 || n < leaves {
		t.Fatalf("%d attachments for %d extracted leaves", n, leaves)
	}
	if o := res.Attachments[len(res.Attachments)-1]; o.Filename != OverflowEncodedName {
		t.Fatalf("no overflow blob last: %q", o.Filename)
	}
	// A single part holding only its own file adds nothing beyond itself,
	// even with the budget spent.
	single := "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\nContent-Type: text/plain\r\n\r\n" + many +
		"--M\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: x-uue\r\n\r\n" + lf2crlf(block) + "--M--\r\n"
	res, _, _ = extractText(t, single, Options{})
	overflow := res.Attachments[len(res.Attachments)-1]
	if len(res.Attachments) != MaxEncodedFiles+2 || overflow.Filename != OverflowEncodedName ||
		strings.Count(string(overflow.Data), "begin 644") != 3 {
		t.Fatalf("%d attachments %q", len(res.Attachments), names(res))
	}
}
