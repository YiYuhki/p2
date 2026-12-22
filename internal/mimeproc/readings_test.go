package mimeproc

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func hasExt(names []string, ext string) bool {
	for _, n := range names {
		if strings.HasSuffix(strings.ToLower(n), ext) {
			return true
		}
	}
	return false
}

// Regression (b0079c3): an encoded word whose bytes start with FF FE / FE FF
// was read as UTF-16 (a BOM won over the declared charset), so
// "ÿþevil.exe" in windows-1252, as clients show it, became CJK garbage and
// escaped the blocked-extension check.
func TestEncodedWordFilenameBOMNotUTF16(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	for _, tc := range []struct{ cs, prefix, want string }{
		{"windows-1252", "\xff\xfe", "ÿþevil.exe"},
		{"windows-1252", "\xfe\xff", "þÿevil.exe"},
		{"iso-8859-1", "\xff\xfe", "ÿþevil.exe"},
		{"euc-kr", "\xff\xfe", ""},
		{"euc-kr", "\xfe\xff", ""},
		{"shift_jis", "\xff\xfe", ""},
		{"shift_jis", "\xfe\xff", ""},
		{"utf-8", "\xef\xbb\xbf", ""},
	} {
		word := "=?" + tc.cs + "?B?" + b64([]byte(tc.prefix+"evil.exe")) + "?="
		for _, hdr := range []string{
			"Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"" + word + "\"\r\n",
			"Content-Type: application/octet-stream; name=\"" + word + "\"\r\n",
		} {
			p := mustParse(t, []byte(hdr+"Content-Transfer-Encoding: base64\r\n\r\nTVqQAAMAAAAEAAAA\r\n"))
			names := p.Filenames()
			if !hasExt(names, ".exe") {
				t.Errorf("%s %q: names %q lack .exe", tc.cs, tc.prefix, names)
			}
			if tc.want != "" && p.Filename() != tc.want {
				t.Errorf("%s %q: Filename %q, want %q", tc.cs, tc.prefix, p.Filename(), tc.want)
			}
			blocked := func(n string) bool { return strings.HasSuffix(strings.ToLower(n), ".exe") }
			if !anyBlockedOrConflicting(p, Options{Blocked: blocked}) {
				t.Errorf("%s %q: blocked name not seen by the rewriter", tc.cs, tc.prefix)
			}
		}
	}
	// Bodies keep BOM precedence.
	if out, err := ToUTF8("windows-1252", []byte("\xff\xfea\x00")); err != nil || string(out) != "a" {
		t.Errorf("body BOM: %q %v", out, err)
	}
}

// RFC 2231 values in a charset Go's mime package does not decode (and
// continuations) are read in their declared charset and plainly.
func TestRFC2231FilenameReadings(t *testing.T) {
	for _, cd := range []string{
		"attachment; filename*=windows-1252''%FF%FEevil.exe",
		"attachment; filename*0*=windows-1252''%FF%FEev; filename*1=il.exe",
		"attachment; filename*0*=euc-kr''%FE%FFev; filename*1*=il%2Eexe",
	} {
		p := mustParse(t, []byte("Content-Type: application/octet-stream\r\nContent-Disposition: "+cd+"\r\n\r\nx\r\n"))
		if names := p.Filenames(); !hasExt(names, ".exe") {
			t.Errorf("%s: names %q lack .exe", cd, names)
		}
	}
	p := mustParse(t, []byte("Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*0*=windows-1252''%FF%FEev; filename*1=il.exe\r\n\r\nx\r\n"))
	found := false
	for _, n := range p.Filenames() {
		found = found || n == "ÿþevil.exe"
	}
	if !found {
		t.Errorf("declared-charset reading missing: %q", p.Filenames())
	}
}

// Every text decode adds the plain readings: NULs dropped, BOMs and
// declared charsets ignored.
func TestDecodeTextPlainReadings(t *testing.T) {
	utf16ascii := []byte("k\x00i\x00m\x00,\x009\x000\x00")
	if got := DecodeText("", utf16ascii); !strings.Contains(got, "kim,90") {
		t.Errorf("no charset: %q", got)
	}
	if got := DecodeText("utf-16le", utf16ascii); !strings.Contains(got, "kim,90") {
		t.Errorf("utf-16le: %q", got)
	}
	// A BOM a viewer ignores: the bytes after it as they are.
	if got := DecodeText("", []byte("\xfe\xffrrn 900101")); !strings.Contains(got, "rrn 900101") {
		t.Errorf("BOM: %q", got)
	}
	// Same bytes twice are one reading.
	if got := DecodeText("utf-8", []byte("plain")); got != "plain" {
		t.Errorf("ascii: %q", got)
	}
	if got := DecodeHeaderAll("=?utf-16le?B?" + base64.StdEncoding.EncodeToString([]byte("\xff\xfer\x00r\x00n\x00")) + "?="); !strings.Contains(got, "rrn") {
		t.Errorf("header: %q", got)
	}
}

func uuencode(name string, data []byte) string {
	var b strings.Builder
	b.WriteString("begin 644 " + name + "\n")
	enc := func(v byte) byte {
		if v == 0 {
			return '`'
		}
		return v + ' '
	}
	for len(data) > 0 {
		n := min(len(data), 45)
		chunk := append([]byte(nil), data[:n]...)
		data = data[n:]
		for len(chunk)%3 != 0 {
			chunk = append(chunk, 0)
		}
		b.WriteByte(enc(byte(n)))
		for i := 0; i < len(chunk); i += 3 {
			c0, c1, c2 := chunk[i], chunk[i+1], chunk[i+2]
			b.WriteByte(enc(c0 >> 2))
			b.WriteByte(enc((c0<<4 | c1>>4) & 0x3f))
			b.WriteByte(enc((c1<<2 | c2>>6) & 0x3f))
			b.WriteByte(enc(c2 & 0x3f))
		}
		b.WriteByte('\n')
	}
	b.WriteString("`\nend\n")
	return b.String()
}

func yencode(name string, data []byte) string {
	var b strings.Builder
	b.WriteString("=ybegin line=128 size=" + strings.Repeat("9", 1) + " name=" + name + "\n")
	for _, c := range data {
		e := c + 42
		switch e {
		case 0, '\n', '\r', '=':
			b.WriteByte('=')
			e += 64
		}
		b.WriteByte(e)
	}
	b.WriteString("\n=yend size=9\n")
	return b.String()
}

func TestEncodedFiles(t *testing.T) {
	payload := []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xffname,rrn\nkim,900101-1234567\n" + strings.Repeat("x", 100))
	text := "Hello,\n\nplease find it below.\n\n" + uuencode("evil.exe", payload) + "\nbye\n"
	fs := EncodedFiles([]byte(text))
	if len(fs) != 1 || fs[0].Name != "evil.exe" || string(fs[0].Data) != string(payload) {
		t.Fatalf("uuencode: %+v", fs)
	}
	if !HasEncodedFile([]byte(text)) {
		t.Fatal("uuencode block not detected")
	}
	fs = EncodedFiles([]byte("hi\n" + yencode("evil.exe", payload)))
	if len(fs) != 1 || fs[0].Name != "evil.exe" || string(fs[0].Data) != string(payload) {
		t.Fatalf("yEnc: %+v", fs)
	}
	for _, s := range []string{
		"We begin 644 tests tomorrow.\nThe end\n",
		"begin 644 lines of text\nThis is just prose that follows, nothing encoded.\nend\n",
		"begin\nend\n",
		"=ybegin of the story\n",
	} {
		if HasEncodedFile([]byte(s)) || len(EncodedFiles([]byte(s))) != 0 {
			t.Errorf("ordinary text detected as an encoded file: %q", s)
		}
	}
}

// A text body embedding a uuencoded / yEnc file is shown as an attachment
// by Thunderbird but cannot be detached: Extract asks for whole-message
// quarantine. An x-uuencode transfer encoding is decoded and named.
func TestExtractEmbeddedEncodedFile(t *testing.T) {
	exe := []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8")
	for _, body := range []string{uuencode("evil.exe", exe), yencode("evil.exe", exe)} {
		raw := "From: a@b.c\r\nContent-Type: text/plain\r\n\r\nsee below\r\n\r\n" + strings.ReplaceAll(body, "\n", "\r\n")
		if _, err := Extract(mustParse(t, []byte(raw)), Options{}); !errors.Is(err, ErrEmbeddedFile) {
			t.Errorf("want ErrEmbeddedFile, got %v", err)
		}
		mp := "From: a@b.c\r\nContent-Type: multipart/alternative; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n" +
			"Content-Transfer-Encoding: quoted-printable\r\n\r\n" + strings.ReplaceAll(strings.ReplaceAll(body, "=", "=3D"), "\n", "\r\n") +
			"\r\n--B\r\nContent-Type: text/html\r\n\r\n<p>see below</p>\r\n--B--\r\n"
		if _, err := Extract(mustParse(t, []byte(mp)), Options{}); !errors.Is(err, ErrEmbeddedFile) {
			t.Errorf("multipart: want ErrEmbeddedFile, got %v", err)
		}
	}
	if _, err := Extract(mustParse(t, []byte("Content-Type: text/plain\r\n\r\nWe begin 644 tests.\r\nend\r\n")), Options{}); err != nil {
		t.Errorf("ordinary text: %v", err)
	}
	p := mustParse(t, []byte("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n"+
		strings.ReplaceAll(uuencode("evil.exe", exe), "\n", "\r\n")))
	if p.Filename() != "evil.exe" || !hasExt(p.Filenames(), ".exe") || string(p.DecodeBody()) != string(exe) {
		t.Errorf("x-uuencode: %q %q %q", p.Filename(), p.Filenames(), p.DecodeBody())
	}
}

// uuVariants returns uuencode(name, data) as the three Thunderbird-lenient
// variants a strict check missed: a blank line after "begin", trailing
// characters on the first data line, and a zero-length line right after
// "begin". Thunderbird decodes each to data.
func uuVariants(name string, data []byte) map[string]string {
	lines := strings.SplitAfter(uuencode(name, data), "\n")
	with := func(i int, l string) string {
		return strings.Join(lines[:i], "") + l + strings.Join(lines[i:], "")
	}
	trailing := append([]string(nil), lines...)
	trailing[1] = strings.TrimSuffix(trailing[1], "\n") + " x\n"
	return map[string]string{
		"blank line":    with(1, "\n"),
		"trailing":      strings.Join(trailing, ""),
		"zero-length":   with(1, "`\n"),
		"blank+zero":    with(1, "\n`\n\n"),
		"no end line":   strings.TrimSuffix(with(1, "\n"), "`\nend\n"),
		"END cut here":  strings.Replace(with(1, "\n"), "`\nend\n", "END------- Cut Here-----\n", 1),
		"lowercase pad": strings.ReplaceAll(with(1, "\n"), "`", " "),
	}
}

// A uuencode block is recognised by its begin line alone and decoded
// leniently, as Thunderbird does (mimeunty.cpp / mimeenc.cpp).
func TestUUEncodeThunderbirdLeniency(t *testing.T) {
	exe := []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8" + strings.Repeat("payload ", 12))
	for name, body := range uuVariants("invoice.exe", exe) {
		fs := EncodedFiles([]byte("Hello,\n\n" + body + "\nbye\n"))
		if len(fs) != 1 || fs[0].Name != "invoice.exe" || !strings.HasPrefix(string(fs[0].Data), string(exe)) {
			t.Errorf("%s: %+v", name, fs)
		}
		raw := "From: a@b.c\r\nContent-Type: text/plain\r\n\r\nsee below\r\n\r\n" + strings.ReplaceAll(body, "\n", "\r\n")
		if _, err := Extract(mustParse(t, []byte(raw)), Options{}); !errors.Is(err, ErrEmbeddedFile) {
			t.Errorf("%s: want ErrEmbeddedFile, got %v", name, err)
		}
	}
	// The begin line alone opens an attachment, whatever follows.
	for _, s := range []string{
		"begin 644 invoice.exe\n",
		"begin 644 invoice.exe\nhello there\n",
		"begin 0755 invoice.exe\r\n\r\n",
		"begin 644 invoice.exe.\n",                      // a trailing dot Windows drops
		"begin 644 \n#35H*\n",                           // empty name, data follows
		"begin 644 my invoice.exe\n#35H*\n",             // a name with spaces and data
		"begin 644 my invoice.exe\nx\ny\nz\nw\n#35H*\n", // risky extension: begin line alone
		"begin 644 my invoice\n#35H*\n",                 // prose-like name, but data follows
	} {
		if !HasEncodedFile([]byte(s)) {
			t.Errorf("begin line not detected: %q", s)
		}
	}
	// Data lines: the length character rules, trailing characters are
	// ignored, out-of-range characters decode too.
	if fs := EncodedFiles([]byte("begin 644 a\n#35H*trailing junk\n\n`\nend\n")); len(fs) != 1 || string(fs[0].Data) != "MZ\n" {
		t.Errorf("trailing: %+v", fs)
	}
	if fs := EncodedFiles([]byte("begin 644 a.exe\n#35h*\nend\n")); len(fs) != 1 || len(fs[0].Data) != 3 {
		t.Errorf("no range check: %+v", fs)
	}
	// Several blocks, each closed by its end line.
	if fs := EncodedFiles([]byte("begin 644 a.exe\n#35H*\nend\ntext\nbegin 644 b.exe\n\n#35H*\nend\n")); len(fs) != 2 || fs[1].Name != "b.exe" || string(fs[1].Data) != "MZ\n" {
		t.Errorf("two blocks: %+v", fs)
	}
}

// yEnc and BinHex blocks are recognised at least as broadly as Thunderbird
// does.
func TestYEncBinHexThunderbirdLeniency(t *testing.T) {
	exe := []byte("MZ\x90\x00\x03\x00")
	enc := strings.TrimPrefix(yencode("evil.exe", exe), "=ybegin line=128 size=9 name=evil.exe\n")
	for _, begin := range []string{
		"=ybegin line=128 size=6 name=evil.exe",
		"=ybegin line=128 size=6 name=",
		"=ybegin size=6 name=evil.exe",
		"=ybegin line=128 name=evil.exe",
		"=ybegin part=1 line=128 size=6 name=evil.exe",
	} {
		body := "see below\n" + begin + "\n" + enc
		if !HasEncodedFile([]byte(body)) {
			t.Errorf("yEnc not detected: %q", begin)
		}
		fs := EncodedFiles([]byte(body))
		if len(fs) != 1 || string(fs[0].Data) != string(exe) {
			t.Errorf("yEnc %q: %+v", begin, fs)
		}
		raw := "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n" + strings.ReplaceAll(body, "\n", "\r\n")
		if _, err := Extract(mustParse(t, []byte(raw)), Options{}); !errors.Is(err, ErrEmbeddedFile) {
			t.Errorf("yEnc %q: want ErrEmbeddedFile, got %v", begin, err)
		}
	}
	for _, body := range []string{
		"(This file must be converted with BinHex 4.0)\r\n\r\n:$f*TEQKPH#jdCA0d,R0TG!\"6593e8dP8)3#3\"!%!N!-\r\n",
		"hello\r\n(This file must be converted with BinHex 5.0)\r\n:abc:\r\n",
	} {
		if !HasBinHex([]byte(body)) || !HasEncodedFile([]byte(body)) {
			t.Errorf("BinHex not detected: %q", body)
		}
		if fs := EncodedFiles([]byte(body)); len(fs) != 0 {
			t.Errorf("BinHex decoded: %+v", fs)
		}
		raw := "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n" + body
		if _, err := Extract(mustParse(t, []byte(raw)), Options{}); !errors.Is(err, ErrEmbeddedFile) {
			t.Errorf("BinHex: want ErrEmbeddedFile, got %v", err)
		}
	}
}

// Ordinary text mentioning "begin" (or BinHex) is not an encoded file.
func TestBeginInProseIsNotEncodedFile(t *testing.T) {
	for _, s := range []string{
		"We begin 644 tests tomorrow.\nThe end\n",
		"begin 644 lines of text\nThis is just prose that follows.\nend\n",
		"begin 644 lines of text\n\nand more prose\n",
		"begin 12 things to do\nfirst\n",
		"begin 64 x\n",
		"begin 77777 x\n",
		"begin 644\n",
		"begin 6448 x\n",
		"beginning 644 x\n",
		"  begin 644 x\n",
		"=ybegin of the story\n",
		"=ybegin line=128 size=6\n",
		"Please note: (This file must be converted with BinHex 4.0)\n",
		"This file must be converted with BinHex 4.0\n",
	} {
		if HasEncodedFile([]byte(s)) || len(EncodedFiles([]byte(s))) != 0 {
			t.Errorf("ordinary text detected as an encoded file: %q", s)
		}
		raw := "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n" + strings.ReplaceAll(s, "\n", "\r\n")
		if _, err := Extract(mustParse(t, []byte(raw)), Options{}); err != nil {
			t.Errorf("ordinary text %q: %v", s, err)
		}
	}
}

// proseBeginLines read like prose, not like a uuencode header.
var proseBeginLines = []string{
	"begin 0600 Monday.",
	"begin 1000 sharp",
	"  begin 644 report.txt",
	" begin 644 evil.exe",
	"\tbegin 644 evil.exe",
	"begin 100644 evil.exe",
	"begin 7 evil.exe",
	"begin 2026 strong.",
	"begin 1200 units/week, see v1.2 notes",
	"begin 2025 with e.g. new hires",
}

// A prose begin line in an ordinary body opens no uuencode block: nothing
// is decoded and the message is not quarantined.
func TestProseBeginLineIsText(t *testing.T) {
	for _, line := range proseBeginLines {
		body := "Hi team,\r\n\r\nWe will\r\n" + line + "\r\nPlease review the plan.\r\n\r\n-- \r\nKim Minsu\r\n"
		if HasEncodedFile([]byte(body)) || len(EncodedFiles([]byte(body))) != 0 {
			t.Errorf("%q: detected as an encoded file", line)
		}
		raw := "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n" + body
		p := mustParse(t, []byte(raw))
		res, err := Extract(p, Options{})
		if err != nil || len(res.Attachments) != 0 {
			t.Errorf("%q: %v %+v", line, err, res)
			continue
		}
		if out, _ := p.Bytes(); !strings.Contains(string(out), body) {
			t.Errorf("%q: body changed:\n%s", line, out)
		}
		mp := "From: a@b.c\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n" +
			body + "--B\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--B--\r\n"
		if _, err := Extract(mustParse(t, []byte(mp)), Options{}); err != nil {
			t.Errorf("%q signed: %v", line, err)
		}
	}
	// Not in HTML either: Thunderbird looks for blocks in text/plain only.
	for _, html := range []string{
		"<p>We will</p>\r\nbegin 2026 Q1.</span></p>\r\n<p>thanks</p>\r\n",
		"<p>x</p>\r\nbegin 644 invoice.exe\r\n#35H*\r\n`\r\nend\r\n",
	} {
		raw := "From: a@b.c\r\nContent-Type: multipart/alternative; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/html\r\n\r\n" + html + "--B--\r\n"
		if _, err := Extract(mustParse(t, []byte(raw)), Options{}); err != nil {
			t.Errorf("html %q: %v", html, err)
		}
	}
	// A part without a Content-Type is text/plain.
	if _, err := Extract(mustParse(t, []byte("From: a@b.c\r\n\r\nsee\r\nbegin 644 evil.exe\r\n#35H*\r\nend\r\n")), Options{}); !errors.Is(err, ErrEmbeddedFile) {
		t.Errorf("no Content-Type: want ErrEmbeddedFile, got %v", err)
	}
}

// A file whose name has no extension still counts with a data line among
// the next three non-blank lines (trailing junk ignored, one junk line
// skipped).
func TestExtensionlessUUEncodedFile(t *testing.T) {
	for _, c := range []struct{ block, name string }{
		{"begin 644 data\n#35H*\n`\nend\n", "data"},
		{"begin 644 my file\n#35H*\n`\nend\n", "my file"},
		{"begin 644 my file\n#35H*x\n`\nend\n", "my file"},
		{"begin 644 my file\nx\n#35H*\n`\nend\n", "my file"},
		{"begin 0600 Monday.\n\n#35H*\nend\n", "Monday."},
	} {
		text := "see below\n" + c.block + "bye\n"
		fs := EncodedFiles([]byte(text))
		if len(fs) != 1 || fs[0].Name != c.name || string(fs[0].Data) != "MZ\n" {
			t.Errorf("%q: %+v", c.block, fs)
		}
		raw := "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n" + strings.ReplaceAll(text, "\n", "\r\n")
		if _, err := Extract(mustParse(t, []byte(raw)), Options{}); !errors.Is(err, ErrEmbeddedFile) {
			t.Errorf("%q: want ErrEmbeddedFile, got %v", c.block, err)
		}
	}
	// A block opened by its begin line alone stops at the first prose line.
	fs := EncodedFiles([]byte("hi\nbegin 644 invoice.exe\n`\nhello there, see you\nthanks a lot\n#35H*\nend\n"))
	if len(fs) != 1 || fs[0].Name != "invoice.exe" || len(fs[0].Data) != 0 {
		t.Errorf("weak block: %+v", fs)
	}
}

func TestUUDataLineAndExtension(t *testing.T) {
	for line, want := range map[string]bool{
		"#35H*": true, "#35H*abc": true, "#35H* x": true, "M35H*": false, "#35h*": false,
		"`": false, "x": false, "": false, "Monday.": false, "SHARP": false,
	} {
		if uuDataLine([]byte(line)) != want {
			t.Errorf("uuDataLine(%q) != %v", line, want)
		}
	}
	for name, want := range map[string]bool{
		"invoice.exe": true, "invoice.exe.": true, "v1.2": true, "strong.": false, "Monday.": false,
		"Q1.</span></p>": false, "my invoice.exe": true, "see v1.2": false, "with e.g.": false, "a.toolongextension": false, "sharp": false, "": false,
	} {
		if uuHasExtension(name) != want {
			t.Errorf("uuHasExtension(%q) != %v", name, want)
		}
	}
}
