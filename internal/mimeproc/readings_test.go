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
		"begin 644 notes.txt\nThis is just prose that follows, nothing encoded.\nend\n",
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
