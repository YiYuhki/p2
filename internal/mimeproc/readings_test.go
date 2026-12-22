package mimeproc

import (
	"encoding/base64"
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
