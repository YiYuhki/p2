package mimeproc

import (
	"strings"
	"testing"
)

// A declared charset that would hide the text is refused (callers read the
// bytes charset-independently); fitting ones decode as before.
func TestToUTF8UntrustedCharsets(t *testing.T) {
	for _, cs := range []string{"iso-2022-kr", "csiso2022kr", "hz-gb-2312", "iso-2022-cn", "iso-2022-cn-ext", "utf-16le", "UTF-16BE", "utf-16"} {
		if out, err := ToUTF8(cs, []byte("rrn 900101-1234567")); err == nil {
			t.Errorf("%s: accepted (%q)", cs, out)
		}
		if got := DecodeText(cs, []byte("rrn 900101-1234567")); got != "rrn 900101-1234567" {
			t.Errorf("DecodeText %s: %q", cs, got)
		}
	}
	// Genuine UTF-16 (NULs, or a BOM) still decodes.
	if out, err := ToUTF8("utf-16le", []byte("a\x00b\x00")); err != nil || string(out) != "ab" {
		t.Errorf("utf-16le: %q %v", out, err)
	}
	// The plain readings (NULs dropped, BOM ignored) are added: a viewer
	// that ignores the BOM shows "ÿþab".
	if got := DecodeText("utf-16", []byte("\xff\xfea\x00b\x00")); !strings.HasPrefix(got, "ab\n") || !strings.Contains(got, "\ufffdab") {
		t.Errorf("utf-16 BOM: %q", got)
	}
	if out, err := ToUTF8("euc-kr", []byte("\xc7\xd1\xb1\xdb")); err != nil || string(out) != "한글" {
		t.Errorf("euc-kr: %q %v", out, err)
	}
	if got := DecodeText("euc-kr", []byte("\xc7\xd1\xb1\xdb")); got != "한글\n\ufffdѱ\ufffd" { // + the lossy UTF-8 reading
		t.Errorf("DecodeText euc-kr: %q", got)
	}
	// Mostly U+FFFD: the charset does not fit.
	if _, err := ToUTF8("shift_jis", []byte("\xff\xff\xff\xffab")); err == nil {
		t.Error("shift_jis on non-SJIS bytes accepted")
	}
	// Declared readings that differ from the charset-free one get both.
	if got := DecodeText("windows-1252", []byte("caf\xe9")); got != "café\ncaf\ufffd" {
		t.Errorf("windows-1252: %q", got)
	}
}

func TestDecodeHeaderUntrustedCharsets(t *testing.T) {
	for _, cs := range []string{"iso-2022-kr", "hz-gb-2312", "utf-16le", "x-unknown"} {
		if got := DecodeHeader("=?" + cs + "?Q?900101-1234567?="); got != "900101-1234567" {
			t.Errorf("%s: %q", cs, got)
		}
	}
	if got := DecodeHeader("=?euc-kr?B?x9Gx2w==?="); got != "한글" {
		t.Errorf("euc-kr: %q", got)
	}
	if got := DecodeHeaderAll("=?euc-kr?B?x9Gx2w==?="); got != "한글\n\ufffdѱ\ufffd" { // + the lossy UTF-8 reading
		t.Errorf("DecodeHeaderAll euc-kr: %q", got)
	}
	// A fitting but different declared charset: both readings.
	if got := DecodeHeaderAll("=?windows-1252?Q?caf=E9?="); got != "café\ncaf\ufffd" {
		t.Errorf("DecodeHeaderAll windows-1252: %q", got)
	}
}
