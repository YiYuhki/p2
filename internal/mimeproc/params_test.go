package mimeproc

import (
	"encoding/base64"
	"path"
	"reflect"
	"strings"
	"testing"
)

const gifB64 = "R0lGODlhAgACAIAAAAAAAP///ywAAAAAAgACAAACAoRRADs=" // a valid 2x2 GIF

// (a) from the Rust review: a quoted ';' in a parameter split the name in
// the lenient parser, and the inline-image path only checked magic bytes,
// so image/gif; name="logo.gif;.js" with a GIF-header script body could be
// kept inline. Such parts are extracted (and their name keeps ".js", so the
// blocked-extension policy sees it).
func TestInlineImagePolyglotExtracted(t *testing.T) {
	script := base64.StdEncoding.EncodeToString([]byte("GIF89a=1;alert(document.domain)//.js"))
	part := func(ct, body string) []byte {
		return crlf("Content-Type: multipart/related; boundary=\"R\"\n\n--R\nContent-Type: text/html\n\n<img src=\"cid:x\">\n" +
			"--R\nContent-Type: " + ct + "\nContent-ID: <x>\nContent-Transfer-Encoding: base64\n\n" + body + "\n--R--\n")
	}
	blockJS := func(n string) bool { return strings.EqualFold(path.Ext(n), ".js") }
	for name, raw := range map[string][]byte{
		"quoted semicolon":           part(`image/gif; name="logo.gif;.js"`, script),
		"quoted semicolon, real gif": part(`image/gif; name="logo.gif;.js"`, gifB64),
		"malformed params":           part(`image/gif; name="logo.gif;.js"; junk`, gifB64),
		"script body":                part(`image/gif; name="logo.gif"`, script),
		"nameless script body":       part(`image/gif`, script),
	} {
		for _, opts := range []Options{{KeepInlineImages: true}, {KeepInlineImages: true, Blocked: blockJS}} {
			res, _ := rewrite(t, raw, opts)
			if len(res.Attachments) != 1 {
				t.Errorf("%s: must be extracted, got %v", name, names(res))
				continue
			}
			if strings.Contains(name, "semicolon") || strings.Contains(name, "malformed") {
				if n := res.Attachments[0].Filename; !strings.HasSuffix(n, ".js") {
					t.Errorf("%s: name %q lost the quoted part", name, n)
				}
			}
		}
	}
	if res, _ := rewrite(t, part(`image/gif; name="logo.gif"`, gifB64), Options{KeepInlineImages: true}); len(res.Attachments) != 0 {
		t.Errorf("a genuine inline GIF should be kept, got %v", names(res))
	}
}

func TestSplitParamsQuoteAware(t *testing.T) {
	got := SplitParams(`image/gif; name="a;b\";c"; x=1`)
	want := []string{"image/gif", ` name="a;b\";c"`, " x=1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SplitParams = %q, want %q", got, want)
	}
	if k, v, ok := ParamPair(got[1]); !ok || k != "name" || v != `a;b";c` {
		t.Fatalf("ParamPair = %q %q %v", k, v, ok)
	}
	if p := looseParams(`image/gif; name="logo.gif;.js"; junk`); p["name"] != "logo.gif;.js" {
		t.Fatalf("looseParams = %q", p)
	}
	if !repeatedParams(`text/plain; name="a;b"; name="c"`) || repeatedParams(`text/plain; name="a;b"; junk`) {
		t.Fatal("repeatedParams not quote-aware")
	}
}

// M1: the parser reports which boundary it split a multipart body on, so a
// fallback to the first value of a repeated boundary is visible.
func TestPartBoundaryReportsFallback(t *testing.T) {
	body := "--A\r\nContent-Type: text/plain\r\n\r\nhello\r\n--Z\r\nContent-Type: text/plain\r\n\r\nunterminated\r\n--A--\r\n"
	for params, want := range map[string]string{
		`boundary="A"; boundary="Z"`: "A", // Z does not parse: fell back
		`boundary="Z"; boundary="A"`: "A", // the last value parses
	} {
		p, err := Parse([]byte("Content-Type: multipart/mixed; " + params + "\r\n\r\n" + body))
		if err != nil {
			t.Fatal(err)
		}
		if p.Boundary != want {
			t.Errorf("%s: Boundary = %q, want %q", params, p.Boundary, want)
		}
	}
}
