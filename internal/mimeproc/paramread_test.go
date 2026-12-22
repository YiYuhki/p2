package mimeproc

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// The same table as in the Rust paramread tests.
func TestDelimiterReadings(t *testing.T) {
	l := func(n int) string { return strings.Repeat("L", n) }
	for _, tc := range []struct {
		raw, ours string
		needles   []string
		ambiguous bool
	}{
		{"m/x; boundary=ab", "ab", []string{"ab"}, false},
		{"m/x; boundary=\"a b:c\" ;", "a b:c", []string{"a b:c"}, false},
		{"m/x;\r\n\tBoundary = \"ab\"", "ab", []string{"ab"}, false},
		{"m/x; boundary=a b", "a b", []string{"a"}, true},
		{"m/x; boundary=----=_P", "----=_P", []string{"----"}, true},
		{"m/x; boundary=<ab>", "<ab>", []string{""}, true},
		{"m/x; boundary=(c)\"ab\"", "(c)ab", []string{""}, true},
		{"m/x; boundary=\"ab\"c", "abc", []string{"ab"}, true},
		{"m/x; boundary='ab'", "'ab'", []string{"'ab'", "ab"}, true},
		{"m/x; boundary=\"ab \"", "ab ", []string{"ab"}, true},
		{"m/x; boundary=\"a\r\n b\"", "a b", []string{"a b", "ab"}, true},
		{"m/x; boundary*0=ab; boundary*1=cd", "abcd", []string{"ab", "cd"}, true},
		{"m/x; boundary*=us-ascii''%41b", "Ab", []string{"%41b", "Ab", "us-ascii''%41b", "us-ascii''Ab"}, true},
		{"m/x; q=\"; boundary=cd\"; boundary=ab", "ab", []string{"ab", "cd"}, true},
		{"m/x (c); boundary=ab", "ab", []string{"ab"}, true},
		{"m/x y; boundary=ab", "ab", []string{"ab"}, true},
		{"m/x; boundary=\"" + l(70) + "\"", l(70), []string{l(70)}, false},
		{"m/x; boundary=\"" + l(71) + "\"", l(71), []string{l(70)}, true},
		{"m/x" + strings.Repeat("; boundary=ab", 40), "ab", []string{""}, true},
	} {
		d := readDelimiters([]byte(tc.raw), tc.ours)
		var got []string
		for _, n := range d.needles {
			got = append(got, string(n[2:]))
		}
		if !slices.Equal(got, tc.needles) || d.ambiguous != tc.ambiguous {
			t.Errorf("%s: %q %v, want %q %v", tc.raw, got, d.ambiguous, tc.needles, tc.ambiguous)
		}
	}
}

// Fields made to be read over and over fail closed instead.
func TestHostileFieldsBounded(t *testing.T) {
	for _, s := range []string{"name(", "name*", "name(name)", "name=", "name\"", "name\\("} {
		start := time.Now()
		if _, _, ok := nameReadings([]byte(strings.Repeat(s, 200000)), nil); ok {
			t.Errorf("%s: read", s)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %v", s, d)
		}
	}
}

func TestStripComments(t *testing.T) {
	for v, want := range map[string]string{"(c) a(b(c)\\))d": " ad", "\"(c)\"(d)": "\"(c)\"", "a(b": "a(b"} {
		if got := stripComments(v); got != want {
			t.Errorf("%q: %q, want %q", v, got, want)
		}
	}
}

var boundaryParam = regexp.MustCompile(`(?i)boundary[^=\r\n]*=[ \t]*([^\r\n]*)`)

// evilVisible reports a header block with evil.exe that some reader of msg
// would find: after any line starting with "--" and any reading of any
// boundary parameter in msg. Independent of the code under test; the corpus
// was checked against Dovecot, Python's email, MIME::Parser and Email::MIME.
func evilVisible(msg string) bool {
	fold := regexp.MustCompile(`\r\n[ \t]+`)
	var bounds []string
	for _, text := range []string{fold.ReplaceAllString(msg, ""), fold.ReplaceAllString(msg, " ")} {
		for _, m := range boundaryParam.FindAllStringSubmatch(text, -1) {
			v := m[1]
			if q, ok := strings.CutPrefix(v, `"`); ok {
				v, _, _ = strings.Cut(q, `"`)
			} else if i := strings.IndexAny(v, " \t()<>@,;:\\\"/[]?="); i >= 0 {
				v = v[:i]
			}
			v = strings.TrimSpace(v)
			for _, v := range []string{v, strings.Trim(v, "<>'"), v[:min(len(v), 80)]} {
				bounds = append(bounds, "--"+v)
			}
		}
	}
	lines := strings.Split(msg, "\r\n")
	for i, l := range lines {
		if !slices.ContainsFunc(bounds, func(b string) bool { return strings.HasPrefix(l, b) }) {
			continue
		}
		for _, h := range lines[i+1:] {
			if h == "" {
				break
			}
			if strings.Contains(strings.ToLower(h), "evil.e") {
				return true
			}
		}
	}
	return false
}

func readingsCorpus(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files, _ := filepath.Glob("testdata/readings/" + dir + "/*.mime")
	if len(files) < 10 {
		t.Fatalf("corpus: %v", files)
	}
	out := map[string][]byte{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = b
	}
	return out
}

func blockedExe(n string) bool { return strings.HasSuffix(strings.ToLower(n), ".exe") }

// Messages in which other mail software (Dovecot and others, see
// evilVisible) sees an attachment this parser does not: none is relayed as
// it is, with or without signed passthrough.
func TestReadingsCorpus(t *testing.T) {
	for _, dir := range []string{"attack", "signed"} {
		for name, raw := range readingsCorpus(t, dir) {
			for _, pass := range []bool{dir == "signed", false} {
				root, err := Parse(raw)
				if err != nil {
					continue // quarantined whole
				}
				res, err := Extract(root, Options{KeepInlineImages: true, SignedPassthrough: pass, Blocked: blockedExe})
				if err != nil {
					continue // likewise
				}
				if res.Skipped != "" {
					t.Errorf("%s/%s: passed through", dir, name)
				}
				if len(res.Attachments) > 0 {
					InsertBanner(root, banner)
				}
				out, err := root.Bytes()
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Equal(out, raw) || evilVisible(string(out)) {
					t.Errorf("%s/%s: evil.exe still visible (%q):\n%s", dir, name, names(res), out)
				}
				if again := mustParse(t, out); !again.BodyUnmodified() {
					t.Errorf("%s/%s: still collides:\n%s", dir, name, out)
				}
			}
		}
	}
}

// Ordinary signed mail is still passed through, byte for byte.
func TestOrdinarySignedPassesThrough(t *testing.T) {
	n := 0
	for name, raw := range roundTripCorpus(t) {
		root := mustParse(t, raw)
		if mt, _ := root.MediaType(); mt != "multipart/signed" {
			continue
		}
		n++
		res, err := Extract(root, Options{SignedPassthrough: true, Blocked: blockedExe})
		if err != nil || res.Skipped != "signed" {
			t.Errorf("%s: not passed through: %+v %v", name, res, err)
			continue
		}
		if out, err := root.Bytes(); err != nil || !bytes.Equal(out, raw) {
			t.Errorf("%s: changed (%v):\n%s", name, err, out)
		}
	}
	if n < 2 {
		t.Fatalf("corpus: %d signed messages", n)
	}
}

// An ambiguous boundary with a preamble or an epilogue gets a fresh one that
// every reader reads alike, whatever the other parameters.
func TestAmbiguousBoundaryRewritten(t *testing.T) {
	for _, ct := range []string{"multipart/mixed; boundary=a b", "multipart/mixed; x=\"; boundary=q\"; boundary=\"a b\"", "multipart/mixed (c); boundary=\"a b\"; y"} {
		for _, fr := range [][2]string{{"pre\r\n", ""}, {"", "footer\r\n"}, {"", ""}} {
			raw := "Content-Type: " + ct + "\r\n\r\n" + fr[0] + "--a b\r\n\r\nhi\r\n--a b--\r\n" + fr[1]
			_, out := rewrite(t, []byte(raw), Options{})
			if blank := fr == [2]string{}; (out == raw) != blank {
				t.Errorf("%s %q: written as\n%s", ct, fr, out)
			} else if !blank {
				p := mustParse(t, []byte(out))
				if d := readDelimiters(p.rawValue("Content-Type"), p.Boundary); d.ambiguous || !strings.HasPrefix(p.Boundary, "secmail-") {
					t.Errorf("%s: still ambiguous:\n%s", ct, out)
				}
			}
		}
	}
}

// Names are read in every way clients read them; the one the attachment is
// stored under has its quoted pairs resolved unless it is a Windows path.
func TestNameReadings(t *testing.T) {
	for h, want := range map[string]string{
		`Content-Disposition: attachment; filename="evil.e\xe"`:         "evil.exe",
		`Content-Disposition: (c) attachment; (c)filename="evil.exe"`:   "evil.exe",
		`Content-Disposition: inline; (c)filename="evil.exe"`:           "evil.exe",
		`Content-Type: text/plain; (c)name="evil.exe"`:                  "evil.exe",
		`Content-Type: text/plain; name*00="evil.exe"`:                  "evil.exe",
		`Content-Type: text/plain; name*00="evil"; name*01=".exe"`:      "evil.exe",
		`Content-Disposition: attachment; filename="C:\temp\evil.exe"`:  "evil.exe",
		`Content-Disposition: attachment; filename=report(1).exe`:       "report(1).exe",
		`Content-Disposition: attachment; filename="a.txt"; x=y; n="b"`: "a.txt",
	} {
		raw := fmt.Sprintf("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n%s\r\n\r\nx\r\n--B--\r\n", h)
		res, _ := rewrite(t, []byte(raw), Options{})
		if len(res.Attachments) != 1 {
			t.Errorf("%s: not extracted", h)
		} else if a := res.Attachments[0]; a.Filename != want {
			t.Errorf("%s: %q %q, want %q", h, a.Filename, a.Names, want)
		}
	}
	for _, h := range []string{"Content-Disposition: inline (c)", "Content-Disposition: ", "Content-Type: text/plain; name=\"\"", "Content-Type: text/plain charset=utf-8"} {
		raw := fmt.Sprintf("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n%s\r\n\r\nx\r\n--B--\r\n", h)
		if res, out := rewrite(t, []byte(raw), Options{}); len(res.Attachments) != 0 || out != raw {
			t.Errorf("%s: extracted %q", h, names(res))
		}
	}
}
