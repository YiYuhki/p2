package mimeproc

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A multipart without its close delimiter ends with what is around it (RFC
// 2046 5.1.2): its parts are inspected like any others, it is relayed byte
// for byte when nothing is wrong, and it is closed when written anew. It was
// quarantined whole.
func TestUnclosedMultipart(t *testing.T) {
	const (
		alt = "Content-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\nContent-Type: text/plain\r\n\r\nhi\r\n--A\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n"
		mix = "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n"
		exe = "Content-Disposition: attachment; filename=evil.exe\r\n\r\nMZEVIL\r\n"
	)
	for _, tc := range []struct {
		raw         string
		attachments int
		same        bool
	}{
		{alt, 0, true},
		{mix + alt + "--B--\r\n", 0, true},
		{mix + alt, 0, true},
		{alt + "--A", 0, true},
		{alt + "--A \r\n\r\n", 0, true},
		{mix + alt + "--B\r\n" + exe + "--B--\r\n", 1, false},
		{mix + alt + "--B\r\n" + exe, 1, false},
		{mix + alt + "--A\r\n" + exe + "--B--\r\n", 1, false},
		// A delimiter only some software sees.
		{alt + "\n--A\n" + strings.ReplaceAll(exe, "\r\n", "\n"), 0, false},
	} {
		res, out := rewrite(t, []byte(tc.raw), Options{})
		if len(res.Attachments) != tc.attachments || (out == tc.raw) != tc.same {
			t.Errorf("%q: extracted %q, written as\n%s", tc.raw, names(res), out)
			continue
		}
		if tc.attachments > 0 {
			root := mustParse(t, []byte(tc.raw))
			if _, err := Extract(root, Options{}); err != nil {
				t.Fatal(err)
			}
			InsertBanner(root, banner)
			b, err := root.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			out = string(b)
			if !strings.Contains(out, "BANNER-TEXT") || !strings.Contains(out, "<p>hi</p>") {
				t.Errorf("body lost:\n%s", out)
			}
		}
		if !tc.same && (evilVisible(out) || mustParse(t, []byte(out)).anyUnclosed()) {
			t.Errorf("%q written as\n%s", tc.raw, out)
		}
	}
	// Still no multipart, and quarantined whole: no delimiter at all, one
	// with something after it.
	for _, raw := range []string{mix[:len(mix)-5] + "x\r\n", alt + "--A x\r\n" + exe} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%q parses", raw)
		}
	}
	// The signature of an unclosed multipart/signed is checked like any.
	signed := string(crlf("Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\n\n--S\nContent-Type: text/plain\n\nhi\n--S\nContent-Type: application/pgp-signature\n\n" + pgpSig + "\n"))
	if res, out := rewrite(t, []byte(signed), Options{SignedPassthrough: true}); res.Skipped != "signed" || out != signed {
		t.Errorf("signed: %+v", res)
	}
	if res, _ := rewrite(t, []byte(signed+"--S\r\n"+exe), Options{SignedPassthrough: true}); res.Skipped != "" || !res.SignatureRemoved || len(res.Attachments) != 2 {
		t.Errorf("signed with a third part: %+v", res)
	}
}

// Something else than ";" after a text type: still a body, unless some
// software may read another type or a name.
func TestTextTypesWithJunk(t *testing.T) {
	for ct, keep := range map[string]bool{
		"text/html, charset=utf-8":                 true,
		"text/html,charset=utf-8":                  true,
		"text/plain charset=utf-8":                 true,
		"text/plain, charset=utf-8; format=flowed": true,
		"text/html, application/x-msdownload":      false,
		"text/html, name=evil.hta":                 false,
		"text/html, charset=utf-8; name=evil.hta":  false,
		"text, html":                     false,
		"application/pdf, charset=utf-8": false,
	} {
		raw := "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: " + ct + "\r\n\r\nhi\r\n--B--\r\n"
		if _, params := mustParse(t, []byte(raw)).Children[0].MediaType(); strings.HasPrefix(ct, "text/") && strings.Contains(ct, "charset") && params["charset"] != "utf-8" {
			t.Errorf("%s: %q", ct, params)
		}
		if res, out := rewrite(t, []byte(raw), Options{}); (len(res.Attachments) == 0) != keep || (out == raw) != keep {
			t.Errorf("%s: extracted %q, want kept %v", ct, names(res), keep)
		}
	}
}

// Repeated fields: the case of what has none does not matter.
func TestRepeatedFieldsCase(t *testing.T) {
	for h, conflict := range map[string]bool{
		"Content-Type: text/plain; charset=utf-8\r\nContent-Type: TEXT/plain; Charset=UTF-8":     false,
		"Content-Transfer-Encoding: 8bit\r\nContent-Transfer-Encoding: 8BIT":                     false,
		"Content-Transfer-Encoding: 8bit\r\nContent-Transfer-Encoding: 7bit":                     true,
		"Content-Type: text/plain; name=a\r\nContent-Type: text/plain; name=A":                   true,
		"Content-Type: text/plain; charset=\u212a\r\nContent-Type: text/plain; charset=k":        true,
		"Content-Type: text/plain; charset=utf-8\r\nContent-Type: text/plain; charset=\"utf-8\"": true,
		"Content-Type: multipart/mixed; boundary=B\r\nContent-Type: multipart/mixed; boundary=b": true,
	} {
		if got := ConflictingContentHeaders(mustParse(t, []byte(h+"\r\n\r\n--B\r\n\r\nhi\r\n--B--\r\n"))); got != conflict {
			t.Errorf("%s: conflicting %v", h, got)
		}
	}
}

// The banner went in at an offset of the text in lower case, which has
// another length for some letters.
func TestBannerOffset(t *testing.T) {
	for _, c := range []string{"\u2126", "\u212b", "\u212a", "\u0130", "\u023a", "가"} {
		for _, n := range []int{0, 1, 20, 200} {
			pre, tag := "<html><body><p>"+strings.Repeat(c, n)+"</p>", "</BoDy></html>"
			if got := string(insertBeforeBodyEnd([]byte(pre+tag), []byte("<B>"))); got != pre+"<B>"+tag {
				t.Errorf("%q x %d: %q", c, n, got)
			}
		}
	}
	for in, want := range map[string]string{"": "<B>", "</bod": "</bod<B>", "</body": "</body<B>", "</body></body >": "<B></body></body >", "a</body>b</body>": "a</body>b<B></body>"} {
		if got := string(insertBeforeBodyEnd([]byte(in), []byte("<B>"))); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestNeedleSet(t *testing.T) {
	v := func(n ...string) (out [][]byte) {
		for _, n := range n {
			out = append(out, []byte(n))
		}
		return out
	}
	var s needleSet
	find := func(l string, keep bool) (out string) {
		s.match([]byte(l), func(d, n int) bool {
			out += fmt.Sprintf("%d:%d ", d, n)
			return keep
		})
		return out
	}
	check := func(l string, keep bool, want string) {
		t.Helper()
		if got := find(l, keep); got != want {
			t.Errorf("%q: %q, want %q", l, got, want)
		}
	}
	check("--A", true, "")
	s.open(v("--A", "--B"))
	s.open(v("--A", "--AB"))
	check("--ABC", true, "0:3 1:3 1:4 ")
	check("--", true, "")
	s.close()
	check("--ABC", true, "0:3 ")
	s.open(v("--"))
	check("--B", false, "1:2 0:3 ")
	check("--B", false, "")
	s.close()
	check("--A", true, "0:3 ")
}

// More needles than maxNeedles: any line starting with "--".
func TestNeedlesAreBounded(t *testing.T) {
	for n, all := range map[int]bool{5: false, 15: true} {
		ct := "m/x; boundary=ab"
		for i := range n {
			ct += fmt.Sprintf("; x%d-boundary*=\"u''%%4%x\"", i, i)
		}
		d := readDelimiters([]byte(ct), "ab")
		if !d.ambiguous || len(d.needles) > maxNeedles || (string(d.needles[0]) == "--") != all {
			t.Errorf("%d: %v %q", n, d.ambiguous, d.needles)
		}
	}
}

// nestedMessage is 30 multiparts, each with extra more boundary parameters,
// around size bytes of line; with attach, an attachment before it.
func nestedMessage(extra int, line string, size int, attach bool) []byte {
	var b bytes.Buffer
	b.WriteString("From: a@x\r\n")
	for d := range 30 {
		fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=\"L%dq\"", d)
		for i := range extra {
			fmt.Fprintf(&b, "; x%d-boundary=\"--------%dq%d\"", i, d, i)
		}
		fmt.Fprintf(&b, "\r\n\r\n--L%dq\r\n", d)
	}
	if attach {
		b.WriteString("Content-Disposition: attachment; filename=a.pdf\r\n\r\nx\r\n--L29q\r\n")
	}
	b.WriteString("Content-Type: text/plain\r\n\r\n")
	b.WriteString(strings.Repeat(line, size/len(line)))
	for d := 29; d >= 0; d-- {
		fmt.Fprintf(&b, "\r\n--L%dq--", d)
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// The lines of a message were matched against every needle at every depth: 45
// MB in 30 multiparts with 16 boundary parameters each took 40 s.
func TestDelimiterChecksAreLinear(t *testing.T) {
	run := func(raw []byte) time.Duration {
		start := time.Now()
		root := mustParse(t, raw)
		if _, err := Extract(root, Options{}); err != nil {
			t.Fatal(err)
		}
		if _, err := root.Bytes(); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	for _, line := range []string{"-", "--\r\n", "--------1\r\n"} {
		for _, attach := range []bool{false, true} {
			plain := run(nestedMessage(0, line, 4<<20, attach))
			if many := run(nestedMessage(15, line, 4<<20, attach)); many > 4*plain+raceSlowdown*200*time.Millisecond {
				t.Errorf("%q (attachment %v): %v, without more boundaries %v", line, attach, many, plain)
			}
			if plain > raceSlowdown*time.Second {
				t.Errorf("%q (attachment %v): %v", line, attach, plain)
			}
		}
	}
}
