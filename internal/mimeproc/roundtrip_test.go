package mimeproc

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// roundTripCorpus is a set of real-world MIME shapes (Outlook / PHPMailer
// preambles, Gmail related[alternative, image] with "--A--\r\n--R",
// Apple Mail's leading blank line, nested PGP/MIME signed content with a
// blank-line preamble and boundaries that are prefixes of each other,
// epilogues and LWSP after delimiters, LF-only, no final CRLF).
func roundTripCorpus(t *testing.T) map[string][]byte {
	t.Helper()
	files, err := filepath.Glob("testdata/roundtrip/*.mime")
	if err != nil || len(files) == 0 {
		t.Fatalf("corpus: %v", err)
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

// MEDIUM regression: the preamble was trimmed and re-terminated with one
// CRLF, a leading "\r\n--b" lost its CRLF, a "--b" inside the preamble
// truncated it and a nested close delimiter directly followed by the
// parent's gained a CRLF: unmodified mail was not byte-identical after
// Parse→Bytes (or Parse→Extract→Bytes), which broke DKIM body hashes and
// signatures over the content.
func TestRoundTripCorpus(t *testing.T) {
	for name, raw := range roundTripCorpus(t) {
		p := mustParse(t, raw)
		out, err := p.Bytes()
		if err != nil || !bytes.Equal(out, raw) {
			t.Errorf("%s: Parse→Bytes not identical (%v):\n%q\n%q", name, err, raw, out)
			continue
		}
		res, err := Extract(p, Options{KeepInlineImages: true})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(res.Attachments) != 0 || res.Defanged != 0 || res.SignatureRemoved {
			t.Fatalf("%s: corpus message modified: %+v", name, res)
		}
		if out, err := p.Bytes(); err != nil || !bytes.Equal(out, raw) {
			t.Errorf("%s: Parse→Extract→Bytes not identical (%v):\n%q\n%q", name, err, raw, out)
		}
		if !p.BodyUnmodified() || !bytes.Equal(p.Raw, raw[len(raw)-len(p.Raw):]) {
			t.Errorf("%s: body reported modified", name)
		}
	}
}

func TestPreambleAndCloseExact(t *testing.T) {
	for _, tc := range []struct{ raw, pre string }{
		{"Content-Type: multipart/mixed; boundary=b\r\n\r\npre\r\n\r\n--b\r\n\r\nx\r\n--b--\r\n", "pre\r\n\r\n"},
		{"Content-Type: multipart/mixed; boundary=b\r\n\r\n\r\n--b\r\n\r\nx\r\n--b--\r\n", "\r\n"},
		{"Content-Type: multipart/mixed; boundary=b\r\n\r\nsee --b here\r\n--bb\r\n--b\r\n\r\nx\r\n--b--\r\n", "see --b here\r\n--bb\r\n"},
		{"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nx\r\n--b--", ""},
	} {
		p := mustParse(t, []byte(tc.raw))
		if string(p.Preamble) != tc.pre {
			t.Errorf("preamble %q, want %q", p.Preamble, tc.pre)
		}
		// Modified (the leaf replaced), the preamble and close delimiter
		// are still written exactly.
		p.Children[0].Body = []byte("x")
		out, err := p.Bytes()
		if err != nil || string(out) != tc.raw {
			t.Errorf("modified tree:\n%q\nwant\n%q", out, tc.raw)
		}
	}
	// Gmail style: a nested close delimiter directly followed by the
	// parent's delimiter, with the nested node modified.
	raw := "Content-Type: multipart/related; boundary=R\r\n\r\n--R\r\nContent-Type: multipart/alternative; boundary=A\r\n\r\n" +
		"--A\r\nContent-Type: text/plain\r\n\r\np\r\n--A\r\nContent-Type: text/html\r\n\r\nh\r\n--A--\r\n--R\r\nContent-Type: text/plain\r\n\r\nz\r\n--R--\r\n"
	p := mustParse(t, []byte(raw))
	p.Children[0].Children[0].Body = []byte("p")
	if out, err := p.Bytes(); err != nil || string(out) != raw {
		t.Errorf("nested close:\n%q\nwant\n%q", out, raw)
	}
}

// LOW regression: a modified node's boundary was regenerated when it
// occurred anywhere in a child, so a parent boundary that is a prefix of a
// child's ("B2", "B20") changed for nothing. Only a delimiter at the start
// of a line counts.
func TestBoundaryPrefixNoCollision(t *testing.T) {
	raw := "Content-Type: multipart/mixed; boundary=B2\r\n\r\n--B2\r\nContent-Type: multipart/alternative; boundary=B20\r\n\r\n" +
		"--B20\r\nContent-Type: text/plain\r\n\r\nsee --B2 in a line\r\n--B20\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--B20--\r\n" +
		"--B2\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.bin\r\n\r\nAAAA\r\n--B2--\r\n"
	p := mustParse(t, []byte(raw))
	alt := string(p.Children[0].Raw)
	res, err := Extract(p, Options{})
	if err != nil || len(res.Attachments) != 1 {
		t.Fatalf("extract: %v %+v", err, res)
	}
	out, err := p.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, params := p.MediaType(); params["boundary"] != "B2" {
		t.Errorf("boundary regenerated: %q", params["boundary"])
	}
	if !strings.Contains(string(out), alt) {
		t.Errorf("unchanged child not byte-identical:\n%s", out)
	}
	// A real delimiter line at the start of a line still collides.
	for _, body := range []string{"x\r\n--B2\r\n", "x\r\n--B2", "--B2 \r\n", "x\n--B2--"} {
		p := mustParse(t, []byte(raw))
		p.Children[1] = &Part{Body: []byte(body)}
		if _, err := p.Bytes(); err != nil {
			t.Fatal(err)
		}
		if _, params := p.MediaType(); params["boundary"] == "B2" {
			t.Errorf("%q: colliding boundary kept", body)
		}
	}
}

// Signed content stays byte-identical when the message around it is
// modified (an attachment beside it extracted).
func TestSignedContentBytesUnchanged(t *testing.T) {
	signed := roundTripCorpus(t)["pgp-signed-nested.mime"]
	sp := mustParse(t, signed)
	var entity bytes.Buffer
	fields := sp.Header.Fields()
	for fields.Next() {
		if isContentHeader(fields.Key()) {
			b, _ := fields.Raw()
			entity.Write(b)
		}
	}
	entity.WriteString("\r\n")
	entity.Write(sp.Raw)
	raw := "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n" + entity.String() +
		"\r\n--B\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.bin\r\n\r\nAAAA\r\n--B--\r\n"
	p := mustParse(t, []byte(raw))
	content := string(p.Children[0].Children[0].Raw)
	res, err := Extract(p, Options{SignedPassthrough: true})
	if err != nil || len(res.Attachments) != 1 || res.SignatureRemoved {
		t.Fatalf("extract: %v %+v", err, res)
	}
	InsertBanner(p, banner)
	out, err := p.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), entity.String()) {
		t.Errorf("signed entity changed:\n%s", out)
	}
	q := mustParse(t, out)
	var found bool
	var visit func(*Part)
	visit = func(n *Part) {
		if mt, _ := n.MediaType(); mt == "multipart/signed" {
			found = string(n.Children[0].Raw) == content
		}
		for _, c := range n.Children {
			visit(c)
		}
	}
	visit(q)
	if !found {
		t.Errorf("signed content bytes changed:\n%s", out)
	}
}

// genTree writes a random multipart tree: random boundaries (some the
// prefix of another), preambles (none, blank lines, text, "--b" inside a
// line), LWSP after delimiters, epilogues, close delimiters with and
// without a line break, LF-only or CRLF.
type genTree struct {
	r      *rand.Rand
	nl     string
	used   map[string]bool
	leaves int
}

func (g *genTree) boundary() string {
	bases := []string{"B", "B2", "B20", "b1_x", "----=_Part_1", "Apple-Mail=_1", "000000000000a1"}
	for {
		b := bases[g.r.Intn(len(bases))]
		if g.r.Intn(2) == 0 {
			b += fmt.Sprint(g.r.Intn(100))
		}
		if !g.used[b] {
			g.used[b] = true
			return b
		}
	}
}

func (g *genTree) text() string {
	words := []string{"hello", "--x", "a", "", "  ", "end.", "=3D", "--"}
	var b strings.Builder
	for n := g.r.Intn(4); n >= 0; n-- {
		b.WriteString(words[g.r.Intn(len(words))] + words[g.r.Intn(len(words))])
		if n > 0 {
			b.WriteString(g.nl)
		}
	}
	return b.String()
}

func (g *genTree) lwsp() string {
	return []string{"", "", "", " ", "\t", "  "}[g.r.Intn(6)]
}

// entity writes one entity (header and body); last reports that nothing
// follows it in its parent (so its close delimiter may end the body).
func (g *genTree) entity(b *strings.Builder, depth int) {
	nl := g.nl
	if depth >= 4 || g.r.Intn(3) == 0 {
		g.leaves++
		ct := []string{"text/plain", "text/html", "text/plain; charset=utf-8"}[g.r.Intn(3)]
		b.WriteString("Content-Type: " + ct + nl + nl + g.text())
		return
	}
	bd := g.boundary()
	mt := []string{"mixed", "alternative", "related"}[g.r.Intn(3)]
	fmt.Fprintf(b, "Content-Type: multipart/%s;%s boundary=\"%s\"%s%s", mt, nl, bd, nl, nl)
	switch g.r.Intn(5) {
	case 1:
		b.WriteString(nl)
	case 2:
		b.WriteString("This is a multi-part message in MIME format." + nl + nl)
	case 3:
		b.WriteString("about --" + bd + " here" + nl + "--" + bd + "X" + nl)
	}
	for n := g.r.Intn(3); n >= 0; n-- {
		b.WriteString("--" + bd + g.lwsp() + nl)
		g.entity(b, depth+1)
		b.WriteString(nl)
	}
	b.WriteString("--" + bd + "--" + g.lwsp())
	if g.r.Intn(3) > 0 {
		b.WriteString(nl)
		if g.r.Intn(3) == 0 {
			b.WriteString("epilogue" + nl + nl)
		}
	}
}

func leavesOf(p *Part, out *[]*Part) {
	if len(p.Children) == 0 {
		*out = append(*out, p)
	}
	for _, c := range p.Children {
		leavesOf(c, out)
	}
}

// Gate: random trees round-trip byte-identically through Parse→Bytes, and
// with one leaf modified, every other leaf, and every subtree not
// containing it, is written byte-identically.
func TestRandomTreeRoundTrip(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	n := 3000
	if testing.Short() {
		n = 300
	}
	parsed := 0
	for i := 0; i < n; i++ {
		g := &genTree{r: r, nl: "\r\n", used: map[string]bool{}}
		if r.Intn(4) == 0 {
			g.nl = "\n"
		}
		var b strings.Builder
		b.WriteString("From: a@b.c" + g.nl + "Subject: t" + g.nl)
		g.entity(&b, 0)
		raw := []byte(b.String())
		p, err := Parse(raw)
		if err != nil {
			continue
		}
		parsed++
		out, err := p.Bytes()
		if err != nil || !bytes.Equal(out, raw) {
			t.Fatalf("round trip:\n%q\n%q", raw, out)
		}
		if roundTripProblem(raw) != "" {
			t.Fatal(roundTripProblem(raw))
		}
		// Modify one leaf.
		var leaves []*Part
		leavesOf(p, &leaves)
		k := r.Intn(len(leaves))
		orig := make([]string, len(leaves))
		for j, l := range leaves {
			orig[j] = string(l.Body)
		}
		leaves[k].Body = []byte("MODIFIED")
		out, err = p.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		q, err := Parse(out)
		if err != nil {
			t.Fatalf("modified tree does not parse: %v\n%q\n%q", err, raw, out)
		}
		var got []*Part
		leavesOf(q, &got)
		if len(got) != len(leaves) {
			t.Fatalf("leaves %d, want %d:\n%q\n%q", len(got), len(leaves), raw, out)
		}
		for j, l := range got {
			want := orig[j]
			if j == k {
				want = "MODIFIED"
			}
			if string(l.Body) != want {
				t.Fatalf("leaf %d = %q, want %q:\n%q\n%q", j, l.Body, want, raw, out)
			}
		}
		// Subtrees without the modified leaf keep their bytes.
		var same func(a, b *Part)
		same = func(a, b *Part) {
			var la []*Part
			leavesOf(a, &la)
			has := false
			for _, l := range la {
				has = has || l == leaves[k]
			}
			if !has && !bytes.Equal(a.Raw, b.Raw) {
				t.Fatalf("unmodified subtree changed:\n%q\n%q", a.Raw, b.Raw)
			}
			for j := range a.Children {
				same(a.Children[j], b.Children[j])
			}
		}
		same(p, q)
	}
	if parsed < n/2 {
		t.Fatalf("only %d of %d generated trees parsed", parsed, n)
	}
}

// roundTripProblem checks the property FuzzParse checks: whatever parses is
// written back byte-identically.
func roundTripProblem(raw []byte) string {
	p, err := Parse(raw)
	if err != nil {
		return ""
	}
	out, err := p.Bytes()
	if err != nil || !bytes.Equal(out, raw) {
		return fmt.Sprintf("Parse→Bytes not identical (%v):\n%q\n%q", err, raw, out)
	}
	return ""
}

// LOW: the preamble and epilogue are relayed as they are, so a begin line
// in them is defanged (and the file quarantined) like one in body text.
func TestFramesDefanged(t *testing.T) {
	const block = "begin 644 a.exe\r\n#35H*\r\nend\r\n"
	raw := "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n" + block + "--M\r\n" +
		"Content-Type: text/plain\r\n\r\nhello\r\n--M--\r\n" + block
	p := mustParse(t, []byte(raw))
	res, err := Extract(p, Options{SignedPassthrough: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Defanged != 2 || len(res.Attachments) != 2 || res.Attachments[0].Filename != "a.exe" || res.Attachments[1].Filename != "a.exe" {
		t.Fatalf("result %+v", res)
	}
	out, err := p.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	q := mustParse(t, out)
	if HasEncodedLine(q.Preamble) || HasEncodedLine(q.Epilogue) || !strings.Contains(string(q.Preamble), " begin 644 a.exe") {
		t.Fatalf("frames not defanged:\n%s", out)
	}
	if string(q.Children[0].Body) != "hello" {
		t.Fatalf("body changed:\n%s", out)
	}

	// Signed passthrough does not carry such a frame past the gateway.
	signed := roundTripCorpus(t)["pgp-signed-nested.mime"]
	s := strings.Replace(string(signed), "--B20--\r\n", "--B20--\r\n"+block, 1)
	p = mustParse(t, []byte(s))
	if res, err := Extract(p, Options{SignedPassthrough: true}); err != nil || res.Skipped != "" || res.Defanged == 0 {
		t.Fatalf("signed with a begin line in an epilogue: %v %+v", err, res)
	}
}
