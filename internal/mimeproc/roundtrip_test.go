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
		{"Content-Type: multipart/mixed; boundary=b\r\n\r\nsee --b here\r\n-bb\r\n--b\r\n\r\nx\r\n--b--\r\n", "see --b here\r\n-bb\r\n"},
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

// A line that starts with "--" and the boundary is a delimiter to parsers
// that compare only the start of the line (Dovecot; RFC 2046 5.1.1), whatever
// follows, so a multipart with one, wherever it is, gets a new boundary, also
// when nothing else in the message changed. The delimiters of a longer
// boundary nested in it are the exception.
func TestBoundaryPrefixCollides(t *testing.T) {
	long := strings.Repeat("L", 80)
	mixed := func(bd, pre, body, epi string) string {
		return "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=\"" + bd + "\"\r\n\r\n" + pre + "--" + bd +
			"\r\nContent-Type: text/plain\r\n\r\nhi\r\n" + body + "\r\n--" + bd + "--\r\n" + epi
	}
	nested := func(outer, inner, in, after string) string {
		return "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=\"" + outer + "\"\r\n\r\n--" + outer +
			"\r\nContent-Type: multipart/alternative; boundary=\"" + inner + "\"\r\n\r\n--" + inner +
			"\r\nContent-Type: text/plain\r\n\r\nx" + in + "\r\n--" + inner + "--\r\n" + after + "\r\n--" + outer + "--\r\n"
	}
	for name, tc := range map[string]struct {
		raw     string
		collide bool
	}{
		"plain":               {mixed("B2", "pre --B2\r\n", "-B2\r\n --B2\r\nx--B2\r\n--B", "-- \r\nfooter\r\n"), false},
		"longer":              {mixed("B2", "", "--B20\r\nX: y", ""), true},
		"colon":               {mixed("B2", "", "--B2:", ""), true},
		"NUL":                 {mixed("B2", "", "--B2\x00", ""), true},
		"form feed":           {mixed("B2", "", "--B2\f\r\nX: y", ""), true},
		"bare CR":             {mixed("B2", "", "x\r--B2\rX: y", ""), true},
		"bare LF":             {mixed("B2", "", "x\n--B2\nX: y", ""), true},
		"preamble":            {mixed("B2", "--B2 is mentioned\r\n", "", ""), true},
		"preamble, longer":    {mixed("B2", "--B20\r\n", "", ""), true},
		"epilogue":            {mixed("B2", "", "", "--B2\r\nX: y\r\n"), true},
		"epilogue, longer":    {mixed("B2", "", "", "x\r\n--B2x"), true},
		"part header":         {strings.Replace(mixed("B2", "", "", ""), "Content-Type: text", "--B2: x\r\nContent-Type: text", 1), true},
		"nested longer":       {nested("B2", "B20", "", ""), false},
		"nested shorter":      {nested("B20", "B2", "", ""), false},
		"nested, stray inner": {nested("B2", "B20", "\r\n--B200", ""), true},
		"nested, stray outer": {nested("B2", "B20", "\r\n--B2x", ""), true},
		"nested, after close": {nested("B2", "B20", "", "--B20\r\nX: y"), true},
		"70 characters":       {mixed(long+"12345", "", "--"+long[:69], ""), false},
		"70 characters match": {mixed(long+"12345", "", "--"+long[:70]+"9\r\nX: y", ""), true},
		"80 characters match": {mixed(long+"12345", "", "--"+long+"9\r\nX: y", ""), true},
		"nested, same 80":     {nested(long+"1", long+"2", "", ""), true},
	} {
		p := mustParse(t, []byte(tc.raw))
		if p.BodyUnmodified() == tc.collide {
			t.Errorf("%s: BodyUnmodified = %v", name, !tc.collide)
		}
		out, err := p.Bytes()
		if err != nil || (string(out) == tc.raw) == tc.collide {
			t.Errorf("%s: collision %v, written as (%v)\n%q", name, tc.collide, err, out)
		}
		// Modified trees follow the same rule, and the result is stable.
		q := mustParse(t, []byte(tc.raw))
		leaf := q
		for len(leaf.Children) > 0 {
			leaf = leaf.Children[0]
		}
		leaf.Body = append([]byte(nil), leaf.Body...)
		out, err = q.Bytes()
		if err != nil || (string(out) == tc.raw) == tc.collide {
			t.Errorf("%s: modified: collision %v, written as (%v)\n%q", name, tc.collide, err, out)
		}
		if again := mustParse(t, out); !again.BodyUnmodified() {
			t.Errorf("%s: still collides:\n%q", name, out)
		}
	}
	// A prose mention in the preamble is one too (Dovecot starts a part there).
	raw, err := os.ReadFile("testdata/preamble-dash.mime")
	if err != nil {
		t.Fatal(err)
	}
	if mustParse(t, raw).BodyUnmodified() {
		t.Error("preamble-dash.mime relayed with its boundary")
	}
}

// A boundary regenerated inside signed content removes the signature, and
// says so, with signed passthrough too; one outside it does not.
func TestBoundaryCollisionInSigned(t *testing.T) {
	raw := string(roundTripCorpus(t)["pgp-signed-nested.mime"])
	sp := mustParse(t, []byte(raw))
	content := sp.Children[0]
	if !content.IsMultipart() {
		t.Fatal("corpus: signed content is not a multipart")
	}
	inner := strings.Replace(raw, "--"+content.Boundary+"--", "--"+content.Boundary+"9\r\nX: y\r\n\r\nz\r\n--"+content.Boundary+"--", 1)
	wrapper := raw + "--" + sp.Boundary + "\r\nX: y\r\n\r\nz\r\n"
	for _, pass := range []bool{false, true} {
		p := mustParse(t, []byte(inner))
		res, err := Extract(p, Options{SignedPassthrough: pass})
		if err != nil || !res.SignatureRemoved || p.BodyUnmodified() {
			t.Errorf("passthrough %v: collision in signed content: %+v %v", pass, res, err)
		}
		if out, _ := p.Bytes(); strings.Contains(string(out), "multipart/signed") || strings.Contains(string(out), "PGP SIGNATURE") {
			t.Errorf("passthrough %v: broken signature kept:\n%s", pass, out)
		}
		p = mustParse(t, []byte(wrapper))
		res, err = Extract(p, Options{SignedPassthrough: pass})
		if err != nil || res.SignatureRemoved || p.BodyUnmodified() {
			t.Errorf("passthrough %v: collision in the wrapper: %+v %v", pass, res, err)
		}
		if out, _ := p.Bytes(); !bytes.Contains(out, content.Raw) || !strings.Contains(string(out), "multipart/signed") {
			t.Errorf("passthrough %v: signed content changed:\n%s", pass, out)
		}
	}
}

// A NUL in a part's header (some parsers drop it) makes the part ambiguous:
// it is quarantined whole.
func TestNULInPartHeader(t *testing.T) {
	for _, h := range []string{"X: a\x00b\r\n", "Content-Disposition: attach\x00ment; filename=evil.exe\r\n"} {
		raw := "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nhi\r\n--B\r\n" + h + "\r\nMZEVIL\r\n--B--\r\n"
		res, out := rewrite(t, []byte(raw), Options{})
		if len(res.Attachments) != 1 || strings.Contains(string(out), "MZEVIL") {
			t.Errorf("%q: %+v\n%s", h, names(res), out)
		}
	}
}

// LOW regression: a valid multipart/encrypted nested in another multipart was
// kept with a preamble that opens an embedded file in Thunderbird.
func TestNestedEncryptedPreambleDefanged(t *testing.T) {
	enc := func(pre string) string {
		return "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=E\r\n\r\n" + pre +
			"--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--E\r\nContent-Type: application/octet-stream\r\n\r\n" +
			strings.ReplaceAll(armor(pgpEncryptedBinary()), "\n", "\r\n") + "\r\n--E--\r\n"
	}
	signed := "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n--S\r\n%s\r\n--S\r\n" +
		string(mustSignaturePart(t)) + "\r\n--S--\r\n"
	mixed := "Content-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n%s\r\n--M--\r\n"
	const uu = "begin 644 evil.exe\r\n#34I%\r\n`\r\nend\r\n"
	for name, wrap := range map[string]string{"mixed": mixed, "signed": signed} {
		res, out := rewrite(t, []byte(fmt.Sprintf(wrap, enc(uu))), Options{})
		if !hasName(res, "evil.exe") || HasEncodedLine([]byte(out)) {
			t.Errorf("%s: %v\n%s", name, names(res), out)
		}
		if res, _ := rewrite(t, []byte(fmt.Sprintf(wrap, enc(""))), Options{}); len(res.Attachments) != 0 {
			t.Errorf("%s: clean encrypted part not kept: %v", name, names(res))
		}
	}
}

// mustSignaturePart is the signature part of the signed corpus message.
func mustSignaturePart(t *testing.T) []byte {
	t.Helper()
	b, err := mustParse(t, roundTripCorpus(t)["pgp-signed-nested.mime"]).Children[1].Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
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
		b.WriteString("about --" + bd + " here" + nl + "-" + bd + "X" + nl)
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
