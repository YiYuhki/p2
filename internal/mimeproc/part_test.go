package mimeproc

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-message/textproto"
)

// refParse is the previous io.ReadAll-based parser built on go-message's
// MultipartReader. Parse must produce the same tree (or also fail).
func refParse(raw []byte) (*Part, error) {
	br := bufio.NewReader(bytes.NewReader(raw))
	h, err := textproto.ReadHeader(br)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(br)
	if err != nil {
		return nil, err
	}
	count := 1
	return refEntity(h, body, 0, &count)
}

func refEntity(h textproto.Header, body []byte, depth int, count *int) (*Part, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	p := &Part{Header: h}
	mt, params := p.MediaType()
	if !strings.HasPrefix(mt, "multipart/") {
		p.Body = body
		return p, nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, fmt.Errorf("no boundary")
	}
	split := func(boundary string) error {
		// (The preamble is not compared: MultipartReader does not expose
		// it. See TestRoundTripCorpus for the preamble kept exactly.)
		p.Children = nil
		mr := textproto.NewMultipartReader(bytes.NewReader(body), boundary)
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			pb, err := io.ReadAll(part)
			if err != nil {
				return err
			}
			if *count++; *count > maxParts {
				return ErrTooManyParts
			}
			child, err := refEntity(part.Header, pb, depth+1, count)
			if err != nil {
				return err
			}
			p.Children = append(p.Children, child)
		}
	}
	err := split(boundary)
	if err != nil && err != ErrTooManyParts && err != ErrTooDeep {
		// Same fallback as parseEntity: the first of repeated boundary values.
		if fb := firstParam(h.Get("Content-Type"), "boundary"); fb != "" && fb != boundary {
			err = split(fb)
		}
	}
	if err != nil {
		return nil, err
	}
	if len(p.Children) == 0 {
		return nil, fmt.Errorf("no parts")
	}
	return p, nil
}

func dumpTree(p *Part, b *strings.Builder, depth int) {
	fmt.Fprintf(b, "%d hdr=", depth)
	f := p.Header.Fields()
	for f.Next() {
		fmt.Fprintf(b, "%q:%q;", f.Key(), f.Value())
	}
	fmt.Fprintf(b, " body=%q n=%d\n", p.Body, len(p.Children))
	for _, c := range p.Children {
		dumpTree(c, b, depth+1)
	}
}

// anyUnclosed reports a multipart parsed without its close delimiter.
func (p *Part) anyUnclosed() bool {
	return p.orig.multipart && p.orig.closeAt < 0 || slices.ContainsFunc(p.Children, (*Part).anyUnclosed)
}

func checkSameAsRef(t *testing.T, raw []byte) {
	t.Helper()
	got, gerr := Parse(raw)
	want, werr := refParse(raw)
	if gerr == nil && got.anyUnclosed() {
		return // an error to MultipartReader; see TestUnclosedMultipart
	}
	if (gerr == nil) != (werr == nil) {
		t.Fatalf("error mismatch for %q: got %v, ref %v", raw, gerr, werr)
	}
	if gerr != nil {
		return
	}
	var gs, ws strings.Builder
	dumpTree(got, &gs, 0)
	dumpTree(want, &ws, 0)
	if gs.String() != ws.String() {
		t.Fatalf("tree mismatch for %q:\n got: %s\nwant: %s", raw, gs.String(), ws.String())
	}
}

var parseCorpus = []string{
	"From: a@b\r\n\r\nbody",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x--\r\n",
	"Content-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: text/plain\n\nhi\n--x\n\nbare\n--x--\n",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\npreamble\r\n--x \t\r\n\r\n\r\n--x\r\nA: b\r\n\r\n--x--",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nbody --x inline\r\n--xy\r\n--x-\r\n--x--  \r\nepilogue",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nno close",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\na\r\n--x\r\ngarbage\r\n--x--\r\n",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\na\r\n--x--junk\r\n",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x--\r\n",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nBad Header\r\n\r\na\r\n--x--\r\n",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: multipart/alternative; boundary=y\r\n\r\n--y\r\n\r\nin\r\n--y--\r\n--x--\r\n",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\nA: b\n\nlf\r\n--x--\r\n",
	"Content-Type: multipart/mixed; boundary=x; boundary=z\r\n\r\n--x\r\n\r\nfirst\r\n--x--\r\n",
	"Content-Type: multipart/mixed; boundary=x; boundary=z\r\n\r\n--z\r\n\r\nlast\r\n--z--\r\n",
}

func TestParseMatchesMultipartReader(t *testing.T) {
	for _, s := range parseCorpus {
		checkSameAsRef(t, []byte(s))
	}
}

func FuzzParseMatchesMultipartReader(f *testing.F) {
	for _, s := range parseCorpus {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 4000 { // MultipartReader errors on lines > its 4 KiB buffer
			return
		}
		checkSameAsRef(t, raw)
	})
}

// deepMessage builds a message nested depth levels deep around a leaf of
// leafSize bytes.
func deepMessage(depth, leafSize int) []byte {
	var b bytes.Buffer
	b.WriteString("From: a@b\r\n")
	for i := 0; i < depth; i++ {
		fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=b%02d\r\n\r\n--b%02d\r\n", i, i)
	}
	b.WriteString("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	line := strings.Repeat("QUFB", 19) + "\r\n"
	for b.Len() < leafSize {
		b.WriteString(line)
	}
	for i := depth - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "\r\n--b%02d--\r\n", i)
	}
	return b.Bytes()
}

// TestParseDeepNestingMemoryBounded guards against per-level copies: a 5 MB
// leaf at depth 31 used to cost >300 MB to parse and serialise.
func TestParseDeepNestingMemoryBounded(t *testing.T) {
	raw := deepMessage(maxDepth-1, 5<<20)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	root, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	out, err := root.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc
	if limit := uint64(10 * len(raw)); alloc > limit {
		t.Fatalf("parse+serialise of %d-byte message allocated %d bytes (> %d)", len(raw), alloc, limit)
	}
	if !bytes.Equal(out, raw) {
		t.Fatal("round trip changed the message")
	}
	// The leaf body aliases the input.
	leaf := root
	for len(leaf.Children) > 0 {
		leaf = leaf.Children[0]
	}
	if len(leaf.Body) == 0 || cap(leaf.Body) != len(leaf.Body) {
		t.Fatalf("leaf body len=%d cap=%d", len(leaf.Body), cap(leaf.Body))
	}
}

func TestBoundaryCollisionRegenerated(t *testing.T) {
	raw := "Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nhello\r\n--x--\r\n"
	root, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	root.Children[0].Body = []byte("contains\r\n--x inside\r\n")
	out, err := root.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	re, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, p := re.MediaType(); p["boundary"] == "x" {
		t.Fatal("colliding boundary kept")
	}
	if string(re.Children[0].Body) != "contains\r\n--x inside\r\n" {
		t.Fatalf("body = %q", re.Children[0].Body)
	}
}

func TestSanitizeFilenameHugeIsFast(t *testing.T) {
	name := strings.Repeat("가a", 1<<20/4) + ".pdf"
	// Linear work on 1 MiB takes a few milliseconds (quadratic work takes
	// minutes). The race detector slows it down many times over, and a
	// loaded machine can stall one run: the best of three is compared
	// with a limit scaled for the race detector.
	limit := 100 * time.Millisecond * raceSlowdown
	var got string
	best := time.Duration(1<<63 - 1)
	for range 3 {
		start := time.Now()
		got = SanitizeFilename(name)
		best = min(best, time.Since(start))
		if best <= limit {
			break
		}
	}
	if best > limit {
		t.Fatalf("SanitizeFilename took %v (limit %v)", best, limit)
	}
	if len(got) > maxFilenameBytes || !strings.HasSuffix(got, ".pdf") || !strings.HasPrefix(got, "가a") {
		t.Fatalf("bad truncation: len=%d suffix=%q", len(got), got[len(got)-4:])
	}
	if !strings.HasPrefix(got, strings.Repeat("가a", 10)) {
		t.Fatal("rune split")
	}
}

func TestFilenameRFC2231ContinuationsIsFast(t *testing.T) {
	var cd strings.Builder
	cd.WriteString("attachment")
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&cd, "; filename*%d=\"%s\"", i, strings.Repeat("x", 30))
	}
	fmt.Fprintf(&cd, "; filename*1000=\".exe\"")
	p := &Part{}
	p.Header.Set("Content-Disposition", cd.String())
	start := time.Now()
	got := p.Filename()
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("Filename took %v", d)
	}
	if len(got) > maxFilenameBytes || !strings.HasSuffix(got, ".exe") {
		t.Fatalf("got len=%d %q", len(got), got)
	}
}

// A repeated boundary parameter whose last value matches nothing made the
// whole message unparseable; the first value is tried as a fallback, and the
// part is reported as conflicting either way.
func TestRepeatedBoundaryParameter(t *testing.T) {
	raw := "From: a@corp.example\r\nContent-Type: multipart/mixed; boundary=\"A\"; boundary=\"Z\"\r\n\r\n" +
		"--A\r\nContent-Type: text/plain\r\n\r\nhello\r\n--A--\r\n"
	root, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(root.Children) != 1 {
		t.Fatalf("children = %d, want 1", len(root.Children))
	}
	if !ConflictingContentHeaders(root) {
		t.Fatal("repeated parameter with different values must be conflicting")
	}
	same, err := Parse([]byte(strings.Replace(raw, `boundary="Z"`, `boundary="A"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !ConflictingContentHeaders(same) {
		t.Fatal("a repeated boundary is conflicting whatever its values")
	}
	charset, err := Parse([]byte("Content-Type: text/plain; charset=utf-8; charset=\"utf-8\"\r\n\r\nhello\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ConflictingContentHeaders(charset) {
		t.Fatal("another parameter repeated with the same value is not conflicting")
	}
}

// Regression (Rust parity: a 50 MB message of "a:b" lines with no blank line
// was 10M header fields): textproto.ReadHeader read every field, so such a
// block cost gigabytes of heap. ScanHeader bounds a block by field count and
// bytes before anything is parsed.
func TestScanHeaderLimits(t *testing.T) {
	fields := func(n int) []byte {
		var b bytes.Buffer
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "X-F%d: v\r\n continued\r\n", i)
		}
		return b.Bytes()
	}
	at := fields(MaxHeaderFields)
	for _, tc := range []struct {
		name string
		b    []byte
		keep int
		ok   bool
	}{
		{"limit, then body", append(append([]byte{}, at...), "\r\nbody"...), len(at), true},
		{"limit, LF blank line", append(append([]byte{}, at...), "\nbody"...), len(at), true},
		{"limit, no blank line", at, len(at), true},
		{"last line without newline", []byte("A: b\r\nC: d"), 10, true},
		{"one field over", fields(MaxHeaderFields + 1), len(at), false},
		{"empty", nil, 0, true},
		{"blank first", []byte("\r\nbody"), 0, true},
		{"one huge field", append([]byte("A: b\r\nB: "), bytes.Repeat([]byte("x"), MaxHeaderBytes)...), 6, false},
		{"huge continuation", append([]byte("A: b\r\nB: c\r\n "), bytes.Repeat([]byte("x"), MaxHeaderBytes)...), 6, false},
		{"exactly MaxHeaderBytes", append(append([]byte("A: "), bytes.Repeat([]byte("x"), MaxHeaderBytes-5)...), "\r\n\r\nbody"...), MaxHeaderBytes, true},
		{"MaxHeaderBytes+1", append(append([]byte("A: "), bytes.Repeat([]byte("x"), MaxHeaderBytes-4)...), "\r\n\r\nbody"...), 0, false},
	} {
		keep, ok := ScanHeader(tc.b)
		if keep != tc.keep || ok != tc.ok {
			t.Errorf("%s: ScanHeader = %d, %v; want %d, %v", tc.name, keep, ok, tc.keep, tc.ok)
		}
	}
	// keep is a prefix of whole fields that itself passes.
	if keep, _ := ScanHeaderLimits(fields(50), 10, MaxHeaderBytes); keep != len(fields(10)) {
		t.Errorf("keep = %d, want %d", keep, len(fields(10)))
	}
}

// A headers-only message far over the limits is refused before parsing, at
// the top level and inside a multipart, with bounded allocation (scaled down
// from 50 MB for -race: the scan reads at most MaxHeaderBytes regardless).
func TestParseOversizedHeaderBounded(t *testing.T) {
	headersOnly := bytes.Repeat([]byte("a:b\r\n"), 2<<20) // 10 MiB, 2M fields
	nested := []byte("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n" + strings.Repeat("A: b\r\n", MaxHeaderFields+1) + "\r\nhi\r\n--x--\r\n")
	for name, raw := range map[string][]byte{"top level": headersOnly, "part": nested} {
		if _, err := Parse(raw); !errors.Is(err, ErrHeaderTooLarge) {
			t.Errorf("%s: err = %v, want ErrHeaderTooLarge", name, err)
		}
	}
	allocs := testing.AllocsPerRun(3, func() { _, _ = Parse(headersOnly) })
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	_, _ = Parse(headersOnly)
	runtime.ReadMemStats(&m1)
	if total := m1.TotalAlloc - m0.TotalAlloc; allocs > 50 || total > 64<<10 {
		t.Fatalf("10 MiB headers-only: %v allocs, %d bytes (used to be ~2M fields parsed)", allocs, total)
	}
	// At the limit it still parses.
	ok := []byte(strings.Repeat("A: b\r\n", MaxHeaderFields) + "\r\nbody")
	if p, err := Parse(ok); err != nil || p.Header.Len() != MaxHeaderFields {
		t.Fatalf("%d fields: %v", MaxHeaderFields, err)
	}
}

// A multipart epilogue (what follows the close delimiter) is kept when the
// tree is written back, also when its node is wrapped for the banner or
// its content moves (replaceContent), and a delimiter-like line in it
// makes the boundary change.
func TestEpilogueKept(t *testing.T) {
	raw := "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n" +
		"Content-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\n" +
		"Content-Type: text/plain; charset=us-ascii\r\n\r\nplain\r\n--A\r\n" +
		"Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<p>caf\xff</p>\r\n--A--\r\ninner epilogue\r\n--M--\r\nouter epilogue\r\n"
	p := mustParse(t, []byte(raw))
	if string(p.Epilogue) != "outer epilogue\r\n" || string(p.Children[0].Epilogue) != "inner epilogue" {
		t.Fatalf("epilogues %q %q", p.Epilogue, p.Children[0].Epilogue)
	}
	out, err := p.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(out), "--M--\r\nouter epilogue\r\n") || !strings.Contains(string(out), "--A--\r\ninner epilogue\r\n--M") {
		t.Fatalf("epilogue lost:\n%s", out)
	}

	wrapWithBanner(p.Children[0], bannerLeaf(banner, true))
	p2 := Part{}
	replaceContent(&p2, p)
	for _, root := range []*Part{p, &p2} {
		out, err := root.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		q := mustParse(t, out)
		if string(q.Epilogue) != "outer epilogue\r\n" || string(q.Children[0].Children[0].Epilogue) != "inner epilogue" {
			t.Errorf("epilogue lost after wrapping:\n%s", out)
		}
	}

	// A line in the epilogue that starts like a delimiter makes the
	// boundary change, modified or not (see TestBoundaryPrefixCollides).
	p = mustParse(t, []byte("From: a@b.c\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n\r\nx\r\n--M--\r\n--M\r\n"))
	out, err = p.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "boundary=M") || !strings.HasSuffix(string(out), "--\r\n--M\r\n") {
		t.Errorf("delimiter in the epilogue kept the boundary:\n%s", out)
	}
}
