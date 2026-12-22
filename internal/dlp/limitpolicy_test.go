package dlp

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
)

// nestedZip wraps name/data in levels zip archives.
func nestedZip(t *testing.T, levels int, name string, data []byte) []byte {
	t.Helper()
	for i := 0; i < levels; i++ {
		data = zipOrdered(t, []zipEntry{{name, data}})
		name = fmt.Sprintf("level%d.zip", levels-i)
	}
	return data
}

// logBlock is about n bytes of varied log lines (they compress at an
// ordinary ratio, far from a bomb).
func logBlock(n int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "2026-12-22T10:%02d:%02d.%03d INFO req=%08x user=u%05d path=/api/v1/items/%d status=200 bytes=%d\n",
			i/60%60, i%60, i%1000, uint32(i)*2654435761, i%99991, i*7919%100000, i*31%65536)
	}
	return b.Bytes()[:n]
}

// paddedZip is a zip of a log of padding bytes followed by list.csv with a
// resident number; the log is deflated quickly, or stored (ratio 1).
func paddedZip(t *testing.T, padding int, method uint16) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(w, flate.BestSpeed)
	})
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "logs/app.log", Method: method})
	if err != nil {
		t.Fatal(err)
	}
	block := logBlock(1 << 20)
	for n := 0; n < padding; n += len(block) {
		w.Write(block[:min(len(block), padding-n)])
	}
	w, _ = zw.CreateHeader(&zip.FileHeader{Name: "list.csv", Method: zip.Deflate})
	w.Write([]byte("이름,주민번호\n김철수,900101-1234567\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// H1: the nesting and entry limits are far above real archives (depth 5,
// 10000 entries), so reaching one is itself a sign of evasion: the rest is
// unread and the message is escalated.
func TestNestingLimitEscalates(t *testing.T) {
	csv := []byte("이름,주민번호\n김철수,900101-1234567\n")
	rep := scanRaw(t, attachmentsMail(map[string][]byte{"a.zip": nestedZip(t, 6, "list.csv", csv)}))
	if !rep.Escalated || hasRRN(rep) || !strings.Contains(strings.Join(rep.Uninspectable, " "), "중첩") {
		t.Fatalf("6-level nested zip: escalated=%v rrn=%v %v", rep.Escalated, hasRRN(rep), rep.Uninspectable)
	}
	// Within the limit everything is read and nothing is escalated.
	rep = scanRaw(t, attachmentsMail(map[string][]byte{"a.zip": nestedZip(t, 5, "list.csv", csv)}))
	if rep.Escalated || !hasRRN(rep) || len(rep.Uninspectable) != 0 {
		t.Fatalf("5-level nested zip: escalated=%v rrn=%v %v", rep.Escalated, hasRRN(rep), rep.Uninspectable)
	}
	// gzip and tar count as levels too.
	gz := gzipOf(t, nestedZip(t, 5, "list.csv", csv))
	rep = scanRaw(t, attachmentsMail(map[string][]byte{"a.zip.gz": gz}))
	if !rep.Escalated || hasRRN(rep) {
		t.Fatalf("gzip over 5-level nested zip: escalated=%v rrn=%v %v", rep.Escalated, hasRRN(rep), rep.Uninspectable)
	}
}

// H1: running out of the inflate budget with content unread escalates
// whatever the compression ratio: 201 MiB of ordinary-looking log padding
// in front of list.csv must not end as a mere "uninspectable".
func TestInflatePaddingEscalates(t *testing.T) {
	// Small limits: 1 MiB budget, 1.1 MiB of padding.
	lim := smallLimits()
	z := paddedZip(t, 1<<20+100<<10, zip.Deflate)
	rep := scanWith(t, lim, attachmentsMail(map[string][]byte{"logs.zip": z}))
	if !rep.Escalated || hasRRN(rep) {
		t.Fatalf("padding past the budget: escalated=%v rrn=%v %v", rep.Escalated, hasRRN(rep), rep.Uninspectable)
	}
	if testing.Short() {
		t.Skip("201 MiB padding skipped in -short")
	}
	// Default limits (200 MiB per attachment): 201 MiB of padding, stored
	// uncompressed (no bomb-like ratio at all). The extraction is checked
	// directly (the scanner escalates a truncated extraction, as above) so
	// the padding is not run through every detector.
	z = paddedZip(t, 201<<20, zip.Store)
	lim = DefaultLimits()
	ex := extract(context.Background(), "첨부 logs.zip", "logs.zip", z, lim, lim.MaxInflate, builtinOverlap,
		func(string) func(string, int, int, bool) { return func(string, int, int, bool) {} })
	if !ex.Truncated || !ex.OverBudget || !strings.Contains(strings.Join(ex.Problems, " "), "압축 해제 한도") {
		t.Fatalf("201 MiB padding: truncated=%v %v", ex.Truncated, ex.Problems)
	}
	// The same padding just under the budget reaches list.csv.
	z = paddedZip(t, 199<<20, zip.Store)
	var found bool
	ex = extract(context.Background(), "첨부 logs.zip", "logs.zip", z, lim, lim.MaxInflate, builtinOverlap,
		func(loc string) func(string, int, int, bool) {
			return func(text string, _, _ int, _ bool) {
				found = found || strings.Contains(loc, "list.csv") && strings.Contains(text, "900101-1234567")
			}
		})
	if ex.Truncated || !found {
		t.Fatalf("199 MiB padding: truncated=%v found=%v %v", ex.Truncated, found, ex.Problems)
	}
}

func gzipOf(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(data)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
