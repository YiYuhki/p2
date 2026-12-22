package dlp

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

const testRRN = "주민번호 900101-1234567"

func smallLimits() Limits {
	return Limits{MaxDepth: 3, MaxEntries: 500, MaxInflate: 1 << 20, MaxTextPerFile: 4 << 10}
}

func scanWith(t *testing.T, lim Limits, raw string) *Report {
	t.Helper()
	s, err := NewScanner(Options{ScanAttachments: true, Limits: lim})
	if err != nil {
		t.Fatal(err)
	}
	return s.ScanMessage(context.Background(), []byte(strings.ReplaceAll(raw, "\n", "\r\n")))
}

func attachmentsMail(files map[string][]byte) string {
	var b strings.Builder
	b.WriteString("From: a@corp.example\nContent-Type: multipart/mixed; boundary=\"M\"\n\n--M\nContent-Type: text/plain\n\nsee attached\n")
	for name, data := range files {
		fmt.Fprintf(&b, "--M\nContent-Type: application/octet-stream; name=%q\nContent-Disposition: attachment; filename=%q\nContent-Transfer-Encoding: base64\n\n%s\n",
			name, name, base64.StdEncoding.EncodeToString(data))
	}
	b.WriteString("--M--\n")
	return b.String()
}

// Item (a) from the Rust port: text past the per-file cap was dropped
// without a record. Long text is now scanned in overlapping chunks.
func TestLongExtractedTextScannedInChunks(t *testing.T) {
	lim := smallLimits()
	size := max(lim.MaxTextPerFile, 2*builtinOverlap()) // the chunk size
	pad := strings.Repeat("lorem ipsum dolor sit amet\n", 2*size/27)
	texts, _ := ExtractText("x", "a.txt", []byte(pad+testRRN+"\n"), lim)
	found := false
	for _, tx := range texts {
		found = found || strings.Contains(tx.Content, "900101-1234567")
	}
	if !found || len(texts) < 2 {
		t.Fatalf("text past the cap not kept (%d chunks)", len(texts))
	}
	// A value spanning a chunk end or the ownership boundary in the middle
	// of the overlap is matched whole, and counted once.
	for _, edge := range []int{size, size - builtinOverlap()/2} {
		for off := -20; off < 40; off += 7 {
			data := strings.Repeat("a", edge-off) + " " + testRRN + "\n" + strings.Repeat("b", size)
			rep := scanWith(t, lim, attachmentsMail(map[string][]byte{"b.txt": []byte(data)}))
			n := 0
			for _, f := range rep.Findings {
				if f.Detector == "kr_rrn" {
					n += f.Count
				}
			}
			if n != 1 {
				t.Fatalf("value at offset %d around %d: counted %d times", off, edge, n)
			}
		}
	}
	// Office documents: the text of later parts is no longer dropped once
	// the first part exceeded the cap.
	docx := zipOf(t, map[string]string{"[Content_Types].xml": "<Types/>",
		"word/document.xml": "<d><p>" + strings.Repeat("x ", 20<<10) + "</p></d>",
		"word/footer1.xml":  "<f><p>" + testRRN + "</p></f>"})
	rep := scanWith(t, lim, attachmentsMail(map[string][]byte{"c.docx": docx}))
	if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
		t.Fatalf("text after the cap in an office document missed: %+v", rep.Uninspectable)
	}
	if rep.Escalated {
		t.Fatalf("chunked text must not escalate: %v", rep.Uninspectable)
	}
}

// Item (c) from the Rust port: the inflate budget is per attachment, so
// several ordinary documents in one mail never add up to a "zip bomb"; an
// attachment that does exhaust it escalates.
func TestInflateBudgetPerAttachmentAndEscalates(t *testing.T) {
	lim := smallLimits()
	files := map[string][]byte{}
	for i := 0; i < 4; i++ { // 4 x ~600 KB decompressed, 1 MB budget
		files[fmt.Sprintf("r%d.xlsx", i)] = zipOf(t, map[string]string{"[Content_Types].xml": "<Types/>",
			"xl/sharedStrings.xml": "<sst><si>" + strings.Repeat("매출 1,000원 ", 40<<10) + "</si></sst>"})
	}
	rep := scanWith(t, lim, attachmentsMail(files))
	if rep.Escalated || len(rep.Uninspectable) != 0 {
		t.Fatalf("ordinary multi-xlsx mail flagged: %v", rep.Uninspectable)
	}
	bomb := zipOf(t, map[string]string{"a.txt": strings.Repeat("0", 2<<20), "b.txt": testRRN})
	rep = scanWith(t, lim, attachmentsMail(map[string][]byte{"big.zip": bomb}))
	if !rep.Escalated {
		t.Fatalf("exhausted inflate budget must escalate: %v", rep.Uninspectable)
	}
}

// Item (d) from the Rust port: an image signature alone ("BM", "GIF8")
// classified text as a picture, and non-picture files in an office
// package's media folder were skipped.
func TestLooseImageMagicDoesNotSkipText(t *testing.T) {
	for name, data := range map[string]string{
		"bmw.csv":  "BMW 고객 명단\n김철수," + testRRN + "\n",
		"gif.txt":  "GIF89a 메모 " + testRRN + "\n",
		"tiff.txt": "II*\x00 " + testRRN + "\n",
	} {
		rep := scanRaw(t, attachmentsMail(map[string][]byte{name: []byte(data)}))
		if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
			t.Errorf("%s: text with an image-like signature not scanned: %+v", name, rep)
		}
	}
	docx := zipOf(t, map[string]string{"[Content_Types].xml": "<Types/>",
		"word/document.xml":     "<d><p>hello</p></d>",
		"word/media/image1.png": "BM notes " + testRRN + "\n"})
	rep := scanRaw(t, attachmentsMail(map[string][]byte{"d.docx": docx}))
	if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
		t.Fatalf("text file in an office media folder skipped: %+v", rep)
	}
}
