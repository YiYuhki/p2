package dlp

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"fmt"
	"image"
	"image/png"
	"runtime"
	"strings"
	"testing"
	"time"
)

// textBombPDF builds a one-page PDF whose Flate content stream shows about
// textBytes of text from a small file.
func textBombPDF(t *testing.T, textBytes int) []byte {
	t.Helper()
	var content bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&content, zlib.BestCompression)
	line := []byte("(" + strings.Repeat("A", 1000) + ") Tj\n")
	zw.Write([]byte("BT /F1 12 Tf 72 720 Td\n"))
	for n := 0; n < textBytes; n += 1000 {
		zw.Write(line)
	}
	zw.Write([]byte("ET\n"))
	zw.Close()
	var b bytes.Buffer
	var offs []int
	obj := func(s string) {
		offs = append(offs, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", len(offs), s)
	}
	b.WriteString("%PDF-1.4\n")
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	obj("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>")
	obj(fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", content.Len(), content.Bytes()))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offs)+1, xref)
	return b.Bytes()
}

func zipFiles(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, data := range files {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Regression (H1): PDF text was read up to MaxInflate per PDF without being
// charged to the attachment's budget and every chunk was kept until the
// end, so six ~660 KB PDFs (each ~193 MB of text) in one zip took 2.6 GB
// and two minutes, and were not escalated.
func TestPDFTextBombBoundedAndEscalated(t *testing.T) {
	pdf := textBombPDF(t, 193<<20)
	files := map[string][]byte{}
	for i := 0; i < 6; i++ {
		files[fmt.Sprintf("report%d.pdf", i)] = pdf
	}
	raw := []byte(strings.ReplaceAll(attachmentsMail(map[string][]byte{"reports.zip": zipFiles(t, files)}), "\n", "\r\n"))
	t.Logf("pdf %d KB, mail %d KB", len(pdf)>>10, len(raw)>>10)
	s, err := NewScanner(Options{ScanAttachments: true})
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	rep := s.ScanMessage(context.Background(), raw)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("took %v, allocated %d MiB", took, alloc>>20)
	limit := 15 * time.Second
	if raceEnabled {
		limit *= 8
	}
	if took > limit {
		t.Errorf("scan took %v", took)
	}
	if alloc > 300<<20 {
		t.Errorf("scan allocated %d MiB", alloc>>20)
	}
	if !rep.Escalated {
		t.Errorf("text bomb not escalated: %v", rep.Uninspectable)
	}
}

type zipEntry struct {
	name string
	data []byte
}

func zipOrdered(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, e := range entries {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		w.Write(e.data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// tinyPNG is a valid 2x2 PNG (too small to be OCR'd).
func tinyPNG() []byte {
	var b bytes.Buffer
	png.Encode(&b, image.NewGray(image.Rect(0, 0, 2, 2)))
	return b.Bytes()
}

// deck builds a pptx with slides slides, each with notes, relationships and
// a picture, in the order PowerPoint writes them; the last slide holds
// last.
func deck(t *testing.T, slides int, last string) []byte {
	t.Helper()
	img := tinyPNG()
	es := []zipEntry{{"[Content_Types].xml", []byte("<Types/>")}, {"ppt/presentation.xml", []byte("<p:presentation/>")}}
	for i := 1; i <= slides; i++ {
		text := fmt.Sprintf("슬라이드 %d 매출 현황", i)
		if i == slides {
			text = last
		}
		es = append(es,
			zipEntry{fmt.Sprintf("ppt/slides/slide%d.xml", i), []byte("<p:sld><a:p><a:t>" + text + "</a:t></a:p></p:sld>")},
			zipEntry{fmt.Sprintf("ppt/slides/_rels/slide%d.xml.rels", i), []byte("<Relationships/>")},
			zipEntry{fmt.Sprintf("ppt/notesSlides/notesSlide%d.xml", i), []byte(fmt.Sprintf("<p:notes><a:p><a:t>메모 %d</a:t></a:p></p:notes>", i))},
			zipEntry{fmt.Sprintf("ppt/notesSlides/_rels/notesSlide%d.xml.rels", i), []byte("<Relationships/>")},
			zipEntry{fmt.Sprintf("ppt/media/image%d.png", i), img})
	}
	return zipOrdered(t, es)
}

// Regression (M2): officeZip counted media against MaxEntries by zip entry
// index, so a deck with a few hundred slides (notes and relationships
// included) was escalated and the XML of later slides was never read.
// Ordinary size and shape limits are not evasion: they are never escalated.
func TestLargeDeckAndManyFilesNotEscalated(t *testing.T) {
	for _, slides := range []int{300, 520} {
		rep := scanRaw(t, attachmentsMail(map[string][]byte{"deck.pptx": deck(t, slides, testRRN)}))
		if rep.Escalated || len(rep.Uninspectable) != 0 {
			t.Errorf("%d slides: escalated=%v %v", slides, rep.Escalated, rep.Uninspectable)
		}
		if !hasRRN(rep) {
			t.Errorf("%d slides: text of the last slide not scanned", slides)
		}
	}
	var es []zipEntry
	for i := 0; i < 1200; i++ {
		es = append(es, zipEntry{fmt.Sprintf("files/f%04d.txt", i), []byte(fmt.Sprintf("항목 %d\n", i))})
	}
	es = append(es, zipEntry{"files/last.txt", []byte(testRRN + "\n")})
	rep := scanRaw(t, attachmentsMail(map[string][]byte{"many.zip": zipOrdered(t, es)}))
	if rep.Escalated || len(rep.Uninspectable) != 0 || !hasRRN(rep) {
		t.Errorf("1200-file zip: escalated=%v rrn=%v %v", rep.Escalated, hasRRN(rep), rep.Uninspectable)
	}
	// Past the (configurable) entry limit the rest is unread: the limit is
	// far above real archives, so that is escalated (H1).
	lim := smallLimits()
	lim.MaxEntries = 100
	rep = scanWith(t, lim, attachmentsMail(map[string][]byte{"many.zip": zipOrdered(t, es)}))
	if !rep.Escalated || !strings.Contains(strings.Join(rep.Uninspectable, " "), "파일 수") {
		t.Errorf("entry limit: escalated=%v %v", rep.Escalated, rep.Uninspectable)
	}
}

// Regression (LOW): office packages nested in each other's media folders
// were followed without a depth limit. Nesting past the (generous) limit is
// escalated (H1).
func TestNestedOfficeDepthLimited(t *testing.T) {
	doc := zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
		{"word/document.xml", []byte("<d><p>" + testRRN + "</p></d>")}})
	for i := 0; i < 8; i++ {
		doc = zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
			{"word/document.xml", []byte(fmt.Sprintf("<d><p>level %d</p></d>", i))},
			{"word/media/inner.docx", doc}})
	}
	rep := scanRaw(t, attachmentsMail(map[string][]byte{"deep.docx": doc}))
	if hasRRN(rep) || !rep.Escalated || !strings.Contains(strings.Join(rep.Uninspectable, " "), "중첩") {
		t.Fatalf("office nesting not limited: rrn=%v escalated=%v %v", hasRRN(rep), rep.Escalated, rep.Uninspectable)
	}
}

// (c) The inflate budget is also bounded per message: many attachments do
// not multiply it. Running out with content unread is escalated whatever
// the compression ratio (H1): padding must not hide a later attachment.
func TestMessageInflateCap(t *testing.T) {
	lim := smallLimits()
	lim.MaxInflate, lim.MaxMessageInflate = 256<<10, 512<<10
	files := map[string][]byte{}
	for i := 0; i < 4; i++ {
		var b strings.Builder
		for j := 0; b.Len() < 200<<10; j++ {
			fmt.Fprintf(&b, "%08x %d\n", uint32(j*2654435761)^uint32(i), j)
		}
		files[fmt.Sprintf("log%d.zip", i)] = zipFiles(t, map[string][]byte{"log.txt": []byte(b.String())})
	}
	rep := scanWith(t, lim, attachmentsMail(files))
	if !rep.Escalated || !strings.Contains(strings.Join(rep.Uninspectable, " "), "압축 해제 한도") {
		t.Fatalf("message inflate cap: escalated=%v %v", rep.Escalated, rep.Uninspectable)
	}
	// Attachments that each stay within their own budget but together
	// expand the message at a bomb-like ratio escalate.
	for i := 0; i < 4; i++ {
		files[fmt.Sprintf("log%d.zip", i)] = zipFiles(t, map[string][]byte{"log.txt": []byte(strings.Repeat("0", 200<<10))})
	}
	rep = scanWith(t, lim, attachmentsMail(files))
	if !rep.Escalated {
		t.Fatalf("bomb-like message expansion not escalated: %v", rep.Uninspectable)
	}
}

// Extraction stops when the context ends, and that is escalated.
func TestExtractStopsOnContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	data := zipFiles(t, map[string][]byte{"a.txt": []byte(testRRN)})
	ex := extract(ctx, "첨부 a.zip", "a.zip", data, DefaultLimits(), 1<<20, builtinOverlap(), extractImageOpts,
		func(string) func(string, int, int, bool) { return func(string, int, int, bool) {} })
	if !ex.Truncated || len(ex.Problems) == 0 {
		t.Fatalf("cancelled extraction not truncated: %+v", ex)
	}
}

// Regression (LOW): the chunk overlap (1 KiB) was shorter than the JWT
// detector's 8 KiB window, values in the overlap were counted twice, and
// bulk thresholds applied per chunk.
func TestChunkOverlapAndAdditiveCounts(t *testing.T) {
	lim := smallLimits()
	size := max(lim.MaxTextPerFile, 2*builtinOverlap())
	jwt := "eyJ" + strings.Repeat("a", 3000) + ".eyJ" + strings.Repeat("b", 3000) + ".sig" + strings.Repeat("c", 20)
	for _, at := range []int{size - 2000, size - builtinOverlap()/2 - 100, size - builtinOverlap() + 50} {
		data := strings.Repeat("x ", at/2) + jwt + "\n" + strings.Repeat("y ", size)
		rep := scanWith(t, lim, attachmentsMail(map[string][]byte{"t.txt": []byte(data)}))
		if f, ok := ids(rep.Findings)["jwt"]; !ok || f.Count != 1 {
			t.Errorf("jwt at %d across a chunk boundary: %+v", at, rep.Findings)
		}
	}
	// Four phone numbers in each of three chunks: one bulk finding of 12
	// (the threshold is 5), the overlap not counted twice.
	var b strings.Builder
	for c := 0; c < 3; c++ {
		for i := 0; i < 4; i++ {
			fmt.Fprintf(&b, "연락처 010-%04d-%04d\n", c, 1000+i)
		}
		b.WriteString(strings.Repeat("z", size-builtinOverlap()/2))
	}
	rep := scanWith(t, lim, attachmentsMail(map[string][]byte{"p.txt": []byte(b.String())}))
	if f, ok := ids(rep.Findings)["kr_mobile"]; !ok || f.Count != 12 {
		t.Fatalf("bulk count across chunks: %+v", rep.Findings)
	}
}

// imagePDF builds a one-page PDF with text and n w x h grey Flate images
// (raw pixels inflate to w*h bytes each from a few hundred bytes).
func imagePDF(t *testing.T, n, w, h int, text string) []byte {
	t.Helper()
	objs := []string{"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		pdfStream("", "BT /F1 12 Tf ("+text+") Tj ET"), helvetica}
	for i := 0; i < n; i++ {
		var z bytes.Buffer // a distinct shade each (OCR skips duplicates)
		zw := zlib.NewWriter(&z)
		zw.Write(bytes.Repeat([]byte{byte(i)}, w*h))
		zw.Close()
		objs = append(objs, pdfStream(fmt.Sprintf("/Type /XObject /Subtype /Image /Width %d /Height %d "+
			"/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode", w, h), z.String()))
	}
	return buildPDF(objs, false)
}

// MEDIUM: the raw pixels of PDF images were inflated and charged to the
// attachment's text budget even with OCR off, so an image-heavy PDF ran
// out of it and was escalated. With OCR off images are not decoded; with
// OCR on at most MaxImages are, within their own budget, and running out
// of that only leaves images unread. Modelled with a 1 MiB text budget and
// 50 images of 1 MB of pixels each.
func TestImageHeavyPDFNotEscalated(t *testing.T) {
	lim := smallLimits()
	data := imagePDF(t, 50, 1000, 1000, "주민번호 900101-1234567")
	mail := attachmentsMail(map[string][]byte{"scan.pdf": data})
	rep := scanWith(t, lim, mail)
	if rep.Escalated || !hasRRN(rep) || len(rep.Uninspectable) != 1 ||
		!strings.Contains(rep.Uninspectable[0], "이미지 50개 (OCR 비활성화") {
		t.Fatalf("OCR off: escalated=%v rrn=%v %v", rep.Escalated, hasRRN(rep), rep.Uninspectable)
	}

	scan := func(o OCROptions, lim Limits) (*Report, int32) {
		eng := &fakeOCR{text: "x"}
		o.Engine = eng
		s, err := NewScanner(Options{ScanAttachments: true, Limits: lim, OCR: o})
		if err != nil {
			t.Fatal(err)
		}
		return s.ScanMessage(context.Background(), []byte(mail)), eng.calls.Load()
	}
	// OCR on: only MaxImages images are decoded; the rest is reported.
	rep, calls := scan(OCROptions{MaxImages: 3}, lim)
	if rep.Escalated || !hasRRN(rep) || calls != 3 ||
		!strings.Contains(strings.Join(rep.Uninspectable, " "), "이미지 일부 미검사") {
		t.Fatalf("OCR on: escalated=%v rrn=%v calls=%d %v", rep.Escalated, hasRRN(rep), calls, rep.Uninspectable)
	}
	// The image budget running out leaves the remaining images unread
	// without touching the text or escalating.
	lim.MaxImageInflate = 2<<20 + 1<<19
	rep, calls = scan(OCROptions{MaxImages: 20}, lim)
	if rep.Escalated || !hasRRN(rep) || calls != 2 ||
		!strings.Contains(strings.Join(rep.Uninspectable, " "), "이미지 일부 미검사 (이미지 압축 해제 한도") {
		t.Fatalf("image budget: escalated=%v rrn=%v calls=%d %v", rep.Escalated, hasRRN(rep), calls, rep.Uninspectable)
	}
}
