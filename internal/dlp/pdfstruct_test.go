package dlp

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ledongthuc/pdf"
)

// pdfStream is a stream object body.
func pdfStream(dict, data string) string {
	return fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", dict, len(data), data)
}

// buildPDF numbers objs from 1 (object 1 must be the catalog). prev, when
// set, adds a /Prev to the trailer pointing at the file's own xref table.
func buildPDF(objs []string, prevSelf bool) []byte {
	var b bytes.Buffer
	var offs []int
	b.WriteString("%PDF-1.4\n")
	for i, o := range objs {
		offs = append(offs, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	prev := ""
	if prevSelf {
		prev = fmt.Sprintf(" /Prev %d", xref)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R%s >>\nstartxref\n%d\n%%%%EOF\n", len(offs)+1, prev, xref)
	return b.Bytes()
}

const helvetica = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"

// extractPDFPromptly runs the extractor on a PDF and fails if it does not
// return within a few seconds (the parser used to spin forever).
func extractPDFPromptly(t *testing.T, data []byte) (Extracted, string) {
	t.Helper()
	type result struct {
		ex   Extracted
		text string
	}
	done := make(chan result, 1)
	go func() {
		ex := Extract("첨부 a.pdf", "a.pdf", data, DefaultLimits())
		var sb strings.Builder
		for _, tx := range ex.Texts {
			sb.WriteString(tx.Content)
		}
		done <- result{ex, sb.String()}
	}()
	limit := 10 * time.Second
	if raceEnabled {
		limit *= 4
	}
	select {
	case r := <-done:
		return r.ex, r.text
	case <-time.After(limit):
		t.Fatalf("PDF extraction did not return within %v", limit)
	}
	return Extracted{}, ""
}

// M2: a page tree whose /Kids or /Parent point back made the parser's
// Page and findInherited loop forever; a /Prev cycle of cross-reference
// sections did the same inside NewReader.
func TestPDFStructureCyclesReturnPromptly(t *testing.T) {
	page := "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
	content := pdfStream("", "BT /F1 12 Tf 72 720 Td (주민번호 900101-1234567) Tj ET")
	cases := map[string][]string{
		// The page tree lists itself as a kid (after the real page).
		"kids cycle": {"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R 2 0 R] /Count 2 >>",
			page, content, helvetica},
		// A kid that points back to the root through an intermediate node.
		"kids loop": {"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [6 0 R 3 0 R] /Count 3 >>",
			page, content, helvetica, "<< /Type /Pages /Kids [2 0 R] /Count 2 >>"},
		// Resources inherited through a /Parent chain that loops.
		"parent cycle": {"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 6 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>", content, helvetica,
			"<< /Type /Pages /Parent 3 0 R /Kids [3 0 R] >>"},
		// A page that is its own parent.
		"self parent": {"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>", content, helvetica},
	}
	for name, objs := range cases {
		ex, text := extractPDFPromptly(t, buildPDF(objs, false))
		if !strings.Contains(text, "900101-1234567") {
			t.Errorf("%s: page text not extracted: %q %v", name, text, ex.Problems)
		}
		if !strings.Contains(strings.Join(ex.Problems, " "), "순환") {
			t.Errorf("%s: cycle not reported: %v", name, ex.Problems)
		}
	}
	// A pages node whose only kid is itself: no page, nothing loops.
	ex, _ := extractPDFPromptly(t, buildPDF([]string{"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>"}, false))
	if len(ex.Problems) == 0 {
		t.Errorf("self-referencing pages node not reported: %+v", ex)
	}
	// /Prev pointing at the same cross-reference table: the read guard
	// stops the parser and the attachment is escalated.
	ex, _ = extractPDFPromptly(t, buildPDF(cases["kids cycle"][:2:2], true))
	if !ex.Truncated || !strings.Contains(strings.Join(ex.Problems, " "), "PDF 구조") {
		t.Errorf("xref /Prev cycle: truncated=%v %v", ex.Truncated, ex.Problems)
	}
	// The whole message is escalated for the guard, and uninspectable for
	// a page-tree cycle.
	rep := scanRaw(t, attachmentsMail(map[string][]byte{"a.pdf": buildPDF(cases["kids cycle"][:2:2], true)}))
	if !rep.Escalated {
		t.Errorf("xref /Prev cycle not escalated: %v", rep.Uninspectable)
	}
	rep = scanRaw(t, attachmentsMail(map[string][]byte{"a.pdf": buildPDF(cases["kids loop"], false)}))
	if !hasRRN(rep) || len(rep.Uninspectable) == 0 {
		t.Errorf("kids loop: rrn=%v %v", hasRRN(rep), rep.Uninspectable)
	}
}

// The read guard also stops at the scan deadline.
func TestPDFGuardStopsOnContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := newPDFGuard(ctx, []byte("%PDF-1.4"))
	defer func() {
		if _, ok := recover().(pdfGuardStop); !ok || !g.tripped {
			t.Fatal("guard did not stop on a cancelled context")
		}
	}()
	g.ReadAt(make([]byte, 4), 0)
}

// pdfRefOf reads the parser's unexported object reference: distinct
// objects have distinct references, a direct value carries its holder's.
func TestPDFRefOf(t *testing.T) {
	data := buildPDF([]string{"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 /D << /X 1 >> >>",
		"<< /Type /Page /Parent 2 0 R >>"}, false)
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	pages := r.Trailer().Key("Root").Key("Pages")
	kid := pages.Key("Kids").Index(0)
	if got := pdfRefOf(pages); got != (pdfRef{2, 0}) {
		t.Fatalf("pages ref = %+v", got)
	}
	if got := pdfRefOf(kid); got != (pdfRef{3, 0}) {
		t.Fatalf("kid ref = %+v", got)
	}
	if got := pdfRefOf(pages.Key("D")); got != (pdfRef{2, 0}) {
		t.Fatalf("direct dict ref = %+v", got)
	}
}

// identityCMap maps every byte to the character 0x41 places further
// ('0' -> 'q'): a font whose codes are not ASCII.
const shiftedCMap = "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n" +
	"1 begincodespacerange <00> <FF> endcodespacerange\n" +
	"1 beginbfrange <00> <7F> <0041> endbfrange\n" +
	"endcmap CMapName currentdict /CMap defineresource pop end end"

// L1: fonts were cached by resource name across pages, so a later page
// whose /F1 is another font was decoded with the first page's font.
func TestPDFFontsCachedByObject(t *testing.T) {
	data := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
		"<< /Type /Page /Parent 2 0 R /Contents 5 0 R /Resources << /Font << /F1 7 0 R >> >> >>",
		"<< /Type /Page /Parent 2 0 R /Contents 6 0 R /Resources << /Font << /F1 9 0 R >> >> >>",
		pdfStream("", "BT /F1 12 Tf (\x01\x02\x03) Tj ET"),
		pdfStream("", "BT /F1 12 Tf (주민번호 900101-1234567) Tj ET"),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Custom /ToUnicode 8 0 R >>",
		pdfStream("", shiftedCMap),
		helvetica,
	}, false)
	_, text := extractPDFPromptly(t, data)
	if !strings.Contains(text, "900101-1234567") {
		t.Fatalf("second page decoded with the first page's font: %q", text)
	}
	if !strings.Contains(text, "BCD") {
		t.Fatalf("first page's own font not used: %q", text)
	}
}

// L2: text inside Form XObjects (drawn with Do) was not extracted. Forms
// are read once each, a form that draws itself ends, and nesting is
// bounded.
func TestPDFFormXObjectText(t *testing.T) {
	data := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /XObject << /X1 5 0 R >> >> >>",
		pdfStream("", "q /X1 Do Q q /X1 Do Q"),
		pdfStream("/Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /Font << /F1 6 0 R >> /XObject << /X2 7 0 R >> >>",
			"BT /F1 12 Tf (주민번호 900101-1234567) Tj ET /X2 Do"),
		helvetica,
		// X2 draws X1 again (a cycle) and itself.
		pdfStream("/Type /XObject /Subtype /Form /BBox [0 0 1 1] /Resources << /XObject << /X1 5 0 R /X2 7 0 R >> /Font << /F1 6 0 R >> >>",
			"/X1 Do /X2 Do BT /F1 12 Tf (inner form) Tj ET"),
	}, false)
	ex, text := extractPDFPromptly(t, data)
	if !strings.Contains(text, "900101-1234567") || !strings.Contains(text, "inner form") {
		t.Fatalf("form XObject text missing: %q %v", text, ex.Problems)
	}
	if n := strings.Count(text, "900101-1234567"); n != 1 {
		t.Errorf("form read %d times", n)
	}
	rep := scanRaw(t, attachmentsMail(map[string][]byte{"f.pdf": data}))
	if !hasRRN(rep) || rep.Escalated {
		t.Fatalf("form XObject: rrn=%v escalated=%v %v", hasRRN(rep), rep.Escalated, rep.Uninspectable)
	}
	// A chain of forms deeper than the limit is escalated, not followed.
	objs := []string{"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /XObject << /X 5 0 R >> >> >>",
		pdfStream("", "/X Do")}
	for i := 0; i < maxPDFFormDepth+3; i++ {
		objs = append(objs, pdfStream(fmt.Sprintf("/Subtype /Form /Resources << /XObject << /X %d 0 R >> >>", len(objs)+2), "/X Do"))
	}
	objs = append(objs, pdfStream("/Subtype /Form", "BT (deep) Tj ET"))
	ex, _ = extractPDFPromptly(t, buildPDF(objs, false))
	if !ex.Truncated {
		t.Errorf("form nesting past the limit not escalated: %v", ex.Problems)
	}
}
