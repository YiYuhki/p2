package dlp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// textPDF is a one-page PDF with the given content stream and font F1.
func textPDF(content, font string, more ...string) []byte {
	return buildPDF(append([]string{"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		pdfStream("", content), font}, more...), false)
}

// pdfCounts scans a PDF attachment and returns the count of each detector.
func pdfCounts(t *testing.T, data []byte) map[string]int {
	t.Helper()
	rep := scanRaw(t, attachmentsMail(map[string][]byte{"a.pdf": data}))
	out := map[string]int{}
	for _, f := range rep.Findings {
		out[f.Detector] += f.Count
	}
	if rep.Escalated || len(rep.Uninspectable) > 0 {
		t.Errorf("not fully inspected: %v", rep.Uninspectable)
	}
	return out
}

// Tables written by real producers: every row is found, once, and pages of
// business figures hold nothing.
func TestPDFSamples(t *testing.T) {
	files, _ := filepath.Glob("testdata/pdf/*.pdf")
	if len(files) < 12 {
		t.Fatalf("samples missing: %v", files)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		got := pdfCounts(t, data)
		if !strings.HasPrefix(filepath.Base(f), "table-") {
			if len(got) > 0 {
				t.Errorf("%s: %v", f, got)
			}
			continue
		}
		if got["kr_rrn"] != 30 || got["kr_mobile"] != 30 {
			t.Errorf("%s: %v, want 30 resident and 30 mobile numbers", f, got)
		}
	}
}

// Each layout holds the value(s) once.
func TestPDFTextLayouts(t *testing.T) {
	glyphs := func(s string, x, step float64) string {
		var b strings.Builder
		for _, c := range s {
			fmt.Fprintf(&b, "1 0 0 1 %.2f 700 Tm (%c) Tj\n", x, c)
			x += step
		}
		return b.String()
	}
	const rrn = "900101-1234567"
	widths := func(w int) string {
		return fmt.Sprintf("<< /Type /Font /Subtype /TrueType /BaseFont /Sample /Encoding /WinAnsiEncoding /FirstChar 32 /LastChar 126 /Widths [%s] >>",
			strings.Repeat(fmt.Sprint(w, " "), 95))
	}
	const noWidths = "<< /Type /Font /Subtype /TrueType /BaseFont /Sample /Encoding /WinAnsiEncoding >>"
	cases := []struct {
		name, content, font string
		detector            string
		want                int
	}{
		{"kerned", "/F1 10 Tf 50 700 Td [(9001) 30 (01) -40 (-12) 55 (345) -60 (67)] TJ", helvetica, "kr_rrn", 1},
		{"kerned wide", "/F1 10 Tf 50 700 Td [(900) -200 (101-1234567)] TJ", helvetica, "kr_rrn", 1},
		{"cells by Td", "/F1 10 Tf 50 700 Td (Hong1) Tj 60 0 Td (" + rrn + ") Tj 90 0 Td (3000000) Tj", helvetica, "kr_rrn", 1},
		{"cells by Tm", "/F1 1 Tf 10 0 0 10 50 700 Tm (Hong1) Tj 10 0 0 10 110 700 Tm (" + rrn + ") Tj 10 0 0 10 200 700 Tm (3000000) Tj", helvetica, "kr_rrn", 1},
		{"cells by TJ", "/F1 10 Tf 50 700 Td [(Hong1) -3000 (" + rrn + ") -2000 (3000000)] TJ", helvetica, "kr_rrn", 1},
		{"rows by Td", "/F1 10 Tf 50 700 Td (1) Tj 0 -12 Td (" + rrn + ") Tj 0 -12 Td (3000000) Tj", helvetica, "kr_rrn", 1},
		{"rows by TD and T*", "/F1 10 Tf 50 700 Td (1) Tj 0 -12 TD (" + rrn + ") Tj T* (3000000) Tj", helvetica, "kr_rrn", 1},
		{"scaled page", "0.1 0 0 0.1 0 0 cm /F1 100 Tf 500 7000 Td (Hong1) Tj 600 0 Td (" + rrn + ") Tj 900 0 Td (3000000) Tj", helvetica, "kr_rrn", 1},
		{"rotated", "/F1 10 Tf 0 1 -1 0 300 50 Tm (Hong1) Tj 0 1 -1 0 300 110 Tm (" + rrn + ") Tj 0 1 -1 0 312 50 Tm (3000000) Tj", helvetica, "kr_rrn", 1},
		{"glyphs", "/F1 10 Tf " + glyphs(rrn, 50, 5.56), helvetica, "kr_rrn", 1},
		{"glyphs, tracked", "/F1 10 Tf " + glyphs(rrn, 50, 8), helvetica, "kr_rrn", 1},
		{"glyphs, no widths", "/F1 10 Tf " + glyphs(rrn, 50, 7.5), noWidths, "kr_rrn", 1},
		{"glyphs, widths too small", "/F1 10 Tf " + glyphs(rrn, 50, 5.5), widths(100), "kr_rrn", 1},
		{"glyphs, widths too large", "/F1 10 Tf " + glyphs(rrn, 50, 5.5), widths(1000), "kr_rrn", 1},
		{"glyphs, zero widths", "/F1 10 Tf " + glyphs(rrn, 50, 5.5), widths(0), "kr_rrn", 1},
		{"boxes of a form", "/F1 10 Tf " + glyphs(rrn, 50, 20), helvetica, "kr_rrn", 1},
		{"groups apart", "/F1 10 Tf 50 700 Td (900101) Tj 50 0 Td (-) Tj 20 0 Td (1234567) Tj", helvetica, "kr_rrn", 1},
		{"two boxes, labelled", "/F1 10 Tf 50 700 Td (RRN) Tj 50 0 Td (900101) Tj 50 0 Td (1234568) Tj", helvetica, "kr_rrn", 1},
		{"two boxes, no label", "/F1 10 Tf 50 700 Td (No) Tj 50 0 Td (900101) Tj 50 0 Td (1234568) Tj", helvetica, "kr_rrn", 0},
		{"two boxes, hyphenated", "/F1 10 Tf 50 700 Td (No) Tj 50 0 Td (900101-) Tj 50 0 Td (1234568) Tj", helvetica, "kr_rrn", 1},
		{"wrapped", "/F1 10 Tf 50 700 Td (900101-) Tj 0 -12 Td (1234567) Tj", helvetica, "kr_rrn", 1},
		{"card groups", "/F1 10 Tf 50 700 Td (card 4111) Tj 60 0 Td (1111) Tj 26 0 Td (1111) Tj 26 0 Td (1111) Tj", helvetica, "credit_card", 1},
		{"card by word spaces", "/F1 10 Tf 50 700 Td [(card) -300 (4111) -300 (1111) -300 (1111) -300 (1111)] TJ", helvetica, "credit_card", 1},
		{"key wrapped", "/F1 10 Tf 50 700 Td (key AKIAIOSFODNN7E) Tj 0 -12 Td (XAMPLE) Tj", helvetica, "aws_access_key", 1},
		{"label and value cells", "/F1 10 Tf 50 700 Td (password:) Tj 90 0 Td (Tr0ub4dor.x1) Tj 90 0 Td (next) Tj", helvetica, "generic_secret", 1},
		// The minus sign as hyphen (R), from an /Encoding and a /ToUnicode.
		{"minus sign", "/F1 10 Tf 50 700 Td (900101\\0551234567) Tj",
			"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding << /BaseEncoding /WinAnsiEncoding /Differences [45 /minus] >> >>", "kr_rrn", 1},
		{"soft hyphen", "/F1 10 Tf 50 700 Td (900101\\2551234567) Tj", helvetica, "kr_rrn", 1},
		{"Korean CMap", "/F1 10 Tf 50 700 Td <003900300030003100300031002D0031003200330034003500360037> Tj",
			"<< /Type /Font /Subtype /Type0 /BaseFont /HYSMyeongJo-Medium /Encoding /UniKS-UCS2-H /DescendantFonts [<< /Type /Font /Subtype /CIDFontType0 >>] >>", "kr_rrn", 1},
	}
	for _, c := range cases {
		data := textPDF("BT "+c.content+" ET", c.font)
		if got := pdfCounts(t, data); got[c.detector] != c.want {
			ex, text := extractPDFPromptly(t, data)
			t.Errorf("%s: %v, want %s=%d\n%q %v", c.name, got, c.detector, c.want, text, ex.Problems)
		}
	}
}

// Ghostscript writes fonts it cannot embed as Type 3 fonts with made-up
// codes and glyph names; only /ToUnicode says what they show.
func TestPDFType3ToUnicode(t *testing.T) {
	font := "<< /Type /Font /Subtype /Type3 /FontMatrix [0.001 0 0 0.001 0 0] /FontBBox [0 0 1000 1000] /CharProcs << >> " +
		"/FirstChar 65 /LastChar 75 /Widths [556 556 556 556 556 556 556 556 556 556 333] /ToUnicode 6 0 R " +
		"/Encoding << /Type /Encoding /Differences [65 /g53F /g540 /g541 /g543 /g544 /g545 /g547 /g548 /g549 /g54A /g5B5] >> >>"
	cmap := pdfStream("", "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CMapType 2 def\n"+
		"1 begincodespacerange\n<00><ff>\nendcodespacerange\n2 beginbfrange\n<41><4a><0030>\n<4b><4b><002d>\nendbfrange\nendcmap end end")
	// 900101-1234567
	got := pdfCounts(t, textPDF("BT /F1 10 Tf 50 700 Td (JAABABKBCDEFGH) Tj ET", font, cmap))
	if got["kr_rrn"] != 1 {
		t.Errorf("%v, want one resident number", got)
	}
}

// A range of a /ToUnicode map carries into the high byte.
func TestPDFCMapRange(t *testing.T) {
	m := &pdfCMap{memo: map[string]string{}}
	m.define("endbfrange", []pdfCMapArg{{s: "\x00\x10"}, {s: "\x02\x00"}, {s: "\xac\xf0"}})
	if s, ok := m.lookup("\x00\x30"); !ok || s != "\uad10" {
		t.Errorf("got %q", s)
	}
	if _, ok := m.lookup("\x03\x00"); ok {
		t.Error("code outside the range")
	}
}

// Tables with values the detectors delimit differently (addresses, accounts,
// headed columns) count exactly as the same table as text does, however the
// cells are placed.
func TestPDFTableCountsMatchText(t *testing.T) {
	var text strings.Builder
	rows := [][]string{{"No", "Email", "Account no", "Mobile", "Resident", "Qty"}}
	for i := range 30 {
		rows = append(rows, []string{fmt.Sprint(i + 1), fmt.Sprintf("user%d@example.com", i), fmt.Sprintf("110-%d-%d", 200+i, 345678+i),
			fmt.Sprint(1020003000 + i), fmt.Sprintf("%02d0101-1234567", 60+i), fmt.Sprint(i % 7)})
	}
	for _, r := range rows {
		text.WriteString(strings.Join(r, "\t") + "\n")
	}
	want := map[string]int{}
	s := newScanner(t)
	for _, f := range s.ScanText("x", text.String()) {
		want[f.Detector] = f.Count
	}
	if want["email_address"] != 30 || want["bank_account"] != 30 || want["kr_mobile"] != 30 || want["kr_rrn"] != 30 {
		t.Fatalf("bad fixture: %v", want)
	}
	const size = 8.0
	for _, layout := range []string{"Td", "BT", "glyphs", "columns touching nearly", "wrapped"} {
		var b strings.Builder
		if layout != "BT" {
			b.WriteString("BT\n")
		}
		for i, r := range rows {
			y := 810 - 26*float64(i)
			x := 20.0
			for k, cell := range r {
				lines := []string{cell}
				if layout == "wrapped" && k == 2 && i > 0 {
					lines = []string{cell[:8], cell[8:]}
				}
				for n, l := range lines {
					cx := x
					switch layout {
					case "BT":
						fmt.Fprintf(&b, "BT /F1 8 Tf %.2f %.2f Td (%s) Tj ET\n", cx, y, l)
					case "glyphs":
						for _, c := range l {
							fmt.Fprintf(&b, "/F1 8 Tf 1 0 0 1 %.2f %.2f Tm (%c) Tj\n", cx, y, c)
							w, _ := helveticaWidth(byte(c))
							cx += w * size
						}
					default:
						fmt.Fprintf(&b, "/F1 8 Tf 1 0 0 1 %.2f %.2f Tm (%s) Tj\n", cx, y-9*float64(n), l)
					}
				}
				if x += 95; layout == "columns touching nearly" {
					x -= 95
					for _, c := range []byte(cell) {
						w, _ := helveticaWidth(c)
						x += w * size
					}
					x += 0.25 * size
				}
			}
		}
		if layout != "BT" {
			b.WriteString("ET\n")
		}
		if layout == "columns touching nearly" {
			// Columns this close are told from words by the space
			// characters elsewhere.
			b.WriteString("BT /F1 8 Tf 20 20 Td (written with spaces) Tj ET")
		}
		got := map[string]int{}
		for k, v := range pdfCounts(t, textPDF(b.String(), helvetica)) {
			got[k] = v
		}
		for _, d := range []string{"email_address", "bank_account", "kr_mobile", "kr_rrn", "credit_card"} {
			if got[d] != want[d] {
				t.Errorf("%s: %s=%d, want %d", layout, d, got[d], want[d])
			}
		}
	}
}

func helveticaWidth(c byte) (float64, bool) {
	f := &pdfFont{codes: 1, em: 1, simple: pdfNoFont.simple}
	copy(f.simple[' ':], standardWidths("Helvetica"))
	return f.width(int(c))
}

// Neighbouring columns are not joined into values.
func TestPDFBusinessTables(t *testing.T) {
	rows := func(cells func(i int) []string, step float64) string {
		var b strings.Builder
		b.WriteString("BT /F1 9 Tf\n")
		for i := range 40 {
			for k, c := range cells(i) {
				fmt.Fprintf(&b, "1 0 0 1 %.1f %d Tm (%s) Tj\n", 40+step*float64(k), 800-14*i, c)
			}
		}
		return b.String() + "ET"
	}
	cases := map[string]string{
		"code and price": rows(func(i int) []string {
			return []string{fmt.Sprintf("%02d%02d%02d", 50+i, i%12+1, i%28+1), fmt.Sprint(1000000 + i*77777), "4", "1"}
		}, 70),
		"figures": rows(func(i int) []string {
			return []string{"0", "10", fmt.Sprint(2000 + i), fmt.Sprint(3000 + 7*i), "010", fmt.Sprint(2000 + i), fmt.Sprint(3000 + 7*i)}
		}, 70),
		"empty marks": rows(func(i int) []string {
			return []string{fmt.Sprint(110 + i), "-", fmt.Sprint(2000 + i), "-", fmt.Sprint(300000 + i), "account"}
		}, 70),
		"axis": rows(func(i int) []string {
			return []string{"0", "10", "20", "30", "40", "50", "60", fmt.Sprint(70 + i)}
		}, 40),
	}
	// A date (YYMMDD) beside a 7-digit amount, at every distance.
	for _, step := range []float64{33, 36, 40, 50, 57} {
		cases[fmt.Sprint("date and amount ", step)] = rows(func(i int) []string {
			return []string{fmt.Sprintf("2605%02d", i%28+1), fmt.Sprint(3250000 + 77*i), "a b"}
		}, step)
	}
	for name, content := range cases {
		if got := pdfCounts(t, textPDF(content, helvetica)); len(got) > 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The halves of a resident number in two columns are joined below a header
// that says so, however far, and not below one of a birth date.
func TestPDFSplitColumns(t *testing.T) {
	table := func(header string, skipName bool) string {
		var b strings.Builder
		fmt.Fprintf(&b, "BT /F1 9 Tf\n1 0 0 1 40 810 Tm (Name) Tj 1 0 0 1 90 810 Tm (%s) Tj 1 0 0 1 240 810 Tm (Second) Tj 1 0 0 1 300 810 Tm (Memo) Tj\n", header)
		for i := range 40 {
			d := fmt.Sprintf("9001%02d1%05d", i%28+1, 23456+i)
			for k := range 10 { // the check digit
				if v := d + fmt.Sprint(k); validRRN(v) {
					d = v
					break
				}
			}
			if !skipName {
				fmt.Fprintf(&b, "1 0 0 1 40 %d Tm (Hong%d) Tj ", 796-14*i, i)
			}
			fmt.Fprintf(&b, "1 0 0 1 90 %d Tm (%s) Tj 1 0 0 1 135 %d Tm (%s) Tj 1 0 0 1 300 %d Tm (a b) Tj\n",
				796-14*i, d[:6], 796-14*i, d[6:], 796-14*i)
		}
		return b.String() + "ET"
	}
	for _, c := range []struct {
		header   string
		skipName bool
		want     int
	}{{"Resident Registration No", false, 40}, {"RRN", true, 40}, {"Birth", false, 0}} {
		if got := pdfCounts(t, textPDF(table(c.header, c.skipName), helvetica)); got["kr_rrn"] != c.want {
			t.Errorf("%s: %v, want %d", c.header, got, c.want)
		}
	}
	if b := []byte("생년월일"); headerKind(b, false) != colResident || namesResidents(b) || !namesResidents([]byte("생년월일(주민번호)")) {
		t.Error("생년월일 is a birth date only")
	}
}

// The readings are linear in the content: a long stream of single glyphs, of
// saved graphics states or of pieces that join.
func TestPDFTextCost(t *testing.T) {
	limit := 20 * time.Second
	if raceEnabled {
		limit *= 4
	}
	const n = 100000
	for name, op := range map[string]string{
		"glyphs":  "1 0 Td (1) Tj ",
		"boxes":   "20 0 Td (1) Tj ",
		"pieces":  "0 -12 Td (AKIAIOSFODNN7) Tj ",
		"states":  "q 1 0 0 1 1 1 cm (1) Tj ",
		"kerning": "[(1) -100 (1) -1000 (2)] TJ ",
	} {
		data := textPDF("BT /F1 10 Tf "+strings.Repeat(op, n)+" ET", helvetica)
		start := time.Now()
		ex := Extract("a", "a.pdf", data, DefaultLimits())
		if d := time.Since(start); d > limit {
			t.Errorf("%s: %v", name, d)
		}
		t.Logf("%s: %d KB in %v", name, len(data)>>10, time.Since(start))
		size := 0
		for _, tx := range ex.Texts {
			size += len(tx.Content)
		}
		if ex.Truncated || ex.Inflated > int64(3*len(data)) || size > 4*len(data) {
			t.Errorf("%s: truncated=%v inflated=%d text=%d of %d %v", name, ex.Truncated, ex.Inflated, size, len(data), ex.Problems)
		}
	}
}
