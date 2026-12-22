package dlp

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ledongthuc/pdf"
)

// One fuzzer for each parser of files that come with outgoing mail. The seeds
// run with the ordinary tests; go test -fuzz=FuzzPDF$ ./internal/dlp goes on
// from them.

// fuzzExtract extracts a file and checks what holds for any.
func fuzzExtract(t *testing.T, name string, data []byte) Extracted {
	lim := DefaultLimits()
	lim.MaxInflate, lim.MaxImageInflate, lim.MaxEntries = 8<<20, 8<<20, 200
	ctx, cancel := context.WithTimeout(context.Background(), slow(5*time.Second))
	defer cancel()
	size := 0
	sink := func(string) func(string, int, int, bool) {
		return func(s string, lo, hi int, _ bool) {
			if lo < 0 || hi < lo || hi > len(s) {
				t.Fatalf("chunk [%d:%d] of %d bytes", lo, hi, len(s))
			}
			size += hi - lo
		}
	}
	mem := scanMemory.lease()
	defer mem.close()
	start := time.Now()
	ex := extract(withLease(ctx, mem), "x", name, data, lim, attachmentBudget(lim, len(data), 16<<20), builtinOverlap(), extractImageOpts, sink)
	if took := time.Since(start); took > slow(3*time.Second) {
		t.Errorf("took %v: %v", took, ex.Problems)
	}
	if size > 256<<20 {
		t.Errorf("%d bytes of text", size)
	}
	// (With the race detector, running out of memory looks like anything.)
	for _, p := range ex.Problems {
		if strings.Contains(p, "runtime error") || strings.Contains(p, childDied) && !raceEnabled {
			t.Errorf("panic: %s", p)
		}
	}
	return ex
}

// addSmall adds the small hostile files of the given names as seeds.
func addSmall(f *testing.F, names ...string) {
	t := &testing.T{}
	for _, h := range hostileFiles() {
		for _, name := range names {
			if h.name != name || held[h.String()] || strings.Contains(h.what, "bomb") {
				continue
			}
			if data := h.make(t, min(h.n, 3)); len(data) < 64<<10 {
				f.Add(data)
			}
		}
	}
}

func addFiles(f *testing.F, globs ...string) {
	for _, g := range globs {
		files, _ := filepath.Glob(filepath.Join("testdata", g))
		for _, file := range files {
			if b, err := os.ReadFile(file); err == nil && len(b) < 64<<10 {
				f.Add(b)
			}
		}
	}
}

// fuzzParsers has the PDF parser stop soon: it never ends on some inputs (an
// open string at the end of a map, for one).
func fuzzParsers(f *testing.F) {
	useParsers(f, ParserLimits{MemoryMB: 256, Timeout: slow(300 * time.Millisecond)})
}

func fuzzFile(f *testing.F, name string) {
	fuzzParsers(f)
	f.Fuzz(func(t *testing.T, data []byte) { fuzzExtract(t, name, data) })
}

func FuzzPDF(f *testing.F) {
	addSmall(f, "a.pdf")
	addFiles(f, "pdf/*.pdf", "*.pdf")
	fuzzFile(f, "a.pdf")
}

func FuzzPDFCMap(f *testing.F) {
	fuzzParsers(f)
	for _, s := range []string{space1 + "2 beginbfchar <41> <0041> <42> <d83dde00> endbfchar", "9 beginbfrange <0041> <0049> <0041> <01> <02> [<0041> <0042>] endbfrange",
		"1 begincodespacerange <0000> <ffff> endcodespacerange 1 beginbfrange <00> <ffff> [] endbfrange", "<< [ % x\n<4", "-1 beginbfchar endbfchar"} {
		f.Add([]byte(s), []byte("AB\x00\x41"), true)
		f.Add([]byte(s), []byte("AB\x00\x41"), false)
	}
	f.Fuzz(func(t *testing.T, cmap, text []byte, wide bool) {
		font := namTU
		if wide {
			font = cidTU
		}
		data := pdfPage(fmt.Sprintf("BT /F1 10 Tf <%x> Tj ET", text), font, pdfStream("", string(cmap)))
		fuzzExtract(t, "a.pdf", data)
		// The fuzzer does not see what is reached in the child: the same here,
		// without the parser's own reading of the map.
		r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		v := r.Trailer().Key("Root").Key("Pages").Key("Kids").Index(0).Key("Resources").Key("Font").Key("F1")
		fn := &pdfFont{f: &pdf.Font{V: v}}
		if fn.load(); fn.uni != nil {
			fn.decode(string(text), func(int) bool { return true })
		}
	})
}

func FuzzPDFContent(f *testing.F) {
	fuzzParsers(f)
	for _, s := range []string{shown, "q 1 0 0 1 5 5 cm BT /F1 10 Tf 1 0 0 1 50 700 Tm [(90) -200 (0101)] TJ T* (a) ' 1 2 (b) \" ET Q", "/X Do", "[[[<<", "1 2 3 ("} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		fuzzExtract(t, "a.pdf", pdfPage(string(content), helvetica, pdfStream("/Type /XObject /Subtype /Form", "BT (x) Tj ET /X Do")))
	})
}

func FuzzPDFImages(f *testing.F) {
	addSmall(f, "a.pdf")
	for _, s := range []string{
		"/Width 60 /Height 60 /BitsPerComponent 1 /Filter /CCITTFaxDecode /K -1 /Columns 60 /Rows 60", "/Width 60 /Height 60 /BitsPerComponent 8 /Filter [/AHx /A85]",
		"/Width 60 /Height 60 /BitsPerComponent 8 /DecodeParms << /Predictor 15 /Columns 60 >>", "/Width 9999999999 /Height 9999999999 /Length 5 0 R"} {
		f.Add([]byte("%PDF-1.4\n1 0 obj << /Subtype /Image " + s + " >> stream\n" + strings.Repeat("ab", 2000) + "\nendstream"))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		x := &extractor{ctx: context.Background(), lim: DefaultLimits(), img: extractImageOpts, imgLeft: 4 << 20}
		x.pdfImages("x", data)
	})
}

func FuzzOLE(f *testing.F) {
	addSmall(f, "a.hwp", "a.doc", "a.xls")
	f.Add(oleFile([]oleStream{{"\x01Ole10Native", append([]byte("\x20\x00\x00\x00\x02\x00a.txt\x00a.txt\x00\x00\x00\x03\x00\x02\x00\x00\x00a\x00\x05\x00\x00\x00"), "hello"...)}}, nil))
	fuzzFile(f, "a.doc")
}

func FuzzHWPRecords(f *testing.F) {
	fuzzParsers(f)
	f.Add(hwpPara("가나다", 6))
	f.Add(hwpPara("\x02abcdefgh", 0xFFFFFFFF))
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzExtract(t, "a.hwp", hwpFile(data, oleStream{"BinData/BIN0001.jpg", data}))
	})
}

func FuzzZip(f *testing.F) {
	addSmall(f, "a.zip", "a.docx", "a.xlsx", "a.odt", "a.hwpx")
	addFiles(f, "*.zip")
	fuzzFile(f, "a.zip")
}

func FuzzOfficeXML(f *testing.F) {
	for _, s := range []string{`<sheetData><row r="1"><c r="C1" t="s"><v>0</v></c><c><f>A1</f><v>1</v></c></row></sheetData>`,
		"<w:p><w:t>가<![CDATA[x]]>&amp;</w:t><!-- y --><w:br/>", `<?xml version="1.0" encoding="euc-kr"?><a>`, "<!DOCTYPE a [<!ENTITY b 'c'>]><a>&b;"} {
		f.Add([]byte(s), []byte("<sst><si><t>a</t></si><si/></sst>"))
	}
	f.Fuzz(func(t *testing.T, part, sst []byte) {
		var sv xmlSurvey
		if err := sv.read(bytes.NewReader(part)); err != nil || sv.size != len(part) || sv.longest > len(part) {
			t.Errorf("%+v, %v", sv, err)
		}
		fuzzExtract(t, "a.xlsx", zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
			{"xl/worksheets/sheet1.xml", part}, {"xl/sharedStrings.xml", sst}}))
	})
}

func FuzzTar(f *testing.F) {
	t := &testing.T{}
	f.Add(tarOf(t, &tar.Header{Name: "a.txt", Size: 5}, &tar.Header{Name: strings.Repeat("n", 300), Size: 700}))
	f.Add(tarOf(t, &tar.Header{Name: "a.txt", Size: 5, Format: tar.FormatPAX, PAXRecords: map[string]string{"SECMAIL.x": "y"}}))
	fuzzFile(f, "a.tar")
}

func FuzzCompressed(f *testing.F) {
	addSmall(f, "a.gz")
	addFiles(f, "*.gz")
	f.Add([]byte("BZh91AY&SY\x00"))
	fuzzFile(f, "a.gz")
}

func FuzzSevenZipListing(f *testing.F) {
	f.Add("--\nPath = a.7z\nType = 7z\n\n----------\nPath = a\nSize = 1\nFolder = -\nAttributes = A\n\n")
	f.Add("Type = xz\n\n----------\nSize = 777\n\n")
	f.Fuzz(func(t *testing.T, s string) {
		if ls, err := parseSevenZipListing(s); err == nil && (ls.files > ls.entries || ls.totalSize < 0) {
			t.Errorf("%+v", ls)
		}
	})
}

func FuzzHTML(f *testing.F) {
	f.Add([]byte("<table><tr><td>a<td>900101-1234567</table><!-- x --><script>y</script><a title='z'>&#x31;"))
	f.Add([]byte("<<a<!--<plaintext>"))
	fuzzFile(f, "a.html")
}

func FuzzEML(f *testing.F) {
	addSmall(f, "a.eml")
	f.Add([]byte(innerEML("base64")))
	fuzzFile(f, "a.eml")
}

func FuzzImage(f *testing.F) {
	fuzzParsers(f)
	f.Add(tinyPNG())
	f.Add(blank(90, 50, 200))
	f.Add(pngSized(60, 5))
	f.Add([]byte("GIF89a\x02\x00\x02\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff,\x00\x00\x00\x00\x02\x00\x02\x00\x00\x02\x03D\x02\x05\x00;"))
	addFiles(f, "*.heic", "*.avif")
	f.Fuzz(func(t *testing.T, data []byte) {
		if isImage(data) {
			out, err := prepareIsolated(context.Background(), data, 4_000_000)
			if (err == nil) != (len(out) > 0) || err != nil && strings.Contains(err.Error(), childDied) && !raceEnabled {
				t.Errorf("%d bytes, %v", len(out), err)
			}
		}
	})
}

// Text read piece by piece is the text read whole.
func FuzzTextPieces(f *testing.F) {
	f.Add([]byte("이름\t주민번호\n900101-1234567\n"), 7, ".tsv")
	f.Add([]byte("\xc0\xcc\xb8\xa7,900101-1234567\n"), 300, ".csv")
	f.Add([]byte("a\u00a0\x1fb\xff\xffc"), 100, ".txt")
	f.Fuzz(func(t *testing.T, part []byte, n int, ext string) {
		if len(part) == 0 || n < 1 || n > 1<<20 || len(part)*n > 2<<20 {
			return
		}
		data := bytes.Repeat(part, n)
		defer func(n int) { streamMin = n }(streamMin)
		run := func(min int) string {
			streamMin = min
			var sb strings.Builder
			x := &extractor{ctx: context.Background(), lim: DefaultLimits(), overlap: minChunkOverlap, budget: 1 << 30, start: 1 << 30,
				sink: func(string) func(string, int, int, bool) {
					return func(s string, lo, hi int, _ bool) { sb.WriteString(s[lo:hi]) }
				}}
			x.text("x", "a"+ext, "", nil, data, 0)
			return sb.String()
		}
		// (Read whole, a reading that is part of another one is left out.)
		if a, b := run(0), run(1<<30); !strings.HasPrefix(a, b) {
			t.Errorf("%d bytes, read whole %d", len(a), len(b))
		}
	})
}
