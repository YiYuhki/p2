package dlp

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/zlib"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"
)

// One small file could stop the service: a nested 7z waited for itself, a PDF
// asked for 12 GB, a font took minutes. This test builds, for every format,
// files that inflate each count, size and depth it has, and checks what a scan
// of them takes: memory (its own, and that of a parser child is limited),
// time (four times the size takes about four times as long), and that it ends
// when its context does. rust/tests/dlp_cost.rs is the same for Rust.

// hostile is a file whose field grows with n.
type hostile struct {
	name string // of the file
	what string
	n    int // a third of it and four times that are tried; 0: one size
	make func(t *testing.T, n int) []byte
	// escalates: part of the larger one stays unread.
	escalates bool
}

// held are the files whose data a scan holds in memory whole (up to the
// inflate budget).
var held = map[string]bool{"a.zip: long names, unreadable entries": true, "a.hwp: a bomb": true, "a.zip: a bomb of a document": true}

func (h hostile) String() string { return h.name + ": " + h.what }

func constant(s string) func(*testing.T, int) []byte {
	return func(*testing.T, int) []byte { return []byte(s) }
}

func deflated(b []byte) []byte {
	var out bytes.Buffer
	w, _ := zlib.NewWriterLevel(&out, 9)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

func office(parts ...string) func(*testing.T, int) []byte {
	return func(t *testing.T, n int) []byte {
		es := []zipEntry{{"[Content_Types].xml", []byte("<Types/>")}}
		for i := 0; i+1 < len(parts); i += 2 {
			text := parts[i+1]
			// "a{b}c": b n times.
			if pre, rest, ok := strings.Cut(text, "{"); ok {
				mid, post, _ := strings.Cut(rest, "}")
				text = pre + strings.Repeat(mid, n) + post
			}
			es = append(es, zipEntry{parts[i], []byte(text)})
		}
		return zipOrdered(t, es)
	}
}

// oleFile writes a compound file (512-byte sectors, no mini stream) with the
// given streams below the root. link, when set, changes the directory entries
// (128 bytes each; 0 is the root).
func oleFile(streams []oleStream, link func(dir []byte)) []byte {
	const (
		end  = 0xFFFFFFFE
		free = 0xFFFFFFFF
	)
	le := binary.LittleEndian
	var body []byte // sectors
	var fat []uint32
	put := func(b []byte) (first uint32) {
		first = uint32(len(fat))
		for len(b) > 0 {
			sec := make([]byte, 512)
			b = b[copy(sec, b):]
			body = append(body, sec...)
			next := uint32(len(fat) + 1)
			if len(b) == 0 {
				next = end
			}
			fat = append(fat, next)
		}
		return first
	}
	dir := make([]byte, (len(streams)/4+1)*512)
	entry := func(i int, name string, typ byte, start uint32, size int) {
		e := dir[128*i:]
		u := utf16.Encode([]rune(name))
		for k, c := range u {
			le.PutUint16(e[2*k:], c)
		}
		le.PutUint16(e[64:], uint16(2*len(u)+2))
		e[66] = typ
		for _, at := range []int{68, 72, 76} {
			le.PutUint32(e[at:], free)
		}
		le.PutUint32(e[116:], start)
		le.PutUint32(e[120:], uint32(size))
	}
	entry(0, "Root Entry", 5, end, 0)
	for i, s := range streams {
		size := len(s.data)
		if s.data == nil {
			entry(i+1, s.key, 1, 0, 0)
		} else {
			start := put(append(bytes.Clone(s.data), make([]byte, max(0, 4096-size))...))
			entry(i+1, s.key, 2, start, max(size, 4096))
		}
		// Each the right sibling of the last one.
		if i == 0 {
			le.PutUint32(dir[76:], 1)
		} else {
			le.PutUint32(dir[128*i+72:], uint32(i+1))
		}
	}
	if link != nil {
		link(dir)
	}
	dirAt := put(dir)
	fatAt := len(fat)
	n := 1
	for (fatAt+n+127)/128 > n {
		n++
	}
	for range n {
		fat = append(fat, 0xFFFFFFFD)
	}
	for len(fat) < 128*n {
		fat = append(fat, free)
	}
	for _, v := range fat {
		body = le.AppendUint32(body, v)
	}
	h := make([]byte, 512)
	copy(h, oleMagic)
	le.PutUint16(h[24:], 0x3E)
	le.PutUint16(h[26:], 3)
	le.PutUint16(h[28:], 0xFFFE)
	le.PutUint16(h[30:], 9)
	le.PutUint16(h[32:], 6)
	le.PutUint32(h[44:], uint32(n))
	le.PutUint32(h[48:], dirAt)
	le.PutUint32(h[56:], 4096)
	le.PutUint32(h[60:], end)
	le.PutUint32(h[68:], end)
	for i := range 109 {
		v := uint32(free)
		if i < n {
			v = uint32(fatAt + i)
		}
		le.PutUint32(h[76+4*i:], v)
	}
	return append(h, body...)
}

func hwpFile(section []byte, more ...oleStream) []byte {
	head := make([]byte, 256)
	copy(head, "HWP Document File")
	head[36] = 1 // compressed
	return oleFile(append([]oleStream{{"FileHeader", head}, {"BodyText/Section0", rawDeflated(section)}}, more...), nil)
}

func rawDeflated(b []byte) []byte {
	var out bytes.Buffer
	w, _ := flate.NewWriter(&out, 9)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

func hwpPara(text string, size int) []byte {
	b := binary.LittleEndian.AppendUint32(nil, hwpTagParaText|0xFFF<<20)
	b = binary.LittleEndian.AppendUint32(b, uint32(size))
	for _, c := range utf16.Encode([]rune(text)) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

// pdfText is a page with the (compressed) content and the objects from 5 on;
// 5 is the font.
func pdfPage(content string, objs ...string) []byte {
	return pdfWith(pdfStream("/Filter /FlateDecode", string(deflated([]byte(content)))), objs...)
}

func pdfWith(contents string, objs ...string) []byte {
	return buildPDF(append([]string{"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /X 6 0 R >> >> >>",
		contents}, objs...), false)
}

const (
	shown  = "BT /F1 10 Tf 50 700 Td (abc) Tj ET"
	cidTU  = "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /ToUnicode 6 0 R /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 >>] >>"
	namTU  = "<< /Type /Font /Subtype /Type1 /BaseFont /X /Encoding /Identity-H /ToUnicode 6 0 R >>"
	space1 = "1 begincodespacerange <00> <ff> endcodespacerange "
)

// pdfXref is a PDF whose cross-reference section is xref (at the end).
func pdfXref(xref string) []byte {
	head := "%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\n" + strings.Repeat("%\n", 50)
	return []byte(head + xref + "\nstartxref\n" + fmt.Sprint(len(head)) + "\n%%EOF\n")
}

func times(n int, f string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, f, i)
	}
	return b.String()
}

func tarOf(t *testing.T, hs ...*tar.Header) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, h := range hs {
		data := bytes.Repeat([]byte("a "), int(h.Size+1)/2)[:h.Size]
		h.Mode = 0o600
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	w.Close()
	return b.Bytes()
}

// sevenZipped packs files with the 7-Zip tool; nil without it.
func sevenZipped(t *testing.T, ext string, files map[string][]byte) []byte {
	t.Helper()
	exe := DetectArchiveTools("", 1).SevenZip
	if exe == "" {
		return nil
	}
	dir := t.TempDir()
	args := []string{"a", "-bd", "-y", "-mx1", filepath.Join(dir, "out."+ext)}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, filepath.Join(dir, name))
	}
	if out, err := exec.Command(exe, args...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(dir, "out."+ext))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// nested7z is levels 7z archives in each other.
func nested7z(t *testing.T, levels int) []byte {
	data, name := []byte(testRRN), "a.txt"
	for i := range levels {
		if data = sevenZipped(t, "7z", map[string][]byte{name: data}); data == nil {
			return nil
		}
		name = fmt.Sprintf("l%d.7z", i)
	}
	return data
}

// pngSized is a PNG header of w x h with little data.
func pngSized(w, h uint32) []byte {
	b := []byte("\x89PNG\r\n\x1a\n")
	chunk := func(kind string, data []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(data)))
		b = append(append(b, kind...), data...)
		b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(append([]byte(kind), data...)))
	}
	d := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, w), h)
	chunk("IHDR", append(d, 16, 6, 0, 0, 0))
	chunk("IDAT", deflated(make([]byte, 1<<20)))
	chunk("IEND", nil)
	return b
}

func hostileFiles() []hostile {
	rep := strings.Repeat
	word := "가나 900101 123-45 a@b "
	image := func(w, h, more string) string {
		return pdfStream("/Type /XObject /Subtype /Image /ColorSpace /DeviceGray /BitsPerComponent 8 /Width "+w+" /Height "+h+
			" /Filter /FlateDecode "+more, string(deflated(make([]byte, 4096))))
	}
	return []hostile{
		// ---- zip ----
		{"a.zip", "many entries", 1000, func(t *testing.T, n int) []byte {
			es := make([]zipEntry, n)
			for i := range es {
				es[i] = zipEntry{fmt.Sprintf("%d.txt", i), []byte("x")}
			}
			return zipOrdered(t, es)
		}, false},
		{"a.zip", "entries past the limit", 30_000, func(t *testing.T, n int) []byte {
			var b bytes.Buffer
			zw := zip.NewWriter(&b)
			for i := range n {
				zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprint(i)})
			}
			zw.Close()
			return b.Bytes()
		}, true},
		{"a.zip", "long names, unreadable entries", 60, func(t *testing.T, n int) []byte {
			es := make([]zipEntry, n)
			for i := range es {
				es[i] = zipEntry{fmt.Sprint(i) + rep("n", 60_000), []byte("\x00\x01\x02\x03")}
			}
			return zipOrdered(t, []zipEntry{{rep("m", 60_000) + ".zip", zipOrdered(t, es)}})
		}, false},
		{"a.zip", "a bomb", 26 << 20, func(t *testing.T, n int) []byte {
			return zipOrdered(t, []zipEntry{{"a.bin", make([]byte, n)}})
		}, true},
		{"a.zip", "a bomb of a document", 0, func(t *testing.T, _ int) []byte {
			return zipOrdered(t, []zipEntry{{"a.pdf", append([]byte("%PDF-1.4\n"), make([]byte, 40<<20)...)}})
		}, true},
		{"a.zip", "nesting", 5, func(t *testing.T, n int) []byte { return nestedZip(t, n, "a.txt", []byte(testRRN)) }, true},
		{"a.zip", "ten in each of ten, five deep", 0, func(t *testing.T, _ int) []byte {
			data := zipOrdered(t, []zipEntry{{"a.bin", make([]byte, 1<<20)}})
			for range 4 {
				es := make([]zipEntry, 10)
				for i := range es {
					es[i] = zipEntry{fmt.Sprintf("%d.zip", i), data}
				}
				data = zipOrdered(t, es)
			}
			return data
		}, true},
		{"a.zip", "text", 128 << 10, func(t *testing.T, n int) []byte {
			return zipOrdered(t, []zipEntry{{"a.txt", []byte(rep(word, n/len(word)))}})
		}, false},
		// ---- tar, gzip, bzip2 ----
		{"a.tar", "many entries", 2000, func(t *testing.T, n int) []byte {
			hs := make([]*tar.Header, n)
			for i := range hs {
				hs[i] = &tar.Header{Name: fmt.Sprintf("%d.txt", i), Size: 1}
			}
			return tarOf(t, hs...)
		}, false},
		{"a.tar", "long names", 10, func(t *testing.T, n int) []byte {
			hs := make([]*tar.Header, n)
			for i := range hs {
				hs[i] = &tar.Header{Name: fmt.Sprint(i) + rep("n", 200_000), Size: 4, Format: tar.FormatPAX}
			}
			return tarOf(t, hs...)
		}, false},
		{"a.tar", "a size past the end", 0, func(t *testing.T, _ int) []byte {
			b := tarOf(t, &tar.Header{Name: "a.txt", Size: 100})
			copy(b[124:], "77777777777\x00") // 8 GiB
			copy(b[148:], "        ")
			sum := 0
			for _, c := range b[:512] {
				sum += int(c)
			}
			copy(b[148:], fmt.Sprintf("%06o\x00 ", sum))
			return b
		}, false},
		{"a.gz", "many members", 5000, func(t *testing.T, n int) []byte { return bytes.Repeat(gzipOf(t, []byte("a b\n")), n) }, false},
		{"a.bin.gz", "a bomb", 26 << 20, func(t *testing.T, n int) []byte { return gzipOf(t, make([]byte, n)) }, true},
		{"a.zip.gz", "a zip directory of nothing", 80_000, func(t *testing.T, n int) []byte {
			return gzipOf(t, append([]byte("PK\x03\x04"), bytes.Repeat(append([]byte("PK\x01\x02"), make([]byte, 42)...), n)...))
		}, true},
		// ---- 7z, xz ----
		{"a.7z", "nesting", 5, func(t *testing.T, n int) []byte { return nested7z(t, min(n, 7)) }, true},
		{"a.7z", "many entries", 100, func(t *testing.T, n int) []byte {
			fs := map[string][]byte{}
			for i := range n {
				fs[fmt.Sprintf("%d.txt", i)] = []byte("x")
			}
			return sevenZipped(t, "7z", fs)
		}, false},
		{"a.xz", "a bomb", 0, func(t *testing.T, _ int) []byte {
			return sevenZipped(t, "xz", map[string][]byte{"a": make([]byte, 40<<20)})
		}, true},
		// ---- OOXML, ODF, HWPX ----
		{"a.docx", "paragraphs", 10_000, office("word/document.xml", "<w:document><w:body>{<w:p><w:r><w:t>가 1</w:t></w:r></w:p>}</w:body></w:document>"), false},
		{"a.docx", "open elements", 50_000, office("word/document.xml", "{<w:p>}"), false},
		{"a.docx", "attributes", 50_000, office("word/document.xml", "<w:p {a=\"b\" }>x</w:p>"), false},
		{"a.docx", "one long text", 40_000, office("word/document.xml", "<w:t>{a 1 &amp; }</w:t>"), false},
		{"a.docx", "comments", 100_000, office("word/document.xml", "<w:t><!--{<a>}-->x</w:t>"), false},
		{"a.docx", "parts", 500, func(t *testing.T, n int) []byte {
			var parts []string
			for i := range n {
				parts = append(parts, fmt.Sprintf("word/p%d.xml", i), "<w:p>x</w:p>")
			}
			return office(parts...)(t, 1)
		}, false},
		{"a.xlsx", "shared strings", 25_000, office("xl/sharedStrings.xml", "<sst>{<si/>}</sst>", "xl/worksheets/s.xml", "<sheetData/>"), false},
		{"a.xlsx", "cells of one string", 20_000, office("xl/worksheets/s.xml", `<sheetData><row>{<c t="s"><v>0</v>}`,
			"xl/sharedStrings.xml", "<sst><si><t>"+rep("a", 64)+"</t></si></sst>"), true},
		{"a.xlsx", "gaps", 12_500, office("xl/worksheets/s.xml", `<sheetData>{<row><c r="BL1"/></row>}`), false},
		{"a.xlsx", "formulas", 12_500, office("xl/worksheets/s.xml", `<sheetData><row>{<c><f>A1</f><v>1</v></c>}`), false},
		{"a.pptx", "slides text", 10_000, office("ppt/slides/slide1.xml", "<p:sld>{<a:p><a:t>1 2</a:t></a:p>}</p:sld>"), false},
		{"a.odt", "spaces", 50_000, office("mimetype", "application/vnd.oasis.opendocument.text", "content.xml", "<text:p>{<text:s/>}</text:p>"), false},
		{"a.hwpx", "runs", 20_000, office("mimetype", "application/hwp+zip", "Contents/section0.xml", "<hs:sec>{<hp:p><hp:t>가</hp:t></hp:p>}</hs:sec>"), false},
		// ---- OLE: HWP, doc, xls ----
		{"a.hwp", "records", 25_000, func(_ *testing.T, n int) []byte { return hwpFile(bytes.Repeat(hwpPara("가", 2), n)) }, false},
		{"a.hwp", "a record of 4 GB", 0, func(*testing.T, int) []byte { return hwpFile(hwpPara("가", 0xFFFFFFFF)) }, false},
		{"a.hwp", "a bomb", 0, func(*testing.T, int) []byte { return hwpFile(make([]byte, 40<<20)) }, true},
		{"a.doc", "streams", 400, func(_ *testing.T, n int) []byte {
			ss := make([]oleStream, n)
			for i := range ss {
				ss[i] = oleStream{fmt.Sprint(i), []byte("abcdefgh")}
			}
			return oleFile(ss, nil)
		}, false},
		{"a.doc", "streams of 4 GB", 0, func(*testing.T, int) []byte {
			return oleFile([]oleStream{{"a", []byte("abcdefgh")}}, func(d []byte) { copy(d[128+120:], "\xff\xff\xff\xff") })
		}, true},
		{"a.doc", "directories in each other", 0, func(*testing.T, int) []byte {
			const n = 20_000
			ss := make([]oleStream, n)
			for i := range ss {
				ss[i] = oleStream{rep("d", 30), nil}
			}
			return oleFile(ss, func(d []byte) {
				for i := 1; i < n; i++ {
					binary.LittleEndian.PutUint32(d[128*i+72:], 0xFFFFFFFF)
					binary.LittleEndian.PutUint32(d[128*i+76:], uint32(i+1))
				}
			})
		}, true},
		{"a.xls", "a counter in the header", 0, func(*testing.T, int) []byte {
			b := oleFile([]oleStream{{"Workbook", []byte("abcdefgh")}}, nil)
			copy(b[64:], "\x10\xf0\x00\x00") // mini FAT sectors
			copy(b[60:], "\x00\x00\x00\x00")
			copy(b[44:], "\xff\xff\x00\x00")
			return b
		}, false},
		// ---- RTF, HTML, mail, text ----
		{"a.rtf", "groups", 50_000, func(_ *testing.T, n int) []byte { return []byte(`{\rtf1` + rep(`{\'b0`, n)) }, false},
		{"a.html", "open elements", 50_000, func(_ *testing.T, n int) []byte { return []byte(rep("<div>", n)) }, false},
		{"a.html", "attributes", 50_000, func(_ *testing.T, n int) []byte { return []byte("<a " + rep("b=c ", n) + ">") }, false},
		{"a.html", "table cells", 50_000, func(_ *testing.T, n int) []byte { return []byte("<table><tr>" + rep("<td> 1 ", n)) }, false},
		{"a.html", "entities and comments", 20_000, func(_ *testing.T, n int) []byte { return []byte(rep("&#x31;<!-- -->&amp<", n)) }, false},
		{"a.eml", "messages in each other", 8, func(_ *testing.T, n int) []byte {
			return []byte(rep("From: a@b\r\nContent-Type: message/rfc822\r\n\r\n", n) + "\r\nx")
		}, true},
		{"a.eml", "parts", 1000, func(_ *testing.T, n int) []byte {
			return []byte("From: a@b\r\nContent-Type: multipart/mixed; boundary=q\r\n\r\n" + rep("--q\r\n\r\n1\r\n", n) + "--q--\r\n")
		}, false},
		{"a.txt", "numbers", 20_000, func(_ *testing.T, n int) []byte { return []byte(rep("900101-1234567 ", n)) }, false},
		{"a.txt", "one long number", 200_000, func(_ *testing.T, n int) []byte { return []byte(rep("4", n)) }, false},
		{"a.txt", "tokens", 20_000, func(_ *testing.T, n int) []byte { return []byte(rep("eyJ.password=:@", n)) }, false},
		// ---- PDF: the parser runs in a child ----
		{"a.pdf", "a cross-reference table of 400 million", 0, func(*testing.T, int) []byte {
			return pdfXref("xref\n400000000 1\n0000000009 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>")
		}, true},
		{"a.pdf", "a cross-reference stream of 4 billion", 0, func(*testing.T, int) []byte {
			return pdfXref("9 0 obj\n" + pdfStream("/Type /XRef /Size 4000000000 /W [1 4 1] /Root 1 0 R", "abcdef") + "\nendobj")
		}, true},
		{"a.pdf", "cross-reference fields of 4 GB", 0, func(*testing.T, int) []byte {
			return pdfXref("9 0 obj\n" + pdfStream("/Type /XRef /Size 2 /W [1 4000000000 1] /Root 1 0 R", "abcdef") + "\nendobj")
		}, true},
		{"a.pdf", "columns", 0, func(*testing.T, int) []byte {
			return pdfWith(pdfStream("/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 40000000000 >>", string(deflated([]byte(shown)))), helvetica)
		}, true},
		{"a.pdf", "characters declared", 0, func(*testing.T, int) []byte {
			return pdfPage(shown, namTU, pdfStream("", space1+"9000000000 beginbfchar endbfchar"))
		}, true},
		{"a.pdf", "ranges declared", 0, func(*testing.T, int) []byte {
			return pdfPage(shown, namTU, pdfStream("", space1+"9000000000 beginbfrange endbfrange"))
		}, true},
		{"a.pdf", "operands", 0, func(*testing.T, int) []byte { return pdfPage(rep("1 ", 16<<20), helvetica) }, true},
		{"a.pdf", "one array", 0, func(*testing.T, int) []byte { return pdfPage("["+rep("1 ", 16<<20), helvetica) }, true},
		{"a.pdf", "code spaces for each character", 10_000, func(_ *testing.T, n int) []byte {
			return pdfPage("BT /F1 10 Tf <"+rep("41", n)+"> Tj ET", cidTU, pdfStream("", "begincodespacerange "+
				times(n, "<f%07x> <f%07[1]x> ")+"endcodespacerange 1 beginbfchar <41> <0041> endbfchar"))
		}, true},
		{"a.pdf", "ranges for each character", 10_000, func(_ *testing.T, n int) []byte {
			return pdfPage("BT /F1 10 Tf <"+rep("41", n)+"> Tj ET", cidTU, pdfStream("", space1+"beginbfrange "+
				times(n, "<f%07x> <f%07[1]x> <0041> ")+"endbfrange"))
		}, false},
		{"a.pdf", "ranges in the map the parser reads", 10_000, func(_ *testing.T, n int) []byte {
			return pdfPage("BT /F1 10 Tf <"+rep("41", 100*n)+"> Tj ET", namTU, pdfStream("", space1+"beginbfrange "+
				times(n, "<f%07x> <f%07[1]x> <0041> ")+"endbfrange"))
		}, true},
		{"a.pdf", "names for each character", 5000, func(_ *testing.T, n int) []byte {
			return pdfPage("BT /F1 10 Tf ("+rep("A", 10*n)+") Tj ET",
				"<< /Type /Font /Subtype /Type1 /BaseFont /X /Encoding << /Differences [0 "+rep("/a ", n)+"] >> >>")
		}, false},
		{"a.pdf", "long texts for one character", 2000, func(_ *testing.T, n int) []byte {
			return pdfPage("BT /F1 10 Tf <"+rep("41", 4*n)+"> Tj ET", cidTU, pdfStream("", space1+"1 beginbfchar <41> <"+rep("0041", 20*n)+"> endbfchar"))
		}, true},
		{"a.pdf", "widths", 20_000, func(_ *testing.T, n int) []byte {
			return pdfPage(shown, "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts "+
				"[<< /Type /Font /Subtype /CIDFontType2 /W ["+rep("1 4000000000 5 ", n)+"] >>] >>")
		}, false},
		{"a.pdf", "strings shown", 20_000, func(_ *testing.T, n int) []byte {
			return pdfPage("BT /F1 10 Tf "+rep("1 0 Td [(9) 5 (1)] TJ q ", n)+"ET", helvetica)
		}, false},
		{"a.pdf", "one stream as content many times", 1000, func(_ *testing.T, n int) []byte {
			return pdfWith("["+rep("6 0 R ", n)+"]", helvetica, pdfStream("/Filter /FlateDecode", string(deflated([]byte(rep(" ", 1<<20))))))
		}, true},
		{"a.pdf", "a form that draws itself", 0, func(*testing.T, int) []byte {
			return pdfPage(shown+" /X Do", helvetica, pdfStream("/Type /XObject /Subtype /Form", "/X Do /X Do"))
		}, false},
		{"a.pdf", "an object stream of 4 billion", 0, func(*testing.T, int) []byte {
			head := "%PDF-1.5\n1 0 obj\n" + pdfStream("/Type /ObjStm /N 4000000000 /First 4", "9 0 9") + "\nendobj\n"
			return []byte(head + "3 0 obj\n" + pdfStream("/Type /XRef /Size 3 /W [1 1 1] /Root 2 0 R", "\x00\x00\x00\x01\x09\x00\x02\x01\x00") +
				"\nendobj\nstartxref\n" + fmt.Sprint(len(head)) + "\n%%EOF\n")
		}, true},
		{"a.pdf", "images without an end", 10_000, func(_ *testing.T, n int) []byte {
			return []byte("%PDF-1.4\n" + rep(" obj << /Subtype /Image >> stream\n", n))
		}, false},
		{"a.pdf", "nothing but streams", 120_000, func(_ *testing.T, n int) []byte {
			return []byte("%PDF-1.4\n" + rep(" obj /Subtype"+rep("stream", 500), n/500))
		}, true},
		{"a.pdf", "an image of 2^32 x 2^32", 0, func(*testing.T, int) []byte {
			return pdfPage(shown, helvetica, image("4294967296", "4294967296", ""))
		}, false},
		{"a.pdf", "image columns", 0, func(*testing.T, int) []byte {
			return pdfPage(shown, helvetica, image("60", "60", "/DecodeParms << /Predictor 15 /Columns 4000000000 >>"))
		}, false},
		{"a.pdf", "image filters", 200, func(_ *testing.T, n int) []byte {
			b := make([]byte, 1<<20)
			for range 3 {
				b = deflated(b)
			}
			return pdfPage(shown, helvetica, pdfStream("/Type /XObject /Subtype /Image /Width 1024 /Height 1024 /BitsPerComponent 8 /Filter ["+
				rep("/FlateDecode ", 3)+rep("/A85 ", n)+"]", string(b)))
		}, false},
		// ---- images (their headers; see TestHostileImages) ----
		{"a.png", "2^31 x 2^31", 0, func(*testing.T, int) []byte { return pngSized(1<<31-1, 1<<31-1) }, false},
		{"a.heic", "nothing", 0, constant("\x00\x00\x00\x18ftypheic\x00\x00\x00\x00heicmif1"), false},
	}
}

// peakHeap runs f and returns the most memory in use meanwhile above what was
// before.
func peakHeap(f func()) int64 {
	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	before := int64(ms.HeapInuse)
	var peak atomic.Int64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		var ms runtime.MemStats
		for {
			runtime.ReadMemStats(&ms)
			peak.Store(max(peak.Load(), int64(ms.HeapInuse)))
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	f()
	close(stop)
	<-done
	return peak.Load() - before
}

// slow is how much longer everything may take.
func slow(d time.Duration) time.Duration {
	if raceEnabled {
		return 12 * d
	}
	return d
}

func TestHostileFiles(t *testing.T) {
	const most = 48 << 20
	defer func(p *childPool) { parsers = p }(parsers)
	SetParserLimits(ParserLimits{MemoryMB: 256, Timeout: min(slow(time.Second), 3*time.Second)})
	s, err := NewScanner(Options{ScanAttachments: true, CombinePII: true, OCR: OCROptions{Engine: &fakeOCR{text: "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	// Small limits make a small file as hostile.
	lim := DefaultLimits()
	lim.MaxInflate, lim.MaxMessageInflate = 32<<20, 64<<20
	s.opts.Limits = lim
	scan := func(h hostile, data []byte, timeout time.Duration) (*Report, time.Duration) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		start := time.Now()
		rep := s.ScanMessage(ctx, attachMsg(h.name, "application/octet-stream", data))
		return rep, time.Since(start)
	}
	for _, h := range hostileFiles() {
		full := true
		if raceEnabled && h.n > 100 {
			h.n, full = h.n/8, false
		}
		data := h.make(t, (h.n+2)/3)
		if data == nil {
			continue // no 7-Zip
		}
		big := data
		if h.n > 0 {
			big = h.make(t, 4*h.n/3)
		}
		var small, took time.Duration
		var rep *Report
		if h.n > 0 {
			_, small = scan(h, data, slow(30*time.Second))
		}
		peak := peakHeap(func() { rep, took = scan(h, big, slow(30*time.Second)) })
		if testing.Verbose() {
			t.Logf("%-55s %8d bytes: %4d ms, %8d: %4d ms, %3d MiB, %v %.120v", h, len(data), small.Milliseconds(), len(big),
				took.Milliseconds(), peak>>20, rep.Escalated, rep.Uninspectable)
		}
		if rep.Escalated != h.escalates && full {
			t.Errorf("%v: escalated %v: %.300v", h, rep.Escalated, rep.Uninspectable)
		}
		if n := len(fmt.Sprint(rep.Uninspectable)); n > 1<<20 {
			t.Errorf("%v: %d bytes of problems", h, n)
		}
		room := most + int64(16*len(big))
		if held[h.String()] {
			room += 4 * lim.MaxInflate
		}
		if peak > room && !raceEnabled {
			t.Errorf("%v: %d bytes took %d MiB of memory", h, len(big), peak>>20)
		}
		if limit := slow(4 * time.Second); took > limit {
			t.Errorf("%v: %d bytes took %v", h, len(big), took)
		}
		// (Other work on the machine may have slowed one of them down.)
		for range 3 {
			if h.n == 0 || took <= 8*small+slow(250*time.Millisecond) {
				break
			}
			_, small = scan(h, data, slow(30*time.Second))
			_, took = scan(h, big, slow(30*time.Second))
		}
		if h.n > 0 && took > 8*small+slow(250*time.Millisecond) {
			t.Errorf("%v: %d bytes took %v, %d bytes %v", h, len(data), small, len(big), took)
		}
		if took > slow(500*time.Millisecond) {
			// It ends with its context.
			rep, took := scan(h, big, slow(100*time.Millisecond))
			if took > slow(600*time.Millisecond) || !rep.Escalated {
				t.Errorf("%v: returned %v after a deadline of 100ms, escalated %v", h, took, rep.Escalated)
			}
		}
	}
	// The process and its children serve on.
	rep, _ := scan(hostile{name: "a.pdf"}, minimalPDF("900101-1234567"), slow(30*time.Second))
	if !hasRRN(rep) || rep.Escalated {
		t.Errorf("an ordinary PDF afterwards: %+v", rep)
	}
}
