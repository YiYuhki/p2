package dlp

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// rrnWorkbook is an xlsx whose only cell holds a resident number.
func rrnWorkbook(t *testing.T) []byte {
	t.Helper()
	return zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
		{"xl/workbook.xml", []byte("<workbook/>")},
		{"xl/sharedStrings.xml", []byte("<sst><si><t>김철수</t></si><si><t>900101-1234567</t></si></sst>")},
		{"xl/worksheets/sheet1.xml", []byte(`<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row></sheetData></worksheet>`)}})
}

// H2: objects embedded in an OOXML document (word/embeddings/*.xlsx,
// ppt/embeddings/*.xlsx, oleObject*.bin) were skipped silently because
// only XML parts and media folders were read.
func TestEmbeddedObjectsInOfficeExtracted(t *testing.T) {
	wb := rrnWorkbook(t)
	docx := zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
		{"word/document.xml", []byte("<w:document><w:p><w:r><w:t>첨부 표 참고</w:t></w:r></w:p></w:document>")},
		{"word/_rels/document.xml.rels", []byte("<Relationships/>")},
		{"word/embeddings/Microsoft_Excel_Worksheet.xlsx", wb},
		{"word/media/image1.emf", append([]byte{1, 0, 0, 0}, append(make([]byte, 36), []byte(" EMF")...)...)}})
	pptx := zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
		{"ppt/slides/slide1.xml", []byte("<p:sld><a:p><a:t>분기 실적</a:t></a:p></p:sld>")},
		{"ppt/embeddings/Microsoft_Excel_Worksheet1.xlsx", wb},
		{"ppt/printerSettings/printerSettings1.bin", bytes.Repeat([]byte{0, 1, 2, 0xfe}, 300)},
		{"ppt/fonts/font1.fntdata", bytes.Repeat([]byte{0, 9, 0xaa}, 300)},
		{"docProps/thumbnail.jpeg", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10}}})
	for name, doc := range map[string][]byte{"report.docx": docx, "deck.pptx": pptx} {
		rep := scanRaw(t, attachmentsMail(map[string][]byte{name: doc}))
		if !hasRRN(rep) {
			t.Errorf("%s: resident number in an embedded workbook missed: %+v", name, rep)
		}
		if rep.Escalated || len(rep.Uninspectable) != 0 {
			t.Errorf("%s: known non-content parts reported: %v", name, rep.Uninspectable)
		}
	}
	// An embedded object in no readable format is reported, not skipped.
	odd := zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
		{"word/document.xml", []byte("<w:document><w:p><w:r><w:t>본문</w:t></w:r></w:p></w:document>")},
		{"word/embeddings/oleObject1.bin", bytes.Repeat([]byte{0x13, 0x00, 0x88, 0xfe, 0x01}, 400)}})
	rep := scanRaw(t, attachmentsMail(map[string][]byte{"odd.docx": odd}))
	if !strings.Contains(strings.Join(rep.Uninspectable, " "), "oleObject1.bin: 검사할 수 없는 내장 개체") {
		t.Errorf("unreadable embedded object not reported: %v", rep.Uninspectable)
	}
	// A CSV renamed to look like printer settings or a picture is read.
	for _, n := range []string{"xl/printerSettings/printerSettings1.bin", "xl/media/image1.png", "word/media/video.mp4"} {
		doc := zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
			{"xl/workbook.xml", []byte("<workbook/>")},
			{n, []byte("이름,주민번호\n김철수,900101-1234567\n")}})
		if rep := scanRaw(t, attachmentsMail(map[string][]byte{"x.xlsx": doc})); !hasRRN(rep) {
			t.Errorf("%s: text disguised as a non-content part skipped: %+v", n, rep)
		}
	}
	// Real media in a media folder holds nothing to read and is not reported.
	mp4 := append([]byte{0, 0, 0, 0x18}, []byte("ftypmp42\x00\x00\x00\x00mp42isom")...)
	deck := zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
		{"ppt/slides/slide1.xml", []byte("<p:sld><a:p><a:t>영상</a:t></a:p></p:sld>")},
		{"ppt/media/media1.mp4", append(mp4, bytes.Repeat([]byte{0x80, 0}, 500)...)}})
	if rep := scanRaw(t, attachmentsMail(map[string][]byte{"v.pptx": deck})); rep.Escalated || len(rep.Uninspectable) != 0 {
		t.Errorf("media in a media folder reported: %v", rep.Uninspectable)
	}
}

// ole10Native unwraps the file of an OLE package object.
func TestOle10NativeUnwrapped(t *testing.T) {
	csv := []byte("이름,주민번호\n김철수,900101-1234567\n")
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint32(0))
	b.Write([]byte{2, 0})
	b.WriteString("list.csv\x00C:\\Users\\kim\\list.csv\x00")
	b.Write([]byte{0, 0, 3, 0})
	tmp := "C:\\Temp\\list.csv\x00"
	binary.Write(&b, binary.LittleEndian, uint32(len(tmp)))
	b.WriteString(tmp)
	binary.Write(&b, binary.LittleEndian, uint32(len(csv)))
	b.Write(csv)
	name, data, ok := ole10Native(b.Bytes())
	if !ok || name != "list.csv" || !bytes.Equal(data, csv) {
		t.Fatalf("ole10Native = %q %q %v", name, data, ok)
	}
	if _, _, ok := ole10Native(b.Bytes()[:40]); ok {
		t.Fatal("truncated package accepted")
	}
}
