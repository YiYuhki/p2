package dlp

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf16"
)

func scanMsg(t *testing.T, raw string) *Report {
	t.Helper()
	return newScanner(t).ScanMessage(context.Background(), []byte(raw))
}

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

func attachment(ct, cd string, data []byte) string {
	return "From: a@corp.example\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\n" +
		"Content-Type: " + ct + "\r\n" + cd + "Content-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString(data) + "\r\n--B--\r\n"
}

// A BOM-less UTF-16 attachment was read charset-free (valid UTF-8 with
// NULs between the letters): nothing matched. Attachments now get the
// declared-charset reading and the plain NUL-stripped one.
func TestUTF16AttachmentWithoutBOM(t *testing.T) {
	ascii := utf16le("name,rrn\r\nkim,900101-1234567\r\n")
	korean := utf16le("이름,주민등록번호\r\n김철수,900101-1234567\r\n")
	for _, tc := range []struct {
		name, ct, cd string
		data         []byte
	}{
		{"csv", "text/csv; charset=utf-16le; name=list.csv", "Content-Disposition: attachment; filename=list.csv\r\n", ascii},
		{"csv no charset", "text/csv; name=list.csv", "Content-Disposition: attachment; filename=list.csv\r\n", ascii},
		{"csv korean", "text/csv; charset=utf-16le; name=list.csv", "Content-Disposition: attachment; filename=list.csv\r\n", korean},
		{"inline named txt", "text/plain; charset=utf-16le; name=memo.txt", "Content-Disposition: inline; filename=memo.txt\r\n", ascii},
		{"inline named no ext", "text/plain; charset=utf-16le; name=memo", "Content-Disposition: inline; filename=memo\r\n", ascii},
		{"inline named no ext korean", "text/plain; charset=UTF-16LE; name=memo", "", korean},
	} {
		if rep := scanMsg(t, attachment(tc.ct, tc.cd, tc.data)); !hasRRNAt(rep, "") {
			t.Errorf("%s: no finding: %+v %v", tc.name, rep.Findings, rep.Uninspectable)
		}
	}
	// Inside an attached .eml (octet-stream) as well.
	inner := "From: a@b.c\r\nSubject: r\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n--I\r\nContent-Type: text/plain\r\n\r\nx\r\n--I\r\n" +
		"Content-Type: text/plain; charset=utf-16le; name=memo\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString(korean) + "\r\n--I--\r\n"
	if rep := scanMsg(t, attachment("application/octet-stream; name=r.eml", "", []byte(inner))); !hasRRNAt(rep, "") {
		t.Errorf("nested: %+v", rep.Findings)
	}
}

// The HTML text extraction deleted everything between a non-tag "<" and
// the next ">" (a regexp), and HTML attachments / HTML parts of attached
// messages were scanned raw (no tag stripping, no character references).
func TestHTMLTokenizedText(t *testing.T) {
	body := func(h string) string {
		return "From: a@corp.example\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + h + "\r\n"
	}
	for _, h := range []string{
		"<p>a < rrn 900101-1234567 b > c</p>",
		"<p>score <3 rrn 900101-1234567 2>1</p>",
		"<p>rrn &#57;&#48;&#48;&#49;&#48;&#49;-&#x31;&#x32;&#x33;&#x34;&#x35;&#x36;&#x37;</p>",
		"<p>rrn 900101-<b></b>1234567</p>",
		"<p>rrn <img alt=900101-1234567></p>",
		"<p>rrn <!-- 900101-1234567 --></p>",
	} {
		if rep := scanMsg(t, body(h)); !hasRRNAt(rep, "본문") {
			t.Errorf("body %q: %+v", h, rep.Findings)
		}
	}
	for _, h := range []string{
		"<html><body>rrn &#57;&#48;&#48;&#49;&#48;&#49;-&#49;&#50;&#51;&#52;&#53;&#54;&#55;</body></html>",
		"<html><body>rrn 900101-<b></b>1234567</body></html>",
		"<html><body><p>a < rrn 900101-1234567 b > c</p></body></html>",
	} {
		for _, ct := range []string{"text/html; name=page.html", "application/octet-stream; name=page.htm"} {
			if rep := scanMsg(t, attachment(ct, "", []byte(h))); !hasRRNAt(rep, "") {
				t.Errorf("attachment %s %q: %+v", ct, h, rep.Findings)
			}
		}
		inner := "From: a@b.c\r\nSubject: r\r\nContent-Type: multipart/alternative; boundary=I\r\n\r\n--I\r\nContent-Type: text/plain\r\n\r\nx\r\n--I\r\n" +
			"Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString([]byte(h)) + "\r\n--I--\r\n"
		if rep := scanMsg(t, attachment("application/octet-stream; name=fw.eml", "", []byte(inner))); !hasRRNAt(rep, "") {
			t.Errorf("nested html %q: %+v", h, rep.Findings)
		}
		inner = strings.Replace(inner, "Content-Type: text/html", "Content-Type: text/html; charset=utf-8", 1)
		if rep := scanMsg(t, attachment("application/octet-stream; name=fw.eml", "", []byte(inner))); !hasRRNAt(rep, "") {
			t.Errorf("nested html with charset %q: %+v", h, rep.Findings)
		}
	}
	// Table cells stay separate values.
	text, _, _ := htmlReadings("<table><tr><td>900101</td><td>1234567</td></tr></table>")
	if !strings.Contains(text, "900101"+cellSep+"1234567") {
		t.Errorf("cells: %q", text)
	}
	if text, _, _ := htmlReadings("<p>x</p><script>var a = '<p>';</script>y"); strings.Contains(text, "var a") {
		t.Errorf("script content in rendered text: %q", text)
	}
}

// format=flowed; delsp=yes wraps a line with an added space that the
// client removes when it rejoins the lines.
func TestFormatFlowedUnwrapped(t *testing.T) {
	for _, tc := range []struct{ params, body string }{
		{"format=flowed; delsp=yes", "rrn 900101-123 \r\n4567\r\n"},
		{"format=flowed; DelSp=Yes", "rrn 900101-12 \r\n 34567\r\n"},
		{"format=flowed", "rrn \r\n900101-1234567\r\n"},
		{"format=flowed; delsp=yes", "> rrn 900101-123 \r\n> 4567\r\n"},
	} {
		raw := "From: a@corp.example\r\nContent-Type: text/plain; charset=utf-8; " + tc.params + "\r\n\r\n" + tc.body
		if rep := scanMsg(t, raw); !hasRRNAt(rep, "본문") {
			t.Errorf("%s %q: %+v", tc.params, tc.body, rep.Findings)
		}
		if rep := scanMsg(t, attachment("text/plain; charset=utf-8; name=n.txt; "+tc.params, "", []byte(tc.body))); !hasRRNAt(rep, "") {
			t.Errorf("attachment %s %q: %+v", tc.params, tc.body, rep.Findings)
		}
	}
	if got := unflow("a \r\nb\r\n-- \r\nsig\r\n>q \r\n>r\r\n", false); got != "a b\n-- \nsig\n> q r\n" {
		t.Errorf("unflow: %q", got)
	}
	if got := unflow("90-12 \n34\n", true); got != "90-1234\n" {
		t.Errorf("delsp: %q", got)
	}
}

func uuencodeForTest(name string, data []byte) string {
	var b strings.Builder
	b.WriteString("begin 644 " + name + "\r\n")
	enc := func(v byte) byte {
		if v == 0 {
			return '`'
		}
		return v + ' '
	}
	for len(data) > 0 {
		n := min(len(data), 45)
		chunk := append([]byte(nil), data[:n]...)
		data = data[n:]
		for len(chunk)%3 != 0 {
			chunk = append(chunk, 0)
		}
		b.WriteByte(enc(byte(n)))
		for i := 0; i < len(chunk); i += 3 {
			c0, c1, c2 := chunk[i], chunk[i+1], chunk[i+2]
			b.WriteByte(enc(c0 >> 2))
			b.WriteByte(enc((c0<<4 | c1>>4) & 0x3f))
			b.WriteByte(enc((c1<<2 | c2>>6) & 0x3f))
			b.WriteByte(enc(c2 & 0x3f))
		}
		b.WriteString("\r\n")
	}
	b.WriteString("`\r\nend\r\n")
	return b.String()
}

// uuencoded files in a text body (and the x-uuencode transfer encoding)
// are decoded and scanned as files named from the "begin" line.
func TestUUEncodedFileScanned(t *testing.T) {
	csv := []byte("name,rrn\r\nkim,900101-1234567\r\n")
	block := uuencodeForTest("list.csv", csv)
	rep := scanMsg(t, "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\nsee below\r\n\r\n"+block)
	if !hasRRNAt(rep, "본문 내장 첨부 list.csv") {
		t.Errorf("uuencode in body: %+v", rep.Findings)
	}
	// Zipped, so only decoding finds it.
	z := zipOf(t, map[string]string{"list.csv": string(csv)})
	rep = scanMsg(t, "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\n"+uuencodeForTest("list.zip", z))
	if !hasRRNAt(rep, "") {
		t.Errorf("uuencoded zip in body: %+v", rep.Findings)
	}
	rep = scanMsg(t, "From: a@corp.example\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\n"+
		"Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n"+uuencodeForTest("list.zip", z)+"--B--\r\n")
	if !hasRRNAt(rep, "") {
		t.Errorf("x-uuencode part: %+v", rep.Findings)
	}
	// In a text attachment.
	rep = scanMsg(t, attachment("text/plain; name=notes.txt", "", []byte("notes\r\n"+uuencodeForTest("list.zip", z))))
	if !hasRRNAt(rep, "") {
		t.Errorf("uuencode in text attachment: %+v", rep.Findings)
	}
	// Ordinary text mentioning "begin" is not a file.
	rep = scanMsg(t, "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\nWe begin 644 tests now.\r\nbegin 600 lines of text\r\nplain words\r\nend\r\n")
	if len(rep.Findings) != 0 || len(rep.Uninspectable) != 0 {
		t.Errorf("ordinary text: %+v %v", rep.Findings, rep.Uninspectable)
	}
}

// The uuencode variants Thunderbird decodes (a blank line after "begin",
// trailing characters on the first data line, a zero-length line right
// after "begin") are decoded and scanned too; yEnc lines without line= /
// size= as well. A BinHex block is reported as uninspectable.
func TestLenientEncodedFilesScanned(t *testing.T) {
	csv := []byte("name,rrn\r\nkim,900101-1234567\r\n")
	block := uuencodeForTest("list.csv", csv)
	lines := strings.SplitAfter(block, "\r\n")
	rest := strings.Join(lines[1:], "")
	trailing := append([]string(nil), lines...)
	trailing[1] = strings.TrimSuffix(trailing[1], "\r\n") + " x\r\n"
	for name, body := range map[string]string{
		"blank line":  lines[0] + "\r\n" + rest,
		"trailing":    strings.Join(trailing, ""),
		"zero-length": lines[0] + "`\r\n" + rest,
	} {
		raw := "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\nsee below\r\n\r\n" + body
		if rep := scanMsg(t, raw); !hasRRNAt(rep, "본문 내장 첨부 list.csv") {
			t.Errorf("%s (body): %+v %v", name, rep.Findings, rep.Uninspectable)
		}
		if rep := scanMsg(t, attachment("text/plain; name=notes.txt", "", []byte("notes\r\n"+body))); !hasRRNAt(rep, "") {
			t.Errorf("%s (text attachment): %+v %v", name, rep.Findings, rep.Uninspectable)
		}
	}
	var y strings.Builder
	for _, c := range csv {
		e := c + 42
		switch e {
		case 0, '\n', '\r', '=':
			y.WriteByte('=')
			e += 64
		}
		y.WriteByte(e)
	}
	for _, begin := range []string{"=ybegin size=30 name=list.csv", "=ybegin line=128 name=list.csv"} {
		raw := "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\nsee below\r\n" + begin + "\r\n" + y.String() + "\r\n=yend size=30\r\n"
		if rep := scanMsg(t, raw); !hasRRNAt(rep, "본문 내장 첨부 list.csv") {
			t.Errorf("yEnc %q: %+v", begin, rep.Findings)
		}
	}
	binhex := "(This file must be converted with BinHex 4.0)\r\n\r\n:$f*TEQKPH#jdCA0d,R0TG!:\r\n"
	for _, raw := range []string{
		"From: a@corp.example\r\nContent-Type: text/plain\r\n\r\nsee below\r\n" + binhex,
		attachment("text/plain; name=notes.txt", "", []byte("notes\r\n"+binhex)),
	} {
		rep := scanMsg(t, raw)
		if !strings.Contains(strings.Join(rep.Uninspectable, " "), "BinHex") {
			t.Errorf("BinHex not reported: %v", rep.Uninspectable)
		}
	}
	// Text after a prose begin line, or swallowed by a decoded block, is
	// scanned as text.
	for _, body := range []string{
		"Hi,\r\nbegin 0600 Monday.\r\nrrn 900101-1234567\r\n-- \r\nKim\r\n",
		"Hi,\r\nbegin 1000 sharp\r\nrrn 900101-1234567\r\n",
		"Hi,\r\n  begin 644 report.txt\r\nrrn 900101-1234567\r\n",
		"We will\r\nbegin 2026 strong.\r\nrrn 900101-1234567\r\n",
		"begin 1200 units/week, see v1.2 notes\r\nrrn 900101-1234567\r\n",
		"begin 2025 with e.g. new hires\r\nrrn 900101-1234567\r\n",
		"see\r\nbegin 644 a.exe\r\n#35H*\r\nrrn 900101-1234567\r\n",
		"see\r\nbegin 644 a.exe\r\n`\r\nrrn 900101-1234567\r\nend\r\n",
	} {
		if rep := scanMsg(t, "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\n"+body); !hasRRNAt(rep, "본문") {
			t.Errorf("%q: %+v %v", body, rep.Findings, rep.Uninspectable)
		}
	}
	if rep := scanMsg(t, "From: a@corp.example\r\nContent-Type: text/html\r\n\r\n<p>We will</p>\r\nbegin 2026 Q1.</span></p>\r\n<p>rrn 900101-1234567</p>\r\n"); !hasRRNAt(rep, "본문") {
		t.Errorf("html: %+v %v", rep.Findings, rep.Uninspectable)
	}
	// Prose is left alone: a begin line whose block decodes to a few junk
	// bytes (under minEncodedFileBytes) is scanned as text, not reported.
	rep := scanMsg(t, "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\nWe begin 644 tests.\r\nsee (This file must be converted with BinHex 4.0)\r\nbegin 644 lines of text\r\nThanks.\r\n")
	if len(rep.Findings) != 0 || len(rep.Uninspectable) != 0 {
		t.Errorf("ordinary text: %+v %v", rep.Findings, rep.Uninspectable)
	}
}

// Thunderbird's decoder ignores the character range (DEC(c) = (c - ' ') &
// 077): data shifted to lowercase decodes the same, so the DLP decodes it
// too, with no data-line heuristics, for any begin line.
func TestLowercaseShiftedUUEncodeScanned(t *testing.T) {
	csv := []byte("name,rrn\r\nkim,900101-1234567\r\n")
	lines := strings.SplitAfter(uuencodeForTest("list.csv", csv), "\r\n")
	for i := 1; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "end") {
			continue
		}
		b := []byte(lines[i])
		for j, c := range b {
			if c > ' ' && c < '@' {
				b[j] = c + 64
			}
		}
		lines[i] = string(b)
	}
	block := strings.Join(lines, "")
	if strings.ContainsAny(block[len(lines[0]):], "#$%&()*+,-./0123456789:;<=>?") {
		t.Fatalf("not shifted: %q", block)
	}
	for name, clean := range map[string]string{"list.csv": "list.csv", "list.csv .": "list.csv", "Q4 list.csv": "Q4 list.csv"} {
		b := strings.Replace(block, "list.csv", name, 1)
		if rep := scanMsg(t, "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\nsee below\r\n"+b); !hasRRNAt(rep, "본문 내장 첨부 "+clean) {
			t.Errorf("%q (body): %+v %v", name, rep.Findings, rep.Uninspectable)
		}
		if rep := scanMsg(t, attachment("text/plain; name=notes.txt", "", []byte("notes\r\n"+b))); !hasRRNAt(rep, "") {
			t.Errorf("%q (text attachment): %+v %v", name, rep.Findings, rep.Uninspectable)
		}
	}
}

// A decoded block is reported as uninspectable only when it is at least
// minEncodedFileBytes long and not text.
func TestEncodedJunkNotUninspectable(t *testing.T) {
	for _, body := range []string{
		"Hi,\r\nbegin 0600 Monday.\r\nrrn 900101-1234567\r\n-- \r\nKim\r\n",
		"The meeting will\r\nbegin 1400 sharp.\r\n------\r\nAgenda\r\n",
		"Attached:\r\nbegin 2026 report.pdf\r\nThanks\r\n",
	} {
		if rep := scanMsg(t, "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\n"+body); len(rep.Uninspectable) != 0 {
			t.Errorf("%q: %v", body, rep.Uninspectable)
		}
	}
	// 45 random-looking bytes of no known format: a file, uninspectable.
	junk := make([]byte, 45)
	for i := range junk {
		junk[i] = byte(i*37 + 1)
	}
	rep := scanMsg(t, "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\nsee\r\n"+uuencodeForTest("blob.bin", junk))
	if len(rep.Uninspectable) == 0 {
		t.Errorf("binary block not reported: %+v", rep)
	}
}

// An untyped body's begin lines are read as transmitted too (Thunderbird
// ignores its transfer encoding), and a uuencode transfer encoding on a
// text part is a file.
func TestRawEncodedFilesScanned(t *testing.T) {
	csv := []byte("name,rrn\r\nkim,900101-1234567\r\n")
	for _, cte := range []string{"base64", "base64; x", "quoted-printable"} {
		rep := scanMsg(t, "From: a@corp.example\r\nContent-Transfer-Encoding: "+cte+"\r\n\r\n"+uuencodeForTest("list.csv", csv))
		if !hasRRNAt(rep, "본문 내장 첨부 list.csv") {
			t.Errorf("%s: %+v", cte, rep.Findings)
		}
	}
	z := zipOf(t, map[string]string{"list.csv": string(csv)})
	for _, ct := range []string{"", "Content-Type: text/plain\r\n"} {
		rep := scanMsg(t, "From: a@corp.example\r\n"+ct+"Content-Transfer-Encoding: x-uuencode\r\n\r\n"+uuencodeForTest("", z))
		if !hasRRNAt(rep, "") {
			t.Errorf("%q x-uuencode: %+v %v", ct, rep.Findings, rep.Uninspectable)
		}
	}
}

// A part of a multipart/digest without a Content-Type is an attached
// message: its attachments are scanned.
func TestDigestChildScannedAsMessage(t *testing.T) {
	csv := base64.StdEncoding.EncodeToString([]byte("name,rrn\r\nkim,900101-1234567\r\n"))
	raw := "From: a@corp.example\r\nContent-Type: multipart/digest; boundary=D\r\n\r\n--D\r\n\r\n" +
		"From: x@corp.example\r\nSubject: inner\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n--I\r\n\r\nhello\r\n--I\r\n" +
		"Content-Type: text/csv; name=list.csv\r\nContent-Disposition: attachment; filename=list.csv\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		csv + "\r\n--I--\r\n\r\n--D--\r\n"
	rep := scanMsg(t, raw)
	found := false
	for _, f := range rep.Findings {
		if f.Detector == "kr_rrn" && strings.Contains(f.Location, "첨부된 메일 >") {
			found = true
		}
	}
	if !found {
		t.Errorf("digest message attachment: %+v %v", rep.Findings, rep.Uninspectable)
	}
}

// Prose after a line that looks like a begin line is not reported as an
// uninspectable file: the block is not encoder output.
func TestProseBeginNotUninspectable(t *testing.T) {
	body := "Hi team, the workshop will\r\nbegin 1400 sharp in room 3.\r\nPlease bring your laptop and the quarterly report printouts with you.\r\nThanks, Kim\r\n"
	if rep := scanMsg(t, "From: a@corp.example\r\nContent-Type: text/plain\r\n\r\n"+body); len(rep.Uninspectable) != 0 || rep.Escalated {
		t.Errorf("prose: %v", rep.Uninspectable)
	}
}
