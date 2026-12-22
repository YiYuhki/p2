package dlp

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf16"
)

// A uuencoded file in the UTF-16 reading of a body is scanned, also when
// the declared charset fits the data poorly (lone surrogates).
func TestEncodedFileInCharsetReadingScanned(t *testing.T) {
	var le strings.Builder
	for _, u := range utf16.Encode([]rune("see\r\n" + uuencodeForTest("list.txt", []byte("김철수 900101-1234567\r\n")))) {
		le.WriteByte(byte(u))
		le.WriteByte(byte(u >> 8))
	}
	le.WriteString(strings.Repeat("\x00\xd8", 60))
	raw := "From: a@corp.example\nTo: b@ext.example\nSubject: s\nContent-Type: text/plain; charset=utf-16le\n" +
		"Content-Transfer-Encoding: base64\n\n" + base64.StdEncoding.EncodeToString([]byte(le.String())) + "\n"
	if rep := scanRaw(t, raw); !hasRRN(rep) {
		t.Errorf("resident number in a UTF-16 uuencoded block missed: %+v", rep.Findings)
	}
}

// Every file of a uuencode transfer-encoded part is scanned, not only the
// first.
func TestUUTransferEncodingEveryFileScanned(t *testing.T) {
	body := "begin 644 first.txt\r\nend\r\n" + uuencodeForTest("a.txt", []byte("hello\r\n")) +
		uuencodeForTest("second.txt", []byte("김철수 900101-1234567\r\n"))
	raw := "From: a@corp.example\nTo: b@ext.example\nSubject: s\nContent-Type: multipart/mixed; boundary=M\n\n--M\n" +
		"Content-Type: text/plain\n\nhi\n--M\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: x-uuencode\n\n" +
		body + "\n--M--\n"
	if rep := scanRaw(t, raw); !hasRRN(rep) {
		t.Errorf("resident number in the second uuencoded file missed: %+v", rep.Findings)
	}
}
