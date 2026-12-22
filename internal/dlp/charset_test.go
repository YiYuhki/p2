package dlp

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/text/encoding/korean"
)

// hidingCharsets decode ASCII data to nothing a scanner can match: WHATWG
// "replacement" labels (one U+FFFD) and UTF-16 declared on ASCII (CJK
// garbage). Recipients' viewers (spreadsheets, editors) show the bytes.
var hidingCharsets = []string{
	"iso-2022-kr", "csiso2022kr", "hz-gb-2312", "iso-2022-cn", "iso-2022-cn-ext",
	"utf-16le", "utf-16be", `"UTF-16LE"`,
}

func hasRRNAt(rep *Report, loc string) bool {
	for _, f := range rep.Findings {
		if f.Detector == "kr_rrn" && (loc == "" || f.Location == loc) {
			return true
		}
	}
	return false
}

func TestDeclaredCharsetDoesNotHideText(t *testing.T) {
	s := newScanner(t)
	b64 := base64.StdEncoding.EncodeToString
	csv := []byte("name,rrn\r\nkim,900101-1234567\r\n")
	scan := func(raw string) *Report { return s.ScanMessage(context.Background(), []byte(raw)) }
	for _, cs := range hidingCharsets {
		// text/csv attachment.
		raw := "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\n" +
			"Content-Type: text/csv; charset=" + cs + "; name=list.csv\r\nContent-Disposition: attachment; filename=list.csv\r\n" +
			"Content-Transfer-Encoding: base64\r\n\r\n" + b64(csv) + "\r\n--B--\r\n"
		if rep := scan(raw); !hasRRNAt(rep, "") {
			t.Errorf("csv %s: %+v", cs, rep.Findings)
		}
		// Inline text/plain body.
		if rep := scan("Content-Type: text/plain; charset=" + cs + "\r\n\r\nrrn 900101-1234567\r\n"); !hasRRNAt(rep, "본문") {
			t.Errorf("inline %s: %+v", cs, rep.Findings)
		}
		// Subject encoded word.
		subj := "Subject: =?" + strings.Trim(cs, `"`) + "?Q?rrn_900101-1234567?=\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
		if rep := scan(subj); !hasRRNAt(rep, "제목") {
			t.Errorf("subject %s: %+v", cs, rep.Findings)
		}
		// A nested report.eml whose csv is base64 in the declared charset,
		// attached as a file or as message/rfc822.
		inner := "From: a@b.c\r\nSubject: report\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n" +
			"--I\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n--I\r\n" +
			"Content-Type: text/csv; charset=" + cs + "; name=a.csv\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
			b64(csv) + "\r\n--I--\r\n"
		for _, tc := range []struct{ ct, cte, body string }{
			{"application/octet-stream; name=report.eml", "base64", b64([]byte(inner))},
			{"message/rfc822", "7bit", inner},
		} {
			raw := "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\n" +
				"Content-Type: " + tc.ct + "\r\nContent-Disposition: attachment; filename=report.eml\r\n" +
				"Content-Transfer-Encoding: " + tc.cte + "\r\n\r\n" + tc.body + "\r\n--B--\r\n"
			if rep := scan(raw); !hasRRNAt(rep, "") {
				t.Errorf("nested %s %s: %+v", tc.ct, cs, rep.Findings)
			}
		}
	}
}

// Ordinary mail in a fitting charset decodes as before and gets no extra
// findings or counts from the second reading.
func TestOrdinaryCharsetsNoExtraFindings(t *testing.T) {
	s, err := NewScanner(Options{ScanAttachments: true, CombinePII: true})
	if err != nil {
		t.Fatal(err)
	}
	body := "주민등록번호 900101-1234567, 연락처 010-1234-5678\r\n"
	euc, err := korean.EUCKR.NewEncoder().String(body)
	if err != nil {
		t.Fatal(err)
	}
	u16 := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(body)) {
		u16 = append(u16, byte(u), byte(u>>8))
	}
	want := s.ScanText("x", body)
	if len(want) == 0 {
		t.Fatal("no findings in the plain text")
	}
	b64 := base64.StdEncoding.EncodeToString
	for _, tc := range []struct {
		cs   string
		data []byte
	}{{"euc-kr", []byte(euc)}, {"ks_c_5601-1987", []byte(euc)}, {"utf-8", []byte(body)}, {"utf-16", u16}} {
		raw := "Subject: =?" + tc.cs + "?B?" + b64([]byte(strings.TrimSpace(body))) + "?=\r\n" +
			"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n" +
			"Content-Type: text/plain; charset=" + tc.cs + "\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64(tc.data) + "\r\n--B\r\n" +
			"Content-Type: text/csv; charset=" + tc.cs + "; name=a.csv\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64(tc.data) + "\r\n--B--\r\n"
		rep := s.ScanMessage(context.Background(), []byte(raw))
		for _, loc := range []string{"본문", "첨부 a.csv"} {
			for _, w := range want {
				found := false
				for _, f := range rep.Findings {
					if f.Location == loc && f.Detector == w.Detector {
						found = true
						if f.Count != w.Count {
							t.Errorf("%s %s %s: count %d, want %d", tc.cs, loc, w.Detector, f.Count, w.Count)
						}
					}
				}
				if !found {
					t.Errorf("%s %s: %s missing: %+v", tc.cs, loc, w.Detector, rep.Findings)
				}
			}
		}
		n := 0
		for _, f := range rep.Findings {
			if f.Location != "제목" {
				n++
			}
		}
		if n != 2*len(want) {
			t.Errorf("%s: %d findings, want %d: %+v", tc.cs, n, 2*len(want), rep.Findings)
		}
		if len(rep.Uninspectable) != 0 {
			t.Errorf("%s: uninspectable %v", tc.cs, rep.Uninspectable)
		}
	}
	// Readings that differ (Latin-1 text) still count each value once.
	raw := "Content-Type: text/plain; charset=iso-8859-1\r\n\r\n" +
		"caf\xe9 \xe0 r\xe9sum\xe9 rrn 900101-1234567 010-1234-5678 900101-1234567\r\n"
	rep := s.ScanMessage(context.Background(), []byte(raw))
	plain := s.ScanText("본문", "café à résumé rrn 900101-1234567 010-1234-5678 900101-1234567")
	if len(plain) == 0 || len(rep.Findings) != len(plain) {
		t.Fatalf("latin-1: %+v, want %+v", rep.Findings, plain)
	}
	for i := range plain {
		if rep.Findings[i].Detector != plain[i].Detector || rep.Findings[i].Count != plain[i].Count {
			t.Errorf("latin-1: %+v, want %+v", rep.Findings[i], plain[i])
		}
	}
}
