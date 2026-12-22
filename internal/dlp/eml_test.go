package dlp

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

// innerEML is a forwarded message whose only personal data is a resident
// registration number inside a base64 body part: a raw text scan of the
// message sees only base64.
func innerEML(enc string) string {
	body := "주민번호 900101-1234567\r\n"
	var part string
	switch enc {
	case "base64":
		part = "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
			base64.StdEncoding.EncodeToString([]byte(body)) + "\r\n"
	case "qp":
		// Every byte of the number soft-split and encoded.
		qp := "=EC=A3=BC=EB=AF=BC=EB=B2=88=ED=98=B8 =39=30=30=31=30=31=\r\n-=31=32=33=34=35=36=37\r\n"
		part = "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" + qp
	}
	return "From: x@example.com\r\nTo: y@example.com\r\nSubject: fwd\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=IN\r\n\r\n" +
		"--IN\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n" +
		"--IN\r\n" + strings.Replace(part, "Content-Type: text/plain;", "Content-Type: text/plain; name=a.txt;", 1) +
		"--IN--\r\n"
}

func outerWith(ct, name string, data []byte) string {
	return "From: a@example.com\r\nTo: b@partner.com\r\nSubject: hi\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=B\r\n\r\n" +
		"--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n" +
		"--B\r\nContent-Type: " + ct + "; name=\"" + name + "\"\r\nContent-Disposition: attachment; filename=\"" + name + "\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(data) + "\r\n--B--\r\n"
}

func emlHasRRN(rep *Report) bool {
	for _, f := range rep.Findings {
		if f.Detector == "kr_rrn" {
			return true
		}
	}
	return false
}

// An attached message declared as a plain file (octet-stream, text/plain)
// is still unpacked as a message, so encoded inner parts are decoded.
func TestEMLAttachmentDeclaredAsFile(t *testing.T) {
	s := newScanner(t)
	for _, enc := range []string{"base64", "qp"} {
		eml := []byte(innerEML(enc))
		for _, tc := range []struct{ ct, name string }{
			{"application/octet-stream", "fwd.eml"},
			{"text/plain", "fwd.eml"},
			{"application/octet-stream", "fwd.bin"}, // sniffed by content
			{"text/plain", "notes.txt"},             // sniffed by content
		} {
			rep := s.ScanMessage(context.Background(), []byte(outerWith(tc.ct, tc.name, eml)))
			if !emlHasRRN(rep) {
				t.Errorf("%s %s (%s): inner encoded RRN not found: %+v", tc.ct, tc.name, enc, rep.Findings)
			}
		}
		// The same message inside a zip.
		z := zipOf(t, map[string]string{"mail/fwd.eml": string(eml)})
		rep := s.ScanMessage(context.Background(), []byte(outerWith("application/zip", "mails.zip", z)))
		if !emlHasRRN(rep) {
			t.Errorf("zip > fwd.eml (%s): inner encoded RRN not found: %+v", enc, rep.Findings)
		}
		// Extract (the attachment-level API) as well.
		if ex := Extract("x", "fwd.eml", eml, DefaultLimits()); !strings.Contains(strings.Join(texts(ex), "\n"), "900101-1234567") {
			t.Errorf("Extract(%s): inner part not decoded", enc)
		}
	}
}

// A text file that merely starts with "Key: value" lines is still scanned
// as text in full (its "headers" are not lost when it is also read as a
// message).
func TestEMLSniffKeepsRawText(t *testing.T) {
	s := newScanner(t)
	txt := []byte("Name: 홍길동\r\nRRN: 900101-1234567\r\n\r\nbody\r\n")
	rep := s.ScanMessage(context.Background(), []byte(outerWith("text/plain", "list.txt", txt)))
	if !emlHasRRN(rep) {
		t.Fatalf("header-like text lost: %+v", rep.Findings)
	}
}

// Attached messages nested past MaxDepth stop at the limit and escalate.
func TestEMLNestingBounded(t *testing.T) {
	eml := innerEML("base64")
	for range 8 {
		eml = "From: x@example.com\r\nSubject: fwd\r\nMIME-Version: 1.0\r\n" +
			"Content-Type: application/octet-stream; name=f.eml\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
			base64.StdEncoding.EncodeToString([]byte(eml)) + "\r\n"
	}
	rep := newScanner(t).ScanMessage(context.Background(), []byte(outerWith("application/octet-stream", "f.eml", []byte(eml))))
	if !rep.Escalated {
		t.Fatalf("deep nesting not escalated: %+v", rep.Uninspectable)
	}
}

func texts(ex Extracted) []string {
	var out []string
	for _, t := range ex.Texts {
		out = append(out, t.Content)
	}
	return out
}
