package dlp

import (
	"encoding/base64"
	"testing"
)

// Item (b) from the Rust port: a repeated parameter such as
// boundary="A"; boundary="Z" made the parser (last value wins) read the
// body as one text leaf, so base64 subparts split on "A" (what first-value
// clients use) were never decoded and nothing was escalated.
func TestDuplicateBoundaryParameterScanned(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("주민번호 900101-1234567\n"))
	raw := "From: a@corp.example\nContent-Type: multipart/mixed; boundary=\"A\"; boundary=\"Z\"\n\n" +
		"--A\nContent-Type: text/plain\n\nhello\n" +
		"--A\nContent-Type: application/octet-stream; name=x.txt\nContent-Transfer-Encoding: base64\n\n" + secret + "\n--A--\n"
	rep := scanRaw(t, raw)
	if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
		t.Fatalf("subpart under the first boundary value not scanned: %+v", rep)
	}
	if len(rep.Uninspectable) == 0 {
		t.Fatalf("repeated parameter must be reported as ambiguous: %+v", rep)
	}
}

// A message whose structure cannot be parsed at all is only text-scanned
// (encoded parts stay encoded), so it is escalated.
func TestUnparseableMessageEscalated(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("주민번호 900101-1234567\n"))
	raw := "From: a@corp.example\nContent-Type: multipart/mixed; boundary=\"A\"\n\n" +
		"--A\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n" + secret + "\n"
	rep := scanRaw(t, raw)
	if !rep.Escalated {
		t.Fatalf("unparseable message must escalate: %+v", rep)
	}
}

// Regression (M1): with a repeated boundary parameter the parser falls back
// to the first value when the last does not parse, but the scanner assumed
// it had used the first value, so the last-value reading was never tried;
// and in the other order the alternative reading failed to parse and was
// only text-scanned, without escalation. Every reading is now tried and one
// that cannot be parsed escalates.
func TestRepeatedBoundaryEveryReading(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("주민번호 900101-1234567\n"))
	body := "--A\nContent-Type: text/plain\n\nhello\n" +
		"--Z\nContent-Type: application/octet-stream; name=x.txt\nContent-Transfer-Encoding: base64\n\n" + secret + "\n" +
		"--A--\n"
	for _, params := range []string{`boundary="A"; boundary="Z"`, `boundary="Z"; boundary="A"`} {
		raw := "From: a@corp.example\nContent-Type: multipart/mixed; " + params + "\n\n" + body
		rep := scanRaw(t, raw)
		if _, ok := ids(rep.Findings)["kr_rrn"]; !ok && !rep.Escalated {
			t.Errorf("%s: Z-only part neither scanned nor escalated: %+v", params, rep)
		}
		if !rep.Escalated {
			t.Errorf("%s: unparseable reading must escalate: %v", params, rep.Uninspectable)
		}
	}
}
