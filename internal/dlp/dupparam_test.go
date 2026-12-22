package dlp

import (
	"encoding/base64"
	"slices"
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
// (encoded parts stay encoded), so it is escalated. One that only lacks its
// close delimiter is parsed and its parts are scanned.
func TestUnparseableMessageEscalated(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("주민번호 900101-1234567\n"))
	raw := "From: a@corp.example\nContent-Type: multipart/mixed; boundary=\"A\"\n\n" +
		"--A\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n" + secret + "\n"
	if rep := scanRaw(t, raw+"--A junk\n\nx\n--A--\n"); !rep.Escalated {
		t.Fatalf("unparseable message must escalate: %+v", rep)
	}
	rep := scanRaw(t, raw)
	if _, ok := ids(rep.Findings)["kr_rrn"]; !ok || rep.Escalated || len(rep.Uninspectable) > 0 {
		t.Fatalf("part of an unclosed multipart not scanned: %+v", rep)
	}
}

// Regression (M1): with a repeated boundary parameter the parser falls back
// to the first value when the last does not parse, but the scanner assumed
// it had used the first value, so the last-value reading was never tried;
// and in the other order the alternative reading failed to parse and was
// only text-scanned, without escalation. Every reading is now tried or its
// absence escalates.
func TestRepeatedBoundaryEveryReading(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("주민번호 900101-1234567\n"))
	body := "--A\nContent-Type: text/plain\n\nhello\n" +
		"--Z\nContent-Type: application/octet-stream; name=x.txt\nContent-Transfer-Encoding: base64\n\n" + secret + "\n" +
		"--A--\n"
	// Whatever is found, the conflicting boundaries are reported.
	const ambiguous = "모호한 MIME 헤더 (Content-* 중복 값 불일치): 모든 해석으로 검사"
	for _, tc := range []struct {
		params           string
		found, escalated bool
	}{
		// Split at A, the reading that is closed; the one at Z is not tried
		// (the parser falls back to A again), which escalates.
		{`boundary="A"; boundary="Z"`, false, true},
		// Split at A; the reading at Z ends with the body and is scanned.
		{`boundary="Z"; boundary="A"`, true, false},
	} {
		rep := scanRaw(t, "From: a@corp.example\nContent-Type: multipart/mixed; "+tc.params+"\n\n"+body)
		if _, ok := ids(rep.Findings)["kr_rrn"]; ok != tc.found {
			t.Errorf("%s: kr_rrn found %v, want %v: %+v", tc.params, ok, tc.found, rep)
		}
		if rep.Escalated != tc.escalated {
			t.Errorf("%s: escalated %v, want %v: %v", tc.params, rep.Escalated, tc.escalated, rep.Uninspectable)
		}
		if !slices.Contains(rep.Uninspectable, ambiguous) {
			t.Errorf("%s: conflicting boundaries not reported: %v", tc.params, rep.Uninspectable)
		}
	}
}
