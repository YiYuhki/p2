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
