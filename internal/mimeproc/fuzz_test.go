package mimeproc

import (
	"strings"
	"testing"
)

// FuzzParse feeds arbitrary bytes to the MIME parser: the gateway parses
// attacker-controlled mail, so Parse (and a follow-up serialise) must never
// panic, whatever the input.
func FuzzParse(f *testing.F) {
	seeds := []string{
		"",
		"From: a@b\r\n\r\nbody",
		"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x--\r\n",
		"Content-Type: multipart/mixed; boundary=\"\"\r\n\r\n----\r\n",
		"Content-Transfer-Encoding: base64\r\n\r\n!!!!notbase64!!!!",
		"Subject: =?utf-8?B?bad==?=\r\n\r\n",
		strings.Repeat("A:", 1000),
		"Content-Type: multipart/mixed; boundary=b\r\n\r\npre\r\n\r\n--b\r\n\r\nx\r\n--b--",
		"Content-Type: multipart/related; boundary=R\n\n\n--R\nContent-Type: multipart/alternative; boundary=R0\n\n--R0\n\np\n--R0--\n--R \n\nz\n--R--\nepi",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		// Rejecting malformed input is fine; it must not panic. A
		// successfully parsed message is written back byte-identically.
		if msg := roundTripProblem(raw); msg != "" {
			t.Fatal(msg)
		}
	})
}
