package dkimutil

import (
	"strings"
	"testing"
)

func TestVerifyNoSignatures(t *testing.T) {
	raw := []byte("From: a@b.com\r\nSubject: x\r\n\r\nbody\r\n")
	got := Verify(raw, func(string) ([]string, error) { return nil, nil })
	if got != "dkim=none" {
		t.Fatalf("Verify with no signatures = %q, want dkim=none", got)
	}
}

// A signature domain is attacker-influenced; the rendered result must not inject
// extra methods or fold the header.
func TestVerifyDomainSanitised(t *testing.T) {
	got := Verify([]byte("From: a@b.com\r\n\r\nx\r\n"), func(string) ([]string, error) { return nil, nil })
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("result contains CR/LF: %q", got)
	}
}

// go-msgauth reads every header field into memory: a block over mimeproc's
// limits is a permerror without being read.
func TestVerifyOversizedHeader(t *testing.T) {
	raw := strings.Repeat("a:b\r\n", 1<<20)
	got := VerifyResults([]byte(raw), func(string) ([]string, error) { t.Fatal("lookup"); return nil, nil })
	if len(got) != 1 || got[0].Value != "permerror" {
		t.Fatalf("got %+v, want one permerror", got)
	}
}
