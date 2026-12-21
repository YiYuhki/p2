package smtpclient

import (
	"bufio"
	"bytes"
	"net/textproto"
	"testing"
)

func TestNormalizeCRLF(t *testing.T) {
	cases := map[string]string{
		"a\r\nb\r\n":   "a\r\nb\r\n",
		"a\rb":         "a\r\nb",
		"a\nb":         "a\r\nb",
		"x\r.\r\nMAIL": "x\r\n.\r\nMAIL",
		"\r":           "\r\n",
		"\n\r":         "\r\n\r\n",
		"":             "",
	}
	for in, want := range cases {
		if got := string(NormalizeCRLF([]byte(in))); got != want {
			t.Errorf("NormalizeCRLF(%q) = %q, want %q", in, got, want)
		}
	}
}

// Regression: a bare CR before a dot ("\r.\r\n") must not reach the next hop
// unstuffed, where a bare-CR-tolerant server would end DATA early and execute
// the smuggled remainder as SMTP commands.
func TestBareCRDotIsStuffed(t *testing.T) {
	msg := []byte("Subject: x\r\n\r\nhi\r.\r\nMAIL FROM:<evil@x>\r\n")
	var buf bytes.Buffer
	w := textproto.NewWriter(bufio.NewWriter(&buf)).DotWriter()
	w.Write(NormalizeCRLF(msg))
	w.Close()
	out := buf.String()
	if bytes.Contains([]byte(out), []byte("\r.\r\n")) && !bytes.Contains([]byte(out), []byte("\r\n..\r\n")) {
		t.Fatalf("dot after bare CR not stuffed: %q", out)
	}
	if !bytes.Contains([]byte(out), []byte("hi\r\n..\r\nMAIL")) {
		t.Fatalf("want stuffed dot line, got %q", out)
	}
}
