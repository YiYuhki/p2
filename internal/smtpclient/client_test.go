package smtpclient

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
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

func TestValidMailbox(t *testing.T) {
	good := []string{"a@b", "alice@example.com", "first.last+tag@sub.example.co.kr", "o'brien@example.com", "x_y-z@e-x.example"}
	bad := []string{"", "a@", "@b", "ab", "a@b@c", "attacker@evil.org@example.com", "attacker%evil.org@example.com",
		"evil!attacker@example.com", `"a b"@example.com`, "@r.example:a@example.com", "a@[192.0.2.1]", "a@-x.example",
		"a@x-.example", "a@x..example", "a@example.com.", ".a@example.com", "a.@example.com", "a..b@example.com",
		"a b@example.com", "a\r\n@example.com", "a\x00@example.com", "é@example.com", "a@exämple.com",
		"<a@example.com>", "a,b@example.com", strings.Repeat("a", 65) + "@example.com"}
	for _, a := range good {
		if !ValidMailbox(a) {
			t.Errorf("ValidMailbox(%q) = false", a)
		}
	}
	for _, a := range bad {
		if ValidMailbox(a) {
			t.Errorf("ValidMailbox(%q) = true", a)
		}
	}
}

// Send refuses a routed or malformed recipient before dialling anything.
func TestSendRefusesInvalidRecipient(t *testing.T) {
	o := Options{Addr: "127.0.0.1:1", Timeout: time.Second}
	for _, to := range [][]string{nil, {"attacker@evil.org@example.com"}, {"ok@example.com", "a%b@example.com"}} {
		if err := Send(o, "otp@example.com", to, []byte("x")); !errors.Is(err, ErrInvalidRecipient) {
			t.Errorf("Send(%q) = %v, want ErrInvalidRecipient", to, err)
		}
	}
}

// SendPartialContext gives up when its context is done even though the next
// hop's per-command timeout is far longer (it stalls after RCPT).
func TestSendPartialContextHonorsDeadline(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tp := textproto.NewConn(c)
		tp.PrintfLine("220 fake")
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			if strings.HasPrefix(strings.ToUpper(line), "RCPT") {
				continue // never answer
			}
			tp.PrintfLine("250 ok")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = SendPartialContext(ctx, Options{Addr: l.Addr().String(), Timeout: time.Minute},
		"a@example.com", []string{"b@example.com"}, []byte("Subject: x\r\n\r\nhi\r\n"))
	if err == nil || IsResultUnknown(err) {
		t.Fatalf("want a definite failure, got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("send took %v despite a 200ms context", d)
	}
}
