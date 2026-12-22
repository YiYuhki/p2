// Package smtpclient dials the upstream (internal) mail server. It is shared
// by the SMTP proxy and by the portal's one-time-code mailer.
package smtpclient

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/textproto"
	"strings"
	"time"

	"github.com/emersion/go-smtp"
)

type Options struct {
	Addr               string
	HeloName           string
	StartTLS           bool
	InsecureSkipVerify bool
	Timeout            time.Duration
}

// Dial connects, greets with HeloName and optionally upgrades to TLS.
func Dial(o Options) (*smtp.Client, error) {
	if o.Timeout <= 0 {
		o.Timeout = time.Minute
	}
	if o.HeloName == "" {
		o.HeloName = "localhost"
	}
	conn, err := net.DialTimeout("tcp", o.Addr, o.Timeout)
	if err != nil {
		return nil, err
	}
	if o.StartTLS {
		host, _, _ := net.SplitHostPort(o.Addr)
		conn, err = startTLS(conn, o.HeloName, &tls.Config{
			ServerName: host, InsecureSkipVerify: o.InsecureSkipVerify, MinVersion: tls.VersionTLS12,
		}, o.Timeout)
		if err != nil {
			return nil, err
		}
	}
	c := smtp.NewClient(conn)
	c.CommandTimeout = o.Timeout
	c.SubmissionTimeout = 5 * o.Timeout
	if err := c.Hello(o.HeloName); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// ResultUnknownError reports a failure after the whole message, including
// the terminating ".", may have reached the server, without a definite SMTP
// reply: the server may or may not have accepted (and will deliver) it, so
// the caller must not simply retry.
type ResultUnknownError struct{ Err error }

func (e *ResultUnknownError) Error() string {
	return "smtp: delivery result unknown: " + e.Err.Error()
}

func (e *ResultUnknownError) Unwrap() error { return e.Err }

// IsResultUnknown reports whether err (or an error it wraps) is a
// *ResultUnknownError.
func IsResultUnknown(err error) bool {
	var u *ResultUnknownError
	return errors.As(err, &u)
}

// Send delivers one message and closes the connection. A transport failure
// after the message body was handed over (while finishing DATA or waiting
// for the final reply) is returned as a *ResultUnknownError; every other
// error means the message was not accepted.
func Send(o Options, from string, to []string, msg []byte) error {
	c, err := Dial(o)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := sendMail(c, from, to, msg); err != nil {
		return err
	}
	// The server accepted the message once DATA got its 250: a failing QUIT
	// must not be reported as a delivery failure, or callers would retry
	// (e.g. reopen a released hold) and send it twice.
	_ = c.Quit()
	return nil
}

// RcptFailure is one recipient the server permanently refused (5xx RCPT).
type RcptFailure struct {
	Rcpt string
	Err  string
}

// SendPartial is Send, except that recipients the server permanently refuses
// at RCPT (a 5xx reply) are skipped and returned instead of failing the whole
// delivery: the message goes to the accepted recipients. If no recipient is
// accepted, or a recipient gets a temporary (4xx) refusal, nothing is sent
// and an error is returned (with failed listing the permanent refusals).
func SendPartial(o Options, from string, to []string, msg []byte) (failed []RcptFailure, err error) {
	c, err := Dial(o)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	failed, err = sendMailPartial(c, from, to, msg, true)
	if err != nil {
		return failed, err
	}
	_ = c.Quit()
	return failed, nil
}

// ErrNoRecipients is returned by SendPartial when every recipient was
// permanently refused.
var ErrNoRecipients = errors.New("smtp: all recipients refused")

// sendMail is smtp.Client.SendMail with failures classified by whether the
// server could have accepted the message.
func sendMail(c *smtp.Client, from string, to []string, msg []byte) error {
	_, err := sendMailPartial(c, from, to, msg, false)
	return err
}

func sendMailPartial(c *smtp.Client, from string, to []string, msg []byte, partial bool) ([]RcptFailure, error) {
	var failed []RcptFailure
	var opts *smtp.MailOptions
	if !isASCII(from) || !allASCII(to) {
		opts = &smtp.MailOptions{UTF8: true}
	}
	if err := c.Mail(from, opts); err != nil {
		return nil, err
	}
	for _, addr := range to {
		if err := c.Rcpt(addr, nil); err != nil {
			var se *smtp.SMTPError
			if partial && errors.As(err, &se) && se.Code >= 500 && se.Code < 600 {
				failed = append(failed, RcptFailure{Rcpt: addr, Err: err.Error()})
				continue
			}
			return failed, err
		}
	}
	if len(failed) == len(to) && len(to) > 0 {
		return failed, ErrNoRecipients
	}
	w, err := c.Data()
	if err != nil {
		return failed, err
	}
	// Until Close sends the terminating "." the server cannot accept the
	// message, so a write error here is a definite failure.
	if _, err := w.Write(NormalizeCRLF(msg)); err != nil {
		return failed, err
	}
	if err := w.Close(); err != nil {
		var se *smtp.SMTPError
		if errors.As(err, &se) {
			return failed, err // a definite reply: not accepted
		}
		return failed, &ResultUnknownError{Err: err}
	}
	return failed, nil
}

// NormalizeCRLF turns every bare CR and bare LF into CRLF. The DATA writer
// dot-stuffs only after a full line break, so a bare CR left in place lets
// "\r.\r\n" through unstuffed: a next hop that treats a bare CR as a line end
// would see the end of DATA there and parse the rest as new SMTP commands
// (SMTP smuggling). Normalising first makes the writer stuff every such dot.
// The input is returned unchanged (no copy) when it is already clean.
func NormalizeCRLF(msg []byte) []byte {
	clean := true
	for i, c := range msg {
		if (c == '\r' && (i+1 >= len(msg) || msg[i+1] != '\n')) || (c == '\n' && (i == 0 || msg[i-1] != '\r')) {
			clean = false
			break
		}
	}
	if clean {
		return msg
	}
	out := make([]byte, 0, len(msg)+len(msg)/64+2)
	for i := 0; i < len(msg); i++ {
		switch c := msg[i]; {
		case c == '\r':
			out = append(out, '\r', '\n')
			if i+1 < len(msg) && msg[i+1] == '\n' {
				i++
			}
		case c == '\n':
			out = append(out, '\r', '\n')
		default:
			out = append(out, c)
		}
	}
	return out
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}

func allASCII(ss []string) bool {
	for _, s := range ss {
		if !isASCII(s) {
			return false
		}
	}
	return true
}

// startTLS performs the plaintext EHLO/STARTTLS exchange itself because
// go-smtp's client only offers STARTTLS with the fixed name "localhost".
// The returned conn replays a synthetic 220 greeting so that a fresh
// smtp.Client can issue the post-TLS EHLO with our own name.
func startTLS(conn net.Conn, helo string, cfg *tls.Config, timeout time.Duration) (net.Conn, error) {
	conn.SetDeadline(time.Now().Add(timeout))
	tp := textproto.NewConn(conn)
	fail := func(err error) (net.Conn, error) {
		conn.Close()
		return nil, err
	}
	if _, _, err := tp.ReadResponse(220); err != nil {
		return fail(err)
	}
	if err := tp.PrintfLine("EHLO %s", helo); err != nil {
		return fail(err)
	}
	_, ext, err := tp.ReadResponse(250)
	if err != nil {
		return fail(err)
	}
	if !strings.Contains(strings.ToUpper(ext), "STARTTLS") {
		return fail(errors.New("upstream does not offer STARTTLS"))
	}
	if err := tp.PrintfLine("STARTTLS"); err != nil {
		return fail(err)
	}
	if _, _, err := tp.ReadResponse(220); err != nil {
		return fail(err)
	}
	tc := tls.Client(conn, cfg)
	if err := tc.Handshake(); err != nil {
		return fail(err)
	}
	tc.SetDeadline(time.Time{})
	return &greetingConn{Conn: tc, r: io.MultiReader(strings.NewReader("220 tls ready\r\n"), tc)}, nil
}

type greetingConn struct {
	net.Conn
	r io.Reader
}

func (g *greetingConn) Read(p []byte) (int, error) { return g.r.Read(p) }
