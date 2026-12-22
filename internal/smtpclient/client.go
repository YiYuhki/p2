// Package smtpclient dials the upstream (internal) mail server. It is shared
// by the SMTP proxy and by the portal's one-time-code mailer.
package smtpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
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
	c, _, err := DialConn(o)
	return c, err
}

// DialConn is Dial that also returns the client's underlying connection (the
// TLS connection when StartTLS is set). go-smtp sets no deadline while the
// DATA body is written, so a caller relaying a message sets one on it itself
// (see BodyDeadline); closing it aborts a call blocked on the client from
// another goroutine.
func DialConn(o Options) (*smtp.Client, net.Conn, error) {
	c, _, conn, err := dialConn(context.Background(), o)
	return c, conn, err
}

// BodyWriteMin and BodyWriteRate set BodyDeadline: a body of size bytes may
// take max(BodyWriteMin, size/BodyWriteRate) to reach the server.
var (
	BodyWriteMin  = 5 * time.Minute
	BodyWriteRate = 10 << 10 // bytes per second
)

// BodyDeadline is how long writing a DATA body of size bytes may take.
func BodyDeadline(size int) time.Duration {
	return max(BodyWriteMin, time.Duration(size/max(1, BodyWriteRate))*time.Second)
}

// dial is Dial bounded by ctx: once ctx is done the TCP connection is closed,
// so the handshake and every later command on the client fail promptly
// (go-smtp sets its own per-command deadlines, which would override a
// deadline set here). The caller must call stop when done with the client.
func dial(ctx context.Context, o Options) (c *smtp.Client, stop func() bool, err error) {
	c, stop, _, err = dialConn(ctx, o)
	return c, stop, err
}

func dialConn(ctx context.Context, o Options) (c *smtp.Client, stop func() bool, _ net.Conn, err error) {
	if o.Timeout <= 0 {
		o.Timeout = time.Minute
	}
	if o.HeloName == "" {
		o.HeloName = "localhost"
	}
	raw, err := (&net.Dialer{Timeout: o.Timeout}).DialContext(ctx, "tcp", o.Addr)
	if err != nil {
		return nil, nil, nil, err
	}
	stop = context.AfterFunc(ctx, func() { raw.Close() })
	fail := func(err error) (*smtp.Client, func() bool, net.Conn, error) {
		stop()
		raw.Close()
		return nil, nil, nil, err
	}
	conn := raw
	if o.StartTLS {
		host, _, _ := net.SplitHostPort(o.Addr)
		conn, err = startTLS(conn, o.HeloName, &tls.Config{
			ServerName: host, InsecureSkipVerify: o.InsecureSkipVerify, MinVersion: tls.VersionTLS12,
		}, o.Timeout)
		if err != nil {
			return fail(err)
		}
	}
	c = smtp.NewClient(conn)
	c.CommandTimeout = o.Timeout
	c.SubmissionTimeout = 5 * o.Timeout
	if err := c.Hello(o.HeloName); err != nil {
		c.Close()
		return fail(err)
	}
	return c, stop, conn, nil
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
//
// Every recipient must be a plain mailbox (ValidMailbox): Send carries
// system-generated mail (one-time codes, notices) to addresses taken from
// user input or envelopes, and a source-routed or "%"-hack address could make
// the next hop forward it somewhere else.
func Send(o Options, from string, to []string, msg []byte) error {
	if len(to) == 0 {
		return ErrInvalidRecipient
	}
	for _, r := range to {
		if !ValidMailbox(r) {
			return fmt.Errorf("%w: %q", ErrInvalidRecipient, r)
		}
	}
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

// ErrInvalidRecipient is returned by Send for a recipient that is not a plain
// mailbox.
var ErrInvalidRecipient = errors.New("smtp: invalid recipient address")

// ValidMailbox reports whether addr is a plain ASCII mailbox local@domain:
// exactly one "@", a dot-atom local part without "%" or "!" (no percent-hack
// or bang-path relaying) and without quotes, an LDH domain name (no address
// literal, no source route), at most 64/254 octets.
func ValidMailbox(addr string) bool {
	if len(addr) < 3 || len(addr) > 254 {
		return false
	}
	at := strings.IndexByte(addr, '@')
	if at <= 0 || at > 64 || strings.IndexByte(addr[at+1:], '@') >= 0 {
		return false
	}
	local, domain := addr[:at], addr[at+1:]
	for i := 0; i < len(local); i++ {
		c := local[i]
		switch {
		case c == '.':
			if i == 0 || i == len(local)-1 || local[i-1] == '.' {
				return false
			}
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("#$&'*+-/=?^_`{|}~", c) >= 0:
		default:
			return false
		}
	}
	if domain == "" {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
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
	return SendPartialContext(context.Background(), o, from, to, msg)
}

// SendPartialContext is SendPartial bounded by ctx: when ctx is done the
// connection is closed. Cancellation before the terminating "." is a definite
// failure; after it, a *ResultUnknownError as usual.
func SendPartialContext(ctx context.Context, o Options, from string, to []string, msg []byte) (failed []RcptFailure, err error) {
	c, stop, err := dial(ctx, o)
	if err != nil {
		return nil, err
	}
	defer stop()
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
