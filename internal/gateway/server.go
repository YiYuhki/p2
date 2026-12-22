// Package gateway implements the inbound SMTP proxy.
//
// Transactions are proxied in lock-step ("before-queue" filtering): MAIL and
// RCPT are forwarded to the upstream mail server immediately, so its
// per-recipient answers reach the sender, and the rewritten message is
// relayed during DATA. The sender only receives 250 once the upstream server
// has accepted the rewritten message, so the gateway needs no local spool.
package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/yiyuhki/p2/internal/metrics"
	"github.com/yiyuhki/p2/internal/smtpclient"
)

// UpstreamOptions configures the connection to the real mail server.
type UpstreamOptions = smtpclient.Options

// MessageProcessor transforms (inbound) or inspects (outbound) a message
// before it is relayed. Returning ErrHeld accepts the message without
// relaying it; returning an *smtp.SMTPError sends that reply to the client.
//
// raw has CRLF line endings only (see canonicalLines): it is, byte for byte,
// what is relayed when it is returned unchanged.
type MessageProcessor interface {
	Process(ctx context.Context, env Envelope, raw []byte) ([]byte, error)
}

// ErrHeld means the processor kept the message (e.g. DLP hold): the client
// gets 250 but nothing is relayed now.
var ErrHeld = errors.New("message held")

// ConnGate decides whether to accept a connection from the given client IP. A
// non-nil return (ideally an *smtp.SMTPError) rejects the connection before any
// command is processed. Used for DNSBL blocking.
type ConnGate interface {
	Gate(ctx context.Context, ip netip.Addr) *smtp.SMTPError
}

// Greylister reports whether a (client IP, sender, recipient) triplet may be
// delivered now. false means defer (the recipient is tempfailed and not
// forwarded upstream). nil disables greylisting.
type Greylister interface {
	Allow(ip, from, to string) bool
}

// RateLimiter reports whether an event for key (the client IP) may proceed now.
// false means rate-exceeded (the transaction is tempfailed). nil disables it.
type RateLimiter interface {
	Allow(key string) bool
}

type BackendOptions struct {
	// RecipientDomains restricts RCPT TO (inbound: our domains). Empty = any.
	RecipientDomains []string
	// SenderDomains restricts MAIL FROM (outbound: our domains). Empty = any.
	SenderDomains []string
	// AllowedClients restricts connecting IPs (outbound: internal servers).
	AllowedClients []netip.Prefix
	Upstream       UpstreamOptions
	// DataTimeout bounds how long the client may take to transmit the
	// message body (DATA). Zero leaves the server's read timeout in charge.
	DataTimeout time.Duration
	// Name labels log lines ("inbound" / "outbound").
	Name string
	// ConnGate, if set, is consulted at connection time (e.g. DNSBL). nil
	// disables it.
	ConnGate ConnGate
	// Greylist, if set, defers the first delivery of each unseen triplet. nil
	// disables it.
	Greylist Greylister
	// RateLimit, if set, caps the per-client-IP message rate at MAIL. nil
	// disables it.
	RateLimit RateLimiter
	// MaxConcurrentData caps how many messages are processed (parsed,
	// quarantined, scanned) at once across all connections; default 32.
	// MaxConcurrentDataPerIP caps it per client (IPv4 address / IPv6 /64);
	// default 8. Over a cap DATA is tempfailed so the sender retries later.
	MaxConcurrentData      int
	MaxConcurrentDataPerIP int
	// MaxConcurrentDataPerSender caps it per envelope sender (0: no cap). A
	// message over it waits for its turn before it takes one of the slots of
	// MaxConcurrentData, and is tempfailed after dataSlotWait.
	MaxConcurrentDataPerSender int
}

type Backend struct {
	proc MessageProcessor
	opts BackendOptions
	log  *slog.Logger

	dataSem chan struct{}
	ipMu    sync.Mutex
	ipData  map[string]int

	senderMu   sync.Mutex
	senderData map[string]*senderSlots
}

// senderSlots are the processing slots of one envelope sender, kept while
// users messages hold or wait for one.
type senderSlots struct {
	sem   chan struct{}
	users int
}

const (
	defaultMaxConcurrentData      = 32
	defaultMaxConcurrentDataPerIP = 8
)

// dataSlotWait is how long a message waits for a free processing slot before
// DATA is tempfailed. (Tests lower it.)
var dataSlotWait = 30 * time.Second

func NewBackend(proc MessageProcessor, opts BackendOptions, log *slog.Logger) *Backend {
	if opts.Name == "" {
		opts.Name = "inbound"
	}
	if opts.MaxConcurrentData <= 0 {
		opts.MaxConcurrentData = defaultMaxConcurrentData
	}
	if opts.MaxConcurrentDataPerIP <= 0 {
		opts.MaxConcurrentDataPerIP = defaultMaxConcurrentDataPerIP
	}
	return &Backend{proc: proc, opts: opts, log: log.With("direction", opts.Name),
		dataSem: make(chan struct{}, opts.MaxConcurrentData), ipData: map[string]int{},
		senderData: map[string]*senderSlots{}}
}

var errBusy = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 2},
	Message: "Too many messages in progress, please retry later"}

// senderKey is the mailbox an envelope sender stands for: a tag
// ("user+tag@") does not make another one.
func senderKey(from string) string {
	from = strings.ToLower(from)
	at := strings.LastIndexByte(from, '@')
	if plus := strings.IndexByte(from, '+'); plus > 0 && plus < at {
		return from[:plus] + from[at:]
	}
	return from
}

// acquireSender waits for one of the slots of sender until timeout; nil when
// there is none.
func (b *Backend) acquireSender(sender string, timeout <-chan time.Time) func() {
	if b.opts.MaxConcurrentDataPerSender <= 0 {
		return func() {}
	}
	key := senderKey(sender)
	b.senderMu.Lock()
	s := b.senderData[key]
	if s == nil {
		s = &senderSlots{sem: make(chan struct{}, b.opts.MaxConcurrentDataPerSender)}
		b.senderData[key] = s
	}
	s.users++
	b.senderMu.Unlock()
	leave := func() {
		b.senderMu.Lock()
		if s.users--; s.users == 0 {
			delete(b.senderData, key)
		}
		b.senderMu.Unlock()
	}
	select {
	case s.sem <- struct{}{}:
		return func() { <-s.sem; leave() }
	case <-timeout:
		leave()
		return nil
	}
}

// acquireData reserves a processing slot for one message of sender from client
// key ip. It returns a release func, or errBusy when a cap is reached.
func (b *Backend) acquireData(ip, sender string) (func(), error) {
	b.ipMu.Lock()
	if b.ipData[ip] >= b.opts.MaxConcurrentDataPerIP {
		b.ipMu.Unlock()
		return nil, errBusy
	}
	b.ipData[ip]++
	b.ipMu.Unlock()
	releaseIP := func() {
		b.ipMu.Lock()
		if b.ipData[ip]--; b.ipData[ip] <= 0 {
			delete(b.ipData, ip)
		}
		b.ipMu.Unlock()
	}
	t := time.NewTimer(dataSlotWait)
	defer t.Stop()
	releaseSender := b.acquireSender(sender, t.C)
	if releaseSender == nil {
		releaseIP()
		return nil, errBusy
	}
	select {
	case b.dataSem <- struct{}{}:
		return func() { <-b.dataSem; releaseSender(); releaseIP() }, nil
	case <-t.C:
		releaseSender()
		releaseIP()
		return nil, errBusy
	}
}

var errClientDenied = &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 7, 1},
	Message: "Access denied"}

func (b *Backend) NewSession(c *smtp.Conn) (smtp.Session, error) {
	s := &session{b: b, conn: c}
	if c != nil && c.Conn() != nil {
		s.remote = c.Conn().RemoteAddr().String()
	}
	if len(b.opts.AllowedClients) > 0 && !b.clientAllowed(s.remote) {
		b.log.Warn("connection from unauthorised client refused", "remote", s.remote)
		return nil, errClientDenied
	}
	if b.opts.ConnGate != nil {
		if ap, err := netip.ParseAddrPort(s.remote); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if serr := b.opts.ConnGate.Gate(ctx, ap.Addr().Unmap()); serr != nil {
				b.log.Warn("connection refused by gate", "remote", s.remote, "reply", serr.Message)
				return nil, serr
			}
		}
	}
	return s, nil
}

func (b *Backend) clientAllowed(remote string) bool {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	for _, p := range b.opts.AllowedClients {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ParsePrefixes accepts CIDRs or single IPs.
func ParsePrefixes(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, v := range list {
		if !strings.Contains(v, "/") {
			a, err := netip.ParseAddr(v)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

type session struct {
	b      *Backend
	conn   *smtp.Conn
	remote string

	// mu serialises the session's upstream and transaction state. go-smtp
	// normally calls the session from the connection's goroutine only, but
	// with CHUNKING (always advertised by go-smtp v0.26) Data runs in its own
	// goroutine for the whole BDAT sequence, while RSET, EHLO or QUIT between
	// chunks call Reset or Logout from the connection's goroutine; Server.Close
	// calls Logout from yet another. Data holds mu throughout. go-smtp closes
	// the chunk pipe before calling Reset, so Data's read fails and it
	// releases mu promptly; Logout never waits (see Logout).
	mu sync.Mutex

	up *smtp.Client
	// upConn is up's underlying connection, guarded by connMu rather than
	// mu so that Logout can abort an in-flight Data's upstream I/O.
	connMu sync.Mutex
	upConn net.Conn
	// cancel ends the processing of the message in an in-flight Data; guarded
	// by connMu as well.
	cancel context.CancelFunc
	// loggedOut is set by Logout: a Data call still in flight must not
	// re-dial the upstream it just lost.
	loggedOut atomic.Bool
	// inTx is set once a MAIL command was accepted by the gateway and the
	// upstream: only then are RCPT and DATA allowed. from alone cannot tell,
	// since the null sender "" is a valid reverse-path.
	inTx   bool
	from   string
	upOpts *smtp.MailOptions
	rcpt   []string
	// upExtra is set when the upstream accepted a recipient that the client
	// was then refused (greylisted): the upstream transaction must be rebuilt
	// with only the accepted recipients before DATA.
	upExtra bool
	// broken is set when the upstream connection was lost while a
	// transaction was open. The local envelope is kept (go-smtp still holds
	// the accepted recipients), but the upstream no longer has it, so further
	// RCPTs and the message are tempfailed until RSET or the transaction ends:
	// the sender retries the whole transaction later instead of getting a
	// 503 (and bouncing recipients that were already accepted).
	broken bool
}

var (
	errRelayDenied = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1},
		Message: "Relaying denied"}
	errUpstreamUnavailable = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 4, 1},
		Message: "Upstream mail server unavailable, please retry"}
	errNoMail = &smtp.SMTPError{Code: 503, EnhancedCode: smtp.EnhancedCode{5, 5, 1},
		Message: "Need MAIL command"}
	errNestedMail = &smtp.SMTPError{Code: 503, EnhancedCode: smtp.EnhancedCode{5, 5, 1},
		Message: "Nested MAIL command"}
	errGreylisted = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 7, 1},
		Message: "Greylisted, please retry shortly"}
	errRateLimited = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 7, 0},
		Message: "Message rate limit exceeded, please slow down"}
)

// hostOnly strips the port from a host:port remote address, returning the input
// unchanged when it has no port.
func hostOnly(remote string) string {
	if h, _, err := net.SplitHostPort(remote); err == nil {
		return h
	}
	return remote
}

// connectUpstream dials the upstream and makes it the session's connection.
func (s *session) connectUpstream() error {
	if s.loggedOut.Load() {
		return errSessionClosed
	}
	up, conn, err := smtpclient.DialConn(s.b.opts.Upstream)
	if err != nil {
		s.b.log.Error("upstream dial failed", "addr", s.b.opts.Upstream.Addr, "err", err)
		return err
	}
	s.up = up
	s.connMu.Lock()
	s.upConn = conn
	s.connMu.Unlock()
	return nil
}

var errSessionClosed = errors.New("session closed")

// dropUpstream forgets the upstream connection (the caller closed or quit it).
func (s *session) dropUpstream() {
	s.up = nil
	s.connMu.Lock()
	s.upConn = nil
	s.connMu.Unlock()
}

var errSenderDenied = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1},
	Message: "Sender domain not allowed"}

func (s *session) Mail(from string, opts *smtp.MailOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// go-smtp passes a second MAIL through while a transaction is open. It
	// is refused here, before the upstream sees it: forwarding it would get
	// the upstream's own 503 while the local state was already reset, so
	// the upstream would keep the first transaction while later RCPTs were
	// checked (greylist, envelope) against a different, empty one.
	if s.inTx {
		return errNestedMail
	}
	s.resetState()
	// Per-IP message-rate cap, checked before the upstream is dialled.
	if s.b.opts.RateLimit != nil && !s.b.opts.RateLimit.Allow(clientKeyString(s.remote)) {
		return errRateLimited
	}
	// Null sender (bounces) is allowed; otherwise enforce SenderDomains.
	if from != "" && len(s.b.opts.SenderDomains) > 0 && !domainIn(from, s.b.opts.SenderDomains) {
		return errSenderDenied
	}
	var upOpts *smtp.MailOptions
	if opts != nil {
		upOpts = &smtp.MailOptions{Body: opts.Body, UTF8: opts.UTF8}
		if upOpts.Body == smtp.BodyBinaryMIME {
			upOpts.Body = smtp.Body8BitMIME // we never emit BINARYMIME
		}
	}
	reused := s.up != nil
	if !reused {
		if err := s.connectUpstream(); err != nil {
			return errUpstreamUnavailable
		}
	}
	err := s.up.Mail(from, upOpts)
	if err != nil && reused && connGone(err) {
		// The connection kept from the previous transaction was dropped
		// by the upstream while idle: dial a fresh one.
		s.up.Close()
		s.dropUpstream()
		if err := s.connectUpstream(); err != nil {
			return errUpstreamUnavailable
		}
		err = s.up.Mail(from, upOpts)
	}
	if err != nil {
		// No transaction is open: RCPT is refused until a MAIL succeeds.
		return s.upstreamErr(err)
	}
	s.from, s.upOpts, s.inTx = from, upOpts, true
	return nil
}

func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.inTx {
		return errNoMail
	}
	if s.broken || s.up == nil {
		return errUpstreamUnavailable
	}
	if len(s.b.opts.RecipientDomains) > 0 && !domainIn(to, s.b.opts.RecipientDomains) {
		return errRelayDenied
	}
	// The upstream verdict comes first: a nonexistent user gets the
	// backend's 550 rather than a 451 that invites retries, and no greylist
	// state is created for addresses that cannot receive mail.
	if err := s.up.Rcpt(to, nil); err != nil {
		return s.upstreamErr(err)
	}
	// The null sender (bounces) is never greylisted.
	if s.b.opts.Greylist != nil && s.from != "" && !s.b.opts.Greylist.Allow(hostOnly(s.remote), s.from, to) {
		// The upstream now holds a recipient the client was refused; it is
		// dropped by rebuilding the upstream transaction before DATA.
		s.upExtra = true
		return errGreylisted
	}
	s.rcpt = append(s.rcpt, to)
	return nil
}

func domainIn(addr string, domains []string) bool {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return false
	}
	domain := strings.ToLower(addr[at+1:])
	for _, d := range domains {
		if domain == d || (strings.HasPrefix(d, ".") && strings.HasSuffix(domain, d)) {
			return true
		}
	}
	return false
}

// Data handles one message (DATA, or all its BDAT chunks) and counts how it
// ended for the inbound listener.
func (s *session) Data(r io.Reader) error {
	err := s.data(r)
	var se *smtp.SMTPError
	if s.b.opts.Name == "inbound" && errors.As(err, &se) {
		switch se.Code / 100 {
		case 4:
			metrics.InboundMessages.WithLabelValues("tempfail").Inc()
		case 5:
			metrics.InboundMessages.WithLabelValues("rejected").Inc()
		}
	}
	return err
}

func (s *session) data(r io.Reader) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.inTx || len(s.rcpt) == 0 {
		return &smtp.SMTPError{Code: 503, EnhancedCode: smtp.EnhancedCode{5, 5, 1}, Message: "Need RCPT command"}
	}
	if d := s.b.opts.DataTimeout; d > 0 && s.conn != nil && s.conn.Conn() != nil {
		// go-smtp does not refresh the read deadline while streaming DATA,
		// so this bounds the whole transfer (clamped to the session cap by
		// LimitListener). The next command line resets it.
		_ = s.conn.Conn().SetReadDeadline(time.Now().Add(d))
	}
	if s.broken || s.up == nil {
		// The upstream went away mid-transaction: go-smtp discards the
		// body and the sender retries later.
		return errUpstreamUnavailable
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		// Size limit exceeded or connection dropped. The upstream
		// transaction must be aborted.
		s.abortUpstream()
		return err
	}
	raw = canonicalLines(raw)
	env := Envelope{MailFrom: s.from, RcptTo: append([]string(nil), s.rcpt...), RemoteAddr: s.remote}
	if s.conn != nil {
		env.Helo = s.conn.Hostname()
		_, env.TLS = s.conn.TLSConnectionState()
	}

	release, err := s.b.acquireData(clientKeyString(s.remote), s.from)
	if err != nil {
		s.b.log.Warn("data processing limit reached", "remote", s.remote, "from", s.from)
		s.abortUpstream()
		s.resetState()
		return err
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s.connMu.Lock()
	s.cancel = cancel
	s.connMu.Unlock()
	if s.loggedOut.Load() {
		cancel()
	}
	out, err := s.b.proc.Process(ctx, env, raw)
	if errors.Is(err, ErrHeld) {
		s.b.log.Info("message held, not relayed", "from", s.from, "rcpt", s.rcpt)
		s.abortUpstream()
		s.resetState()
		return nil
	}
	if err != nil {
		s.abortUpstream()
		return err
	}

	w, err := s.openUpstreamData()
	if err != nil {
		if errors.Is(err, errRcptReplay) {
			s.abortUpstream()
			return errTempFailRebuild
		}
		return s.upstreamErr(err)
	}
	// The message was normalised before it was processed (canonicalLines), so
	// this only covers a bare CR/LF the processor itself might have written:
	// the DATA writer must dot-stuff every line, so that no "\r.\r\n" reaches
	// the next hop unstuffed (SMTP smuggling).
	body := smtpclient.NormalizeCRLF(out)
	// go-smtp sets no deadline while the body is written (it clears its
	// command deadline after the 354): bound the write, the terminating "."
	// included, so an upstream that stops reading cannot hold the session
	// and its processing slot forever. Reading the final reply sets its own
	// deadline.
	s.connMu.Lock()
	if s.upConn != nil {
		_ = s.upConn.SetDeadline(time.Now().Add(smtpclient.BodyDeadline(len(body))))
	}
	s.connMu.Unlock()
	if _, err := w.Write(body); err != nil {
		w.Close()
		return s.upstreamErr(err)
	}
	if err := w.Close(); err != nil {
		return s.upstreamErr(err)
	}
	if s.b.opts.Name == "inbound" {
		metrics.InboundMessages.WithLabelValues("relayed").Inc()
	}
	s.b.log.Info("relayed", "from", s.from, "rcpt", s.rcpt, "in_bytes", len(raw), "out_bytes", len(out))
	s.resetState()
	return nil
}

// canonicalLines returns a received message with the line endings it is
// relayed with: every bare CR or LF becomes CRLF and the last line ends with
// one (the DATA writer adds it to a BDAT message without it). It is applied
// once, as soon as the message is read, so authentication, MIME parsing, DLP
// and a held copy all see exactly the bytes the next hop gets: a header field
// or a MIME delimiter behind a bare CR or LF is a line of its own to the
// checks too. Mail that is CRLF already is returned as it is.
func canonicalLines(raw []byte) []byte {
	raw = smtpclient.NormalizeCRLF(raw)
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		raw = append(raw, '\r', '\n')
	}
	return raw
}

// openUpstreamData issues DATA upstream for the current transaction. The
// upstream connection was opened at MAIL and sat idle while the client sent
// the message and it was processed, so the upstream may have dropped it (idle
// timeout). If the connection turns out dead before DATA was accepted (NOOP,
// the transaction rebuild or DATA itself fails with a transport error or 421),
// it is re-dialled once and MAIL plus the accepted recipients are replayed.
// Nothing is replayed once the body could have been sent: the caller only
// writes it after DATA got its 354.
func (s *session) openUpstreamData() (io.WriteCloser, error) {
	w, err := s.tryUpstreamData()
	if err == nil || !connGone(err) {
		return w, err
	}
	s.b.log.Info("upstream connection lost before DATA, redialling", "err", err)
	s.up.Close()
	s.dropUpstream()
	if derr := s.connectUpstream(); derr != nil {
		return nil, derr
	}
	if err := s.replayTx(false); err != nil {
		return nil, err
	}
	return s.up.Data()
}

func (s *session) tryUpstreamData() (io.WriteCloser, error) {
	if err := s.up.Noop(); err != nil {
		return nil, err
	}
	if s.upExtra {
		if err := s.replayTx(true); err != nil {
			return nil, err
		}
	}
	return s.up.Data()
}

// errRcptReplay reports that the upstream refused a recipient it had
// accepted earlier in the transaction while it was being rebuilt.
var errRcptReplay = errors.New("upstream refused a recipient on transaction rebuild")

// replayTx (re)creates the upstream transaction with only the recipients the
// client was granted: RSET first when reset is set (dropping the refused,
// greylisted recipients), then MAIL and RCPT.
func (s *session) replayTx(reset bool) error {
	if reset {
		if err := s.up.Reset(); err != nil {
			return err
		}
	}
	if err := s.up.Mail(s.from, s.upOpts); err != nil {
		return err
	}
	for _, r := range s.rcpt {
		if err := s.up.Rcpt(r, nil); err != nil {
			if connGone(err) {
				return err
			}
			s.b.log.Warn("upstream refused recipient on transaction rebuild", "rcpt", r, "err", err)
			return errRcptReplay
		}
	}
	s.upExtra = false
	return nil
}

// connGone reports whether err means the upstream connection is unusable: a
// transport error (no SMTP reply) or 421 (the server is closing it).
func connGone(err error) bool {
	var se *smtp.SMTPError
	return !errors.As(err, &se) || se.Code == 421
}

var errTempFailRebuild = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 4, 0},
	Message: "Temporary failure relaying the message, please retry"}

// upstreamErr forwards upstream SMTP replies verbatim and maps transport
// errors (and 421) to a temporary failure. On transport errors the connection is
// dropped so the next transaction redials.
func (s *session) upstreamErr(err error) error {
	var se *smtp.SMTPError
	if errors.As(err, &se) && se.Code != 421 {
		return se
	}
	// A 421 means the upstream is closing the connection: forwarding it
	// would tell the client that the gateway is closing.
	s.b.log.Warn("upstream error", "err", err)
	s.closeUpstream()
	return errUpstreamUnavailable
}

func (s *session) abortUpstream() {
	if s.up == nil {
		return
	}
	if err := s.up.Reset(); err != nil {
		s.closeUpstream()
	}
}

func (s *session) resetState() {
	s.inTx = false
	s.from = ""
	s.upOpts = nil
	s.rcpt = nil
	s.upExtra = false
	s.broken = false
}

func (s *session) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inTx || len(s.rcpt) > 0 {
		s.abortUpstream()
	}
	s.resetState()
}

// closeUpstream drops the upstream connection. An open transaction went with
// it: it is marked broken (see session.broken) rather than cleared, so the
// client's later RCPT and DATA get a temporary failure, not 503. RSET, a
// failed or completed DATA, or the next MAIL (which re-dials) clears it.
func (s *session) closeUpstream() {
	if s.up != nil {
		s.up.Close()
		s.dropUpstream()
	}
	if s.inTx {
		s.broken = true
	}
}

// Logout ends the session. If a Data call is still running (a BDAT sequence
// cut short by QUIT, a dropped connection or STARTTLS, or Server.Close from
// another goroutine), it does not wait for it: it ends the processing of the
// message, whose sender will not see the reply, and closes the upstream
// connection, which makes Data's upstream I/O fail promptly; Data drops the
// connection itself.
func (s *session) Logout() error {
	s.loggedOut.Store(true)
	if !s.mu.TryLock() {
		s.connMu.Lock()
		if s.cancel != nil {
			s.cancel()
		}
		if s.upConn != nil {
			s.upConn.Close()
		}
		s.connMu.Unlock()
		return nil
	}
	defer s.mu.Unlock()
	if s.up != nil {
		s.up.Quit()
		s.dropUpstream()
	}
	return nil
}

func newQueueID() string {
	var b [8]byte
	rand.Read(b[:])
	return strings.ToUpper(hex.EncodeToString(b[:]))
}
