// Package outbound applies the DLP policy to mail leaving the organisation:
// it scans each message, records an audit event and then allows, notifies,
// holds (for administrator review) or blocks it.
package outbound

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	netmail "net/mail"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-smtp"
	"github.com/google/uuid"

	"github.com/yiyuhki/p2/internal/config"
	"github.com/yiyuhki/p2/internal/dlp"
	"github.com/yiyuhki/p2/internal/gateway"
	"github.com/yiyuhki/p2/internal/metrics"
	"github.com/yiyuhki/p2/internal/mimeproc"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/notify"
	"github.com/yiyuhki/p2/internal/smtpclient"
	"github.com/yiyuhki/p2/internal/storage"
	"github.com/yiyuhki/p2/internal/store"
	"github.com/yiyuhki/p2/internal/token"
	"github.com/yiyuhki/p2/internal/webhook"
)

type Options struct {
	Actions                config.DLPActions
	NotifySender           bool
	Admins                 []string
	NotifyFrom             string
	HoldTTL                time.Duration
	PublicBaseURL          string   // for review links
	OwnDomains             []string // only senders in these domains get notices
	ExemptSenders          []string
	ExemptRecipientDomains []string
	ScanInternal           bool
	// DryRun records decisions and emits metrics but relays mail regardless
	// (no holds, blocks, or notices) so a policy can be tuned safely.
	DryRun bool
	// Webhook, when set, receives a JSON event for every non-allow decision.
	Webhook  *webhook.Notifier
	NextHop  smtpclient.Options // relay target when a hold is released
	Location *time.Location
	// ScanTimeout caps one message's DLP scan. 0 = only the session
	// deadline (less scanDeadlineMargin) applies.
	ScanTimeout time.Duration
}

const (
	// scanDeadlineMargin is kept free of the session deadline after the
	// scan (at most a quarter of the remaining time), so a decision reached
	// on a scan that ran out of time can still be applied.
	scanDeadlineMargin = 15 * time.Second
	// postScanTimeout bounds applying the decision (storing a hold, the
	// audit record). It runs on a context detached from the session's: an
	// escalated hold must not fail because the scan used up the deadline,
	// or the client's retry would hit the same wall (451 loop).
	postScanTimeout = 30 * time.Second
)

// scanContext returns the context for the DLP scan: it ends before ctx
// (see scanDeadlineMargin) and after at most ScanTimeout.
func (s *Service) scanContext(ctx context.Context) (context.Context, context.CancelFunc) {
	budget, limited := s.opts.ScanTimeout, s.opts.ScanTimeout > 0
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if b := max(rem-min(scanDeadlineMargin, rem/4), 0); !limited || b < budget {
			budget, limited = b, true
		}
	}
	if !limited {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, budget)
}

// Relayer delivers a released message (smtpclient.SendPartialContext in
// production) and must give up when ctx is done. failed lists recipients the
// next hop permanently refused while the others were delivered (err == nil).
type Relayer func(ctx context.Context, from string, to []string, msg []byte) (failed []smtpclient.RcptFailure, err error)

type Service struct {
	scanner  *dlp.Scanner
	store    store.Store
	storage  storage.Storage
	notifier notify.Sender
	relay    Relayer
	opts     Options
	dyn      atomic.Pointer[dynPolicy]
	log      *slog.Logger
	pending  notify.Pending                   // notices being sent
	clock    atomic.Pointer[func() time.Time] // swapped by tests while notices run
}

// WaitNotices waits for the notices being sent; false when ctx ends first.
func (s *Service) WaitNotices(ctx context.Context) bool { return s.pending.Wait(ctx) }

// now is the service clock (time.Now unless a test replaced it).
func (s *Service) now() time.Time {
	if f := s.clock.Load(); f != nil {
		return (*f)()
	}
	return time.Now()
}

// setClock replaces the service clock; safe while background notices run.
func (s *Service) setClock(f func() time.Time) { s.clock.Store(&f) }

// dynPolicy is the subset of options that can be hot-reloaded (SIGHUP) without
// restarting listeners. It is swapped atomically and read as an immutable
// snapshot per message.
type dynPolicy struct {
	Actions                config.DLPActions
	ExemptSenders          []string
	ExemptRecipientDomains []string
	DryRun                 bool
	ScanInternal           bool
}

func New(sc *dlp.Scanner, st store.Store, obj storage.Storage, n notify.Sender, opts Options, log *slog.Logger) *Service {
	if opts.Location == nil {
		opts.Location = time.Local
	}
	s := &Service{scanner: sc, store: st, storage: obj, notifier: n, opts: opts,
		log: log.With("component", "dlp")}
	s.dyn.Store(policyFrom(opts))
	s.relay = func(ctx context.Context, from string, to []string, msg []byte) ([]smtpclient.RcptFailure, error) {
		return smtpclient.SendPartialContext(ctx, opts.NextHop, from, to, msg)
	}
	return s
}

func policyFrom(o Options) *dynPolicy {
	return &dynPolicy{Actions: o.Actions, ExemptSenders: o.ExemptSenders,
		ExemptRecipientDomains: o.ExemptRecipientDomains, DryRun: o.DryRun, ScanInternal: o.ScanInternal}
}

// ReloadPolicy hot-swaps the tunable DLP policy (actions, exempt lists,
// dry-run, scan-internal) from a freshly loaded Options. Safe for concurrent
// use with in-flight messages.
func (s *Service) ReloadPolicy(o Options) { s.dyn.Store(policyFrom(o)) }

// Policy returns the current effective tunable policy (for the admin view).
func (s *Service) Policy() (actions config.DLPActions, exemptSenders, exemptRecipientDomains []string, dryRun, scanInternal bool) {
	p := s.dyn.Load()
	return p.Actions, p.ExemptSenders, p.ExemptRecipientDomains, p.DryRun, p.ScanInternal
}

var actionRank = map[string]int{config.ActionAllow: 0, config.ActionNotify: 1, config.ActionHold: 2, config.ActionBlock: 3}

func stricter(a, b string) string {
	if actionRank[b] > actionRank[a] {
		return b
	}
	return a
}

// Decide maps a report to the configured action.
func (s *Service) Decide(rep *dlp.Report) string {
	return decide(s.dyn.Load().Actions, rep)
}

func decide(actions config.DLPActions, rep *dlp.Report) string {
	act := config.ActionAllow
	for _, f := range rep.Findings {
		switch f.Sev() {
		case dlp.SeverityHigh:
			act = stricter(act, actions.High)
		case dlp.SeverityMedium:
			act = stricter(act, actions.Medium)
		case dlp.SeverityLow:
			act = stricter(act, actions.Low)
		}
	}
	if len(rep.Uninspectable) > 0 {
		act = stricter(act, actions.Uninspectable)
	}
	if rep.Escalated {
		// Part of the message could not be scanned under every
		// interpretation: never milder than a high-severity finding.
		act = stricter(act, stricter(actions.High, actions.Uninspectable))
	}
	if rep.HasEncrypted() {
		enc := actions.Encrypted
		if enc == "" {
			enc = actions.Uninspectable
		}
		act = stricter(act, enc)
	}
	return act
}

func addrIn(addr string, list []string) bool {
	addr = strings.ToLower(addr)
	for _, a := range list {
		if strings.ToLower(a) == addr {
			return true
		}
	}
	return false
}

// headerFromMatches reports whether the message has at least one From address
// and every From address (across all From fields) equals the envelope sender.
// An exempt envelope sender alone is not enough: MAIL FROM is set by whoever
// talks SMTP, so a user could otherwise send under an exempt bot's envelope
// with their own From header and bypass DLP. A header block over mimeproc's
// limits never matches (and is not parsed).
func headerFromMatches(raw []byte, mailFrom string) bool {
	if _, ok := mimeproc.ScanHeader(raw); !ok {
		return false
	}
	h, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return false
	}
	for f := h.Fields(); f.Next(); {
		// Some mail software drops a NUL: a field it hides may be a From.
		if b, err := f.Raw(); err != nil || bytes.IndexByte(b, 0) >= 0 {
			return false
		}
	}
	n := 0
	for _, v := range h.Values("From") {
		addrs, err := (&netmail.AddressParser{WordDecoder: &mime.WordDecoder{
			CharsetReader: func(_ string, r io.Reader) (io.Reader, error) { return r, nil },
		}}).ParseList(v)
		if err != nil {
			return false
		}
		for _, a := range addrs {
			if !strings.EqualFold(a.Address, mailFrom) {
				return false
			}
			n++
		}
	}
	return n > 0
}

func domainOf(addr string) string {
	return strings.ToLower(addr[strings.LastIndexByte(addr, '@')+1:])
}

func domainMatch(addr string, domains []string) bool {
	d := domainOf(addr)
	for _, x := range domains {
		x = strings.ToLower(x)
		if d == x || (strings.HasPrefix(x, ".") && strings.HasSuffix(d, x)) {
			return true
		}
	}
	return false
}

var errBlocked = func(rep *dlp.Report) error {
	seen := map[string]bool{}
	var ids []string
	for _, f := range rep.Findings {
		if !seen[f.Detector] {
			seen[f.Detector] = true
			ids = append(ids, f.Detector)
		}
	}
	if len(rep.Uninspectable) > 0 {
		ids = append(ids, "uninspectable")
	}
	if rep.Escalated {
		ids = append(ids, "incomplete")
	}
	if rep.HasEncrypted() {
		ids = append(ids, "encrypted")
	}
	return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1},
		Message: "Message blocked by data loss prevention policy (" + strings.Join(ids, ", ") + ")"}
}

var errTemp = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0},
	Message: "Temporary failure in content inspection, please retry"}

// Process implements gateway.MessageProcessor for the outbound listener.
func (s *Service) Process(ctx context.Context, env gateway.Envelope, raw []byte) ([]byte, error) {
	pol := s.dyn.Load()
	if addrIn(env.MailFrom, pol.ExemptSenders) && headerFromMatches(raw, env.MailFrom) {
		return raw, nil
	}
	if !pol.ScanInternal && len(env.RcptTo) > 0 {
		internal := true
		for _, r := range env.RcptTo {
			internal = internal && domainMatch(r, s.opts.OwnDomains)
		}
		if internal {
			return raw, nil
		}
	}
	scanStart := s.now()
	sctx, scancel := s.scanContext(ctx)
	rep := s.scanner.ScanMessage(sctx, raw)
	scancel()
	metrics.DLPScanSeconds.Observe(s.now().Sub(scanStart).Seconds())
	if len(rep.Findings) == 0 && len(rep.Uninspectable) == 0 && !rep.HasEncrypted() && !rep.Escalated {
		metrics.OutboundMessages.WithLabelValues("allow").Inc()
		return raw, nil
	}
	for _, f := range rep.Findings {
		if f.Detector == "pii_combination" {
			continue // derived escalation, not newly matched values
		}
		metrics.DLPFindings.WithLabelValues(f.Sev().String()).Add(float64(f.Count))
	}
	action := decide(pol.Actions, rep) // one policy for the whole message
	exempt := len(pol.ExemptRecipientDomains) > 0
	for _, r := range env.RcptTo {
		exempt = exempt && domainMatch(r, pol.ExemptRecipientDomains)
	}
	// Dry-run records the decision and relays anyway, so a policy can be tuned
	// before it blocks or holds real mail.
	dryRun := pol.DryRun && !exempt && action != config.ActionAllow
	switch {
	case exempt:
		action = config.ActionAllow
		metrics.OutboundMessages.WithLabelValues("exempt").Inc()
	case dryRun:
		metrics.OutboundMessages.WithLabelValues("dryrun").Inc()
	default:
		metrics.OutboundMessages.WithLabelValues(action).Inc()
	}

	subject := subjectOf(raw)
	findings, _ := json.Marshal(rep)
	ev := &model.DLPEvent{ID: uuid.NewString(), MailFrom: env.MailFrom, RcptTo: env.RcptTo, Subject: subject,
		Action: action, Severity: rep.MaxSeverity().String(), Findings: findings, At: s.now().UTC()}
	log := s.log.With("from", env.MailFrom, "rcpt", env.RcptTo, "action", action, "findings", rep.Summary())

	// Apply the decision on a fresh context (see postScanTimeout).
	actx, acancel := context.WithTimeout(context.WithoutCancel(ctx), postScanTimeout)
	defer acancel()
	var hold *model.Hold
	var reviewURL string
	if action == config.ActionHold && !dryRun {
		var err error
		hold, reviewURL, err = s.createHold(actx, env, subject, raw, findings)
		if err != nil {
			log.Error("create hold failed", "err", err)
			return nil, errTemp
		}
		ev.HoldID = hold.ID
	}
	if err := s.store.RecordDLPEvent(actx, ev); err != nil {
		// Audit only; the decision itself does not depend on it.
		log.Error("record dlp event", "err", err)
	}
	log.Info("outbound message inspected", "severity", ev.Severity, "exempt_recipients", exempt, "dry_run", dryRun)

	if action != config.ActionAllow {
		s.opts.Webhook.Send(webhook.Event{
			Type: "dlp_outbound", At: ev.At, Action: action, Severity: ev.Severity,
			MailFrom: env.MailFrom, RcptTo: env.RcptTo, Subject: subject, HoldID: ev.HoldID,
			Summary: rep.Summary(), DryRun: dryRun,
		})
	}

	if dryRun {
		// Would have acted, but dry-run relays regardless (no notices, no hold).
		log.Warn("dlp dry-run: decision not enforced", "would", action)
		return raw, nil
	}

	if action != config.ActionAllow {
		n := notice{env: env, subject: subject, rep: rep, action: action, reviewURL: reviewURL}
		if hold != nil {
			n.holdExpires = hold.ExpiresAt
		}
		s.pending.Go(func() { s.sendNotices(context.WithoutCancel(ctx), n) })
	}
	switch action {
	case config.ActionHold:
		return nil, gateway.ErrHeld
	case config.ActionBlock:
		return nil, errBlocked(rep)
	}
	return raw, nil
}

func subjectOf(raw []byte) string {
	if root, err := mimeproc.Parse(raw); err == nil {
		return mimeproc.DecodeHeader(root.Header.Get("Subject"))
	}
	return ""
}

func (s *Service) createHold(ctx context.Context, env gateway.Envelope, subject string, raw, findings []byte) (*model.Hold, string, error) {
	now := s.now().UTC()
	tok := token.New()
	h := &model.Hold{
		ID: uuid.NewString(), TokenHash: token.Hash(tok), MailFrom: env.MailFrom, RcptTo: env.RcptTo,
		Subject: subject, Size: int64(len(raw)), Findings: findings, Status: model.HoldHeld,
		CreatedAt: now, ExpiresAt: now.Add(s.opts.HoldTTL),
	}
	h.StorageKey = fmt.Sprintf("holds/%s/%s.eml", now.Format("2006/01/02"), h.ID)
	if err := s.storage.Put(ctx, h.StorageKey, bytes.NewReader(raw), h.Size); err != nil {
		return nil, "", err
	}
	if err := s.store.CreateHold(ctx, h); err != nil {
		if errors.Is(err, store.ErrUnknown) {
			// The hold may be in the database: it must not lose its message.
			s.log.Error("hold may not have been recorded; stored copy kept", "hold", h.ID, "err", err)
		} else {
			s.storage.Delete(context.WithoutCancel(ctx), h.StorageKey)
		}
		return nil, "", err
	}
	metrics.Holds.WithLabelValues("created").Inc()
	return h, s.opts.PublicBaseURL + "/dlp/" + tok, nil
}

// RelayUnknown is the reason recorded on a RELEASED hold whose relay may or
// may not have been accepted by the next hop.
const RelayUnknown = "relay result unknown"

// ErrNotHeld is returned when a hold was already decided (wraps store.ErrConflict).
var ErrNotHeld = fmt.Errorf("hold is no longer pending: %w", store.ErrConflict)

// The work after a release was claimed runs detached from the caller's
// context (a client that disconnects mid-request must not leave the hold
// RELEASED but unsent), in three separately bounded steps, so a slow relay
// cannot use up the time needed to record its outcome.
const (
	// releasePrepTimeout bounds loading the stored copy and marking the
	// hold "relaying".
	releasePrepTimeout = 2 * time.Minute
	// recordTimeout bounds recording the relay outcome, on a fresh context.
	recordTimeout = 30 * time.Second
	// staleReleaseAfter is how long a release may stay marked in flight
	// before the janitor treats it as abandoned (the process died). It
	// exceeds the longest a live release can take (prep + relay + record),
	// so the janitor never flags or reopens one still in progress.
	staleReleaseAfter = 15 * time.Minute
)

// relayTimeout bounds the relay itself; the connection is closed when it
// expires. It is well above the next-hop client's own timeouts for a normal
// delivery (connect, commands, the final reply to DATA). A variable for tests.
var relayTimeout = 8 * time.Minute

// Release relays a held message to the next hop.
func (s *Service) Release(ctx context.Context, id, by string) error {
	h, err := s.store.GetHold(ctx, id)
	if err != nil {
		return err
	}
	if h.Status != model.HoldHeld {
		return ErrNotHeld
	}
	if !s.now().Before(h.ExpiresAt) {
		// Past its review deadline: the janitor would expire it (fail closed);
		// do so now rather than send a message whose approval window closed.
		if err := s.finish(ctx, id, model.HoldExpired, "system", "검토 기한 만료"); err != nil && !errors.Is(err, ErrNotHeld) {
			s.log.Error("expire hold", "hold", id, "err", err)
		}
		return ErrNotHeld
	}
	// Claim first so that concurrent approvals cannot send twice. The
	// claim is marked "relay pending" until the outcome is recorded, so an
	// attempt abandoned by a crash is found and reopened by the janitor.
	if err := s.store.DecideHold(ctx, id, model.HoldReleased, by, model.HoldRelayPending, s.now().UTC()); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return ErrNotHeld
		}
		return err
	}
	detached := context.WithoutCancel(ctx)
	pctx, cancel := context.WithTimeout(detached, releasePrepTimeout)
	raw, err := s.load(pctx, h)
	if err == nil {
		// From here on the next hop may accept the message: a crash must
		// not lead to a reopen (and a second delivery).
		err = s.store.SetHoldReason(pctx, id, model.HoldRelaying)
	}
	cancel()
	var failed []smtpclient.RcptFailure
	if err == nil {
		rctx, cancel := context.WithTimeout(detached, relayTimeout)
		failed, err = s.relay(rctx, h.MailFrom, h.RcptTo, raw)
		cancel()
	}
	// The outcome is recorded on a fresh context: the steps above may have
	// used up their own deadlines.
	ctx, cancel = context.WithTimeout(detached, recordTimeout)
	defer cancel()
	if err != nil && smtpclient.IsResultUnknown(err) {
		// The next hop may already have accepted the message: never reopen
		// (a second release would deliver it twice). Keep it RELEASED, flag
		// it and keep the stored copy for manual follow-up.
		s.log.Error("relay result unknown for released hold", "hold", id, "err", err)
		if rerr := s.store.SetHoldReason(ctx, id, RelayUnknown); rerr != nil {
			s.log.Error("flag hold relay result unknown", "hold", id, "err", rerr)
		}
		metrics.Holds.WithLabelValues("relay_unknown").Inc()
		return fmt.Errorf("relay held message: %s: %w", RelayUnknown, err)
	}
	if err != nil {
		if rerr := s.store.ReopenHold(ctx, id); rerr != nil {
			s.log.Error("reopen hold after failed release", "hold", id, "err", rerr)
		}
		return fmt.Errorf("relay held message: %w", err)
	}
	reason := ""
	if len(failed) > 0 {
		// Delivered to the accepted recipients; the permanently refused ones
		// would fail on every retry, so the hold is finished as released with
		// failures (recorded on the hold and told to the sender) instead of
		// being reopened forever.
		reason = deliveryFailures(failed)
		metrics.Holds.WithLabelValues("released_partial").Inc()
		s.log.Warn("hold released with recipient failures", "hold", id, "by", by, "failed", len(failed))
	} else {
		metrics.Holds.WithLabelValues("released").Inc()
		s.log.Info("hold released", "hold", id, "by", by)
	}
	if rerr := s.store.SetHoldReason(ctx, id, reason); rerr != nil {
		// Still marked "relaying": the janitor will flag it as result
		// unknown, so keep the stored copy for that follow-up.
		s.log.Error("record hold relay outcome", "hold", id, "err", rerr)
	} else {
		s.storage.Delete(ctx, h.StorageKey) // keep only masked findings after delivery
	}
	s.pending.Go(func() { s.sendDecisionNotice(context.WithoutCancel(ctx), h, model.HoldReleased, by, reason) })
	return nil
}

// ReleasedWithFailures prefixes the reason of a RELEASED hold some of whose
// recipients were permanently refused by the next hop.
const ReleasedWithFailures = "released with failures"

func deliveryFailures(failed []smtpclient.RcptFailure) string {
	var b strings.Builder
	b.WriteString(ReleasedWithFailures + ": ")
	for i, f := range failed {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(f.Rcpt + " (" + f.Err + ")")
	}
	r := b.String()
	if len(r) > 1000 {
		r = r[:1000]
		for len(r) > 0 && !utf8.ValidString(r) {
			r = r[:len(r)-1]
		}
	}
	return r
}

// Reject discards a held message.
func (s *Service) Reject(ctx context.Context, id, by, reason string) error {
	return s.finish(ctx, id, model.HoldRejected, by, reason)
}

func (s *Service) finish(ctx context.Context, id string, st model.HoldStatus, by, reason string) error {
	h, err := s.store.GetHold(ctx, id)
	if err != nil {
		return err
	}
	if err := s.store.DecideHold(ctx, id, st, by, reason, s.now().UTC()); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return ErrNotHeld
		}
		return err
	}
	s.storage.Delete(ctx, h.StorageKey)
	metrics.Holds.WithLabelValues(strings.ToLower(string(st))).Inc()
	s.log.Info("hold closed", "hold", id, "status", st, "by", by)
	s.pending.Go(func() { s.sendDecisionNotice(context.WithoutCancel(ctx), h, st, by, reason) })
	return nil
}

func (s *Service) load(ctx context.Context, h *model.Hold) ([]byte, error) {
	r, err := s.storage.Get(ctx, h.StorageKey)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var b bytes.Buffer
	_, err = b.ReadFrom(r)
	return b.Bytes(), err
}

// Janitor expires undecided holds (not sent: fail closed).
func (s *Service) Janitor(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		s.SweepOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Service) SweepOnce(ctx context.Context) {
	s.recoverStaleReleases(ctx)
	hs, err := s.store.ListExpiredHolds(ctx, s.now().UTC(), 200)
	if err != nil {
		s.log.Error("list expired holds", "err", err)
		return
	}
	for _, h := range hs {
		if err := s.finish(ctx, h.ID, model.HoldExpired, "system", "검토 기한 만료"); err != nil && !errors.Is(err, ErrNotHeld) {
			s.log.Error("expire hold", "hold", h.ID, "err", err)
		}
	}
}

// recoverStaleReleases finds releases abandoned mid-flight (the process died
// between claiming a hold and recording the relay outcome): one not yet
// handed to the next hop is reopened for another approval; one that may have
// reached it is flagged RelayUnknown (stored copy kept) for manual follow-up.
func (s *Service) recoverStaleReleases(ctx context.Context) {
	reopened, flagged, err := s.store.RecoverStaleReleases(ctx, s.now().UTC().Add(-staleReleaseAfter), RelayUnknown)
	if err != nil {
		s.log.Error("recover stale releases", "err", err)
		return
	}
	for _, id := range reopened {
		metrics.Holds.WithLabelValues("release_reopened").Inc()
		s.log.Warn("abandoned release reopened", "hold", id)
	}
	for _, id := range flagged {
		metrics.Holds.WithLabelValues("relay_unknown").Inc()
		s.log.Error("abandoned release flagged: relay result unknown", "hold", id)
	}
}
