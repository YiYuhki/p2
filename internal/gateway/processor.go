package gateway

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-smtp"

	"github.com/yiyuhki/p2/internal/arc"
	"github.com/yiyuhki/p2/internal/dkimutil"
	"github.com/yiyuhki/p2/internal/dmarc"
	"github.com/yiyuhki/p2/internal/metrics"
	"github.com/yiyuhki/p2/internal/mimeproc"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/service"
	"github.com/yiyuhki/p2/internal/spfutil"
)

// Quarantiner is implemented by service.Service.
type Quarantiner interface {
	Quarantine(ctx context.Context, msg *model.Message, extracted []*mimeproc.Extracted) ([]service.Link, error)
}

type ProcessorOptions struct {
	Hostname    string
	GatewayID   string
	Rewrite     mimeproc.Options
	LinkTTL     time.Duration
	Location    *time.Location
	VerifyDKIM  bool
	VerifySPF   bool
	VerifyDMARC bool
	// EnforceDMARC rejects (550) a message that DMARC-fails under a published
	// p=reject policy. Off by default (evaluate-only; record in A-R).
	EnforceDMARC  bool
	StripOrigDKIM bool
	// Signer re-signs inbound mail with the gateway's domain key, but only
	// mail the gateway rewrote (which breaks the original DKIM) and whose
	// header From passed the gateway's own DMARC evaluation. nil disables.
	Signer *dkimutil.Signer
	// ArcSealer, if set, seals the rewritten message with an ARC set so a
	// downstream ARC-aware receiver can see the authentication the gateway
	// observed despite the rewrite. nil disables it.
	ArcSealer *arc.Sealer
	// LookupTXT overrides DNS for DKIM verification (tests).
	LookupTXT func(string) ([]string, error)
	// SPF is the SPF checker; nil disables SPF even when VerifySPF is set.
	SPF *spfutil.Checker
	// DMARC is the DMARC evaluator; nil disables DMARC even when VerifyDMARC is
	// set. DMARC needs SPF and/or DKIM to be enabled to have inputs to align.
	DMARC *dmarc.Evaluator
}

// Processor turns an inbound message into the message relayed upstream.
type Processor struct {
	q    Quarantiner
	opts ProcessorOptions
	log  *slog.Logger
	now  func() time.Time
}

func NewProcessor(q Quarantiner, opts ProcessorOptions, log *slog.Logger) *Processor {
	if opts.Location == nil {
		opts.Location = time.Local
	}
	return &Processor{q: q, opts: opts, log: log, now: time.Now}
}

// Envelope is the SMTP transaction metadata.
type Envelope struct {
	MailFrom   string
	RcptTo     []string
	RemoteAddr string
	Helo       string
	TLS        bool
}

var (
	errTempFail = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0},
		Message: "Temporary failure while securing attachments, please retry"}
	errEncrypted = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1},
		Message: "Encrypted messages are not accepted by policy"}
	errDMARC = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1},
		Message: "Message rejected by DMARC policy (p=reject)"}
	errMalformed = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 6, 0},
		Message: "Malformed message"}
)

// Process returns the rewritten message or an *smtp.SMTPError.
func (p *Processor) Process(ctx context.Context, env Envelope, raw []byte) ([]byte, error) {
	queueID := newQueueID()
	log := p.log.With("queue_id", queueID, "from", env.MailFrom, "rcpt", env.RcptTo)

	// Some mail software drops a NUL in a header ("From\x00:" is a From field
	// to Dovecot), so none of the checks below could be relied on. (One in the
	// header of a MIME part gets that part quarantined.)
	if nulInHeader(raw) {
		log.Info("rejected: NUL in the message header")
		return nil, errMalformed
	}

	// Authenticate (SPF/DKIM/DMARC) concurrently with parsing: all only read
	// raw, and the DNS lookups overlap with the CPU-bound MIME parse instead of
	// adding to it. The buffered channel means the goroutine never leaks even on
	// the early-return paths that do not consume the result.
	authCh := make(chan authResult, 1)
	go func() { authCh <- p.authenticate(ctx, env, raw) }()

	root, err := mimeproc.Parse(raw)
	auth := <-authCh
	// DMARC enforcement rejects before any quarantine or relay.
	if auth.dmarcRejects {
		log.Info("rejected by DMARC policy")
		return nil, errDMARC
	}
	if err != nil {
		// Fail closed: anything we cannot parse is quarantined as a whole.
		log.Warn("unparsable MIME structure, quarantining entire message", "err", err)
		return p.quarantineWhole(ctx, log, env, queueID, raw, auth)
	}

	stripGatewayHeaders(&root.Header)

	res, err := mimeproc.ExtractContext(ctx, root, p.opts.Rewrite)
	if errors.Is(err, mimeproc.ErrEncrypted) {
		log.Info("rejected encrypted message by policy")
		return nil, errEncrypted
	}
	if errors.Is(err, mimeproc.ErrConflictingHeaders) {
		// Clients disagree on which duplicate Content-* field wins: what we
		// would inspect may not be what the recipient sees.
		log.Warn("conflicting duplicate Content-* headers, quarantining entire message")
		return p.quarantineWhole(ctx, log, env, queueID, raw, auth)
	}
	if err != nil {
		log.Error("extract failed", "err", err)
		return nil, errTempFail
	}
	if res.Skipped != "" {
		log.Info("message passed through without inspection", "reason", res.Skipped)
		root.Header.Add("X-SecMail-Notice", "not-inspected; reason="+res.Skipped)
	}
	if res.Defanged > 0 {
		// uuencode/yEnc/BinHex begin lines in the text were indented so
		// clients no longer open them as attachments; decoded copies are
		// among the quarantined attachments.
		log.Info("defanged embedded-file begin lines", "lines", res.Defanged)
	}
	notice := ""
	if res.SignatureRemoved {
		notice = "첨부파일 분리로 인해 원본 메일의 전자서명(S/MIME/PGP)이 제거되었습니다."
		root.Header.Add("X-SecMail-Notice", "signature-removed")
	}
	modified := len(res.Attachments) > 0 || res.SignatureRemoved || res.Defanged > 0
	if !modified && !root.BodyUnmodified() {
		// A line some parsers take for a delimiter: the multipart got a new
		// boundary, which breaks the original DKIM signature.
		log.Warn("ambiguous MIME delimiter lines, boundary regenerated")
		modified = true
	}
	return p.finish(ctx, log, env, queueID, root, res.Attachments, notice, auth, modified)
}

// nulInHeader reports a NUL in the header block of a message (up to the
// first empty line). raw has CRLF line endings only.
func nulInHeader(raw []byte) bool {
	i := bytes.IndexByte(raw, 0)
	if i < 0 || bytes.HasPrefix(raw, []byte("\r\n")) {
		return false
	}
	return !bytes.Contains(raw[:i], []byte("\r\n\r\n"))
}

// Banner notices for whole-message quarantine.
const (
	noticeUnparsable = "원본 메일의 구조를 해석할 수 없어 메일 전체를 첨부파일로 보관했습니다."
)

// quarantineWhole stores the original message as one attachment and relays
// a banner-only message in its place.
func (p *Processor) quarantineWhole(ctx context.Context, log *slog.Logger, env Envelope, queueID string, raw []byte, auth authResult) ([]byte, error) {
	return p.quarantineWholeWith(ctx, log, env, queueID, raw, auth, noticeUnparsable)
}

// quarantineWholeWith is quarantineWhole with the banner notice given.
func (p *Processor) quarantineWholeWith(ctx context.Context, log *slog.Logger, env Envelope, queueID string, raw []byte, auth authResult, notice string) ([]byte, error) {
	root, err := p.wholeMessageFallback(raw)
	if err != nil {
		return nil, errMalformed
	}
	return p.finish(ctx, log, env, queueID, root, []*mimeproc.Extracted{{
		Filename: "original-message.eml", ContentType: "message/rfc822", Data: raw,
	}}, notice, auth, true)
}

func (p *Processor) finish(ctx context.Context, log *slog.Logger, env Envelope, queueID string, root *mimeproc.Part,
	atts []*mimeproc.Extracted, notice string, auth authResult, modified bool) ([]byte, error) {

	// RFC 8601 §5: strip any inbound Authentication-Results that claim this
	// gateway's identity, so a sender cannot forge results downstream filters
	// would trust as ours. Done unconditionally, even when we do not verify.
	stripSpoofedAuthResults(&root.Header, p.opts.Hostname)

	msgID := ""
	if len(atts) > 0 {
		meta := &model.Message{
			MessageID:  strings.TrimSpace(root.Header.Get("Message-Id")),
			MailFrom:   env.MailFrom,
			RcptTo:     env.RcptTo,
			Subject:    mimeproc.DecodeHeader(root.Header.Get("Subject")),
			RemoteAddr: env.RemoteAddr,
		}
		links, err := p.q.Quarantine(ctx, meta, atts)
		if err != nil {
			log.Error("quarantine failed", "err", err)
			return nil, errTempFail
		}
		msgID = meta.ID
		expires := p.now().Add(p.opts.LinkTTL).In(p.opts.Location)
		mimeproc.InsertBanner(root, buildBanner(links, expires, notice))
		log.Info("attachments quarantined", "message", msgID, "count", len(links))
	}

	if modified && p.opts.StripOrigDKIM {
		renameHeader(&root.Header, "Dkim-Signature", "X-SecMail-Original-DKIM-Signature")
	}
	processed := fmt.Sprintf("%s; attachments=%d", p.opts.GatewayID, len(atts))
	if msgID != "" {
		processed += "; id=" + msgID
	}
	root.Header.Add("X-SecMail-Processed", processed)
	if auth.results != "" {
		root.Header.Add("Authentication-Results", p.opts.Hostname+"; "+auth.results)
	}
	root.Header.Add("Received", p.received(env, queueID))

	out, err := relayBytes(log, root, modified)
	if err != nil {
		log.Error("serialise failed", "err", err)
		return nil, errTempFail
	}
	// ARC-seal before DKIM signing: the seal captures the Authentication-Results
	// the gateway added. ARC is advisory, so a sealing error is logged and the
	// message continues unsealed rather than failing delivery.
	if p.opts.ArcSealer != nil {
		if sealed, serr := p.opts.ArcSealer.SealCV(out, auth.results, auth.arcCV); serr != nil {
			log.Warn("arc seal failed", "err", serr)
		} else {
			out = sealed
		}
	}
	// Re-sign only when (a) we rewrote the message, so its original DKIM no
	// longer verifies, and (b) our own DMARC evaluation of the header From
	// passed. Anything else must not get d=<our domain>: a spoofed
	// "From: ceo@<our domain>" that failed SPF/DKIM/DMARC (enforcement off)
	// would otherwise pass DMARC downstream. Unmodified mail keeps its own
	// signatures, and the ARC seal already covers our Authentication-Results.
	if p.opts.Signer != nil && modified && auth.dmarcPass {
		signed, err := p.opts.Signer.Sign(out)
		if err != nil {
			log.Error("dkim sign failed", "err", err)
			return nil, errTempFail
		}
		out = signed
	}
	return out, nil
}

// relayBytes serialises the message to relay. Mail the gateway did not
// modify (nothing extracted, defanged or bannered; only the header edits
// above) carries its original body bytes exactly, so DKIM body hashes and
// S/MIME / PGP signatures over the content still verify: the header is
// written (unchanged fields as received) and the body is root.Raw. A tree
// that reports a change in its body anyway is serialised as it is
// (Part.Bytes keeps every unmodified subtree byte-identical too).
func relayBytes(log *slog.Logger, root *mimeproc.Part, modified bool) ([]byte, error) {
	if !modified {
		if root.BodyUnmodified() {
			h, err := root.HeaderBytes()
			if err != nil {
				return nil, err
			}
			return append(h, root.Raw...), nil
		}
		log.Warn("unmodified message has a changed MIME tree; relaying the tree as serialised")
	}
	return root.Bytes()
}

// authenticate runs the enabled inbound checks (SPF, DKIM, then DMARC) against
// the original message and returns the combined RFC 8601 method list. It reads
// the From header straight from raw so DMARC can run here, concurrently with the
// caller's MIME parse, rather than after it.
// authResult carries the rendered Authentication-Results and whether DMARC
// enforcement wants the message rejected.
type authResult struct {
	results      string
	dmarcRejects bool
	// dmarcPass: the gateway evaluated DMARC and every header From domain
	// passed (gates DKIM re-signing).
	dmarcPass bool
	arcCV     string // cv for the ARC seal (none|pass|fail), "" when not validated
}

func (p *Processor) authenticate(ctx context.Context, env Envelope, raw []byte) authResult {
	var methods []string
	var spf spfutil.Result
	var spfOn bool
	var dkim []dkimutil.Result
	rejects, dmarcPass := false, false

	if p.opts.VerifySPF && p.opts.SPF != nil {
		spf = p.opts.SPF.CheckResult(ctx, env.RemoteAddr, env.Helo, env.MailFrom)
		spfOn = true
		methods = append(methods, spf.AuthResults())
	}
	if p.opts.VerifyDKIM {
		dkim = dkimutil.VerifyResults(raw, p.opts.LookupTXT)
		methods = append(methods, dkimutil.AuthResults(dkim))
	}
	if p.opts.VerifyDMARC && p.opts.DMARC != nil && (spfOn || p.opts.VerifyDKIM) {
		sigs := make([]dmarc.Signature, len(dkim))
		for i, r := range dkim {
			sigs[i] = dmarc.Signature{Result: r.Value, Domain: r.Domain}
		}
		froms, ok := headerFroms(raw)
		res := headerPermError
		if ok {
			res = p.evaluateDMARC(ctx, fromHeaderDomains(froms), spf, sigs)
		}
		methods = append(methods, res.AuthResults)
		// Enforce only an unambiguous fail under a reject policy (as left by
		// pct= sampling, see dmarc.Result.Policy), so a transient
		// temperror or a quarantine policy never hard-bounces legitimate mail.
		// A header block we cannot fully read (oversized or malformed) is a
		// permerror treated as fail: a From field could hide in it.
		rejects = p.opts.EnforceDMARC && res.Policy == "reject" && (res.Verdict == "fail" || !ok)
		dmarcPass = ok && res.Verdict == "pass"
	}

	arcCV := ""
	if p.opts.ArcSealer != nil {
		// Validate the received ARC chain on the message as received; the
		// result becomes the cv of the seal added after the rewrite.
		arcCV = p.opts.ArcSealer.Validate(ctx, raw)
		methods = append(methods, "arc="+arcCV)
	}

	joined := strings.Join(methods, "; ")
	recordAuthMetrics(joined)
	return authResult{results: joined, dmarcRejects: rejects, dmarcPass: dmarcPass, arcCV: arcCV}
}

// headerPermError is the DMARC result for a header block headerFroms rejects.
// The reject policy makes enforcement refuse it; it never counts as a pass, so
// such a message is never re-signed with the gateway's key.
var headerPermError = dmarc.Result{
	AuthResults: "dmarc=permerror (unreadable or oversized header)", Verdict: "permerror", Policy: "reject",
}

// headerFroms reads every From header field from a raw message (raw values,
// before any RFC 2047 decoding), wherever they are in the header block. ok is
// false when the block does not parse or exceeds mimeproc.MaxHeaderFields
// fields or mimeproc.MaxHeaderBytes bytes (checked before parsing, so a huge
// block costs no allocation): the From set is then not trustworthy, since a
// receiver or MUA downstream that caps fields may see a different author.
func headerFroms(raw []byte) (froms []string, ok bool) {
	if _, ok := mimeproc.ScanHeader(raw); !ok {
		return nil, false
	}
	h, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return nil, false
	}
	return h.Values("From"), true
}

// fromAddrParser parses addr-specs without caring about display-name
// charsets: an undecodable encoded-word must not make the address unparsable
// (that would hide the domain from DMARC).
var fromAddrParser = &mail.AddressParser{WordDecoder: &mime.WordDecoder{
	CharsetReader: func(_ string, r io.Reader) (io.Reader, error) { return r, nil },
}}

// maxFromDomains bounds the DMARC lookups one message can trigger; more
// distinct From domains than this is treated as a DMARC fail.
const maxFromDomains = 5

// fromHeaderDomains returns every distinct (lower-cased) addr-spec domain
// across all From header fields, in order of appearance, stopping at
// maxFromDomains+1 (enough for evaluateDMARC to fail the message; per-field
// parsing is bounded by headerFroms' header size limit). Each field is parsed
// as an address list before RFC 2047 decoding, so an encoded-word cannot
// smuggle an extra address in or hide one; a field that does not parse falls
// back to every "@domain" it contains. DMARC evaluates all of them and takes
// the worst verdict, so neither a second From field nor a second address in
// one field can carry an unauthenticated domain past the check.
func fromHeaderDomains(froms []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		d = strings.ToLower(strings.Trim(strings.TrimSpace(d), ".<>[]"))
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	full := func() bool { return len(out) > maxFromDomains }
	for _, from := range froms {
		if full() {
			break
		}
		addrs, err := fromAddrParser.ParseList(from)
		if err == nil && len(addrs) > 0 {
			for _, a := range addrs {
				if add(domainPart(a.Address)); full() {
					break
				}
			}
			continue
		}
		// Malformed: take the domain after every '@'.
		rest := from
		for !full() {
			i := strings.IndexByte(rest, '@')
			if i < 0 {
				break
			}
			rest = rest[i+1:]
			end := strings.IndexFunc(rest, func(r rune) bool {
				return r == '>' || r == ' ' || r == '\t' || r == ')' || r == ',' || r == ';' || r == '"' || r == '@' || r == '\r' || r == '\n'
			})
			if end < 0 {
				end = len(rest)
			}
			add(rest[:end])
			rest = rest[end:]
		}
	}
	return out
}

// verdictRank orders DMARC verdicts from best to worst.
func verdictRank(v string) int {
	switch v {
	case "pass":
		return 0
	case "none":
		return 1
	case "temperror":
		return 2
	case "fail":
		return 4
	}
	return 3 // permerror / unknown
}

// evaluateDMARC evaluates every From domain and returns the worst result (a
// reject policy wins a tie, so enforcement sees the strictest outcome).
func (p *Processor) evaluateDMARC(ctx context.Context, domains []string, spf spfutil.Result, sigs []dmarc.Signature) dmarc.Result {
	if len(domains) > maxFromDomains {
		return dmarc.Result{AuthResults: "dmarc=fail (too many From domains)", Verdict: "fail", Policy: "reject"}
	}
	if len(domains) == 0 {
		return p.opts.DMARC.EvaluateResult(ctx, "", spf.Value, spf.Domain, sigs)
	}
	var worst dmarc.Result
	for i, d := range domains {
		r := p.opts.DMARC.EvaluateResult(ctx, d, spf.Value, spf.Domain, sigs)
		if i == 0 || verdictRank(r.Verdict) > verdictRank(worst.Verdict) ||
			(r.Verdict == worst.Verdict && r.Policy == "reject" && worst.Policy != "reject") {
			worst = r
		}
	}
	return worst
}

func domainPart(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return strings.ToLower(strings.TrimSpace(addr[i+1:]))
	}
	return ""
}

// recordAuthMetrics parses the RFC 8601 method list and counts each
// method=result pair (e.g. spf=pass, dkim=fail). Unknown methods are ignored so
// the metric's label set stays bounded.
func recordAuthMetrics(results string) {
	for _, method := range strings.Split(results, ";") {
		method = strings.TrimSpace(method)
		if method == "" {
			continue
		}
		kv := strings.SplitN(method, "=", 2)
		if len(kv) != 2 {
			continue
		}
		name := strings.TrimSpace(kv[0])
		if name != "spf" && name != "dkim" && name != "dmarc" {
			continue
		}
		// The result is the token immediately after '='; drop any properties.
		result := strings.TrimSpace(kv[1])
		if i := strings.IndexAny(result, " \t"); i >= 0 {
			result = result[:i]
		}
		if result != "" {
			metrics.InboundAuth.WithLabelValues(name, result).Inc()
		}
	}
}

func (p *Processor) received(env Envelope, queueID string) string {
	proto := "ESMTP"
	if env.TLS {
		proto = "ESMTPS"
	}
	helo := sanitizeHeaderValue(env.Helo)
	return fmt.Sprintf("from %s (%s) by %s (secmail) with %s id %s; %s",
		helo, sanitizeHeaderValue(env.RemoteAddr), p.opts.Hostname, proto, queueID,
		p.now().Format(time.RFC1123Z))
}

// wholeMessageFallback builds a fresh message that keeps the original
// top-level headers but carries no content except the banner.
//
// An oversized header block (see mimeproc.ScanHeader) keeps only its leading
// whole fields, with room left for the fields the gateway adds; the rest is
// dropped (it stays in the quarantined original), so the fallback never
// parses an unbounded header and its output is within the limits.
func (p *Processor) wholeMessageFallback(raw []byte) (*mimeproc.Part, error) {
	head := raw
	if _, ok := mimeproc.ScanHeader(raw); !ok {
		keep, _ := mimeproc.ScanHeaderLimits(raw, fallbackFields, fallbackBytes)
		head = append(raw[:keep:keep], "\r\n"...) // copies: raw is never modified
	}
	h, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(head)))
	if err != nil || h.Len() == 0 {
		return nil, fmt.Errorf("unreadable header: %v", err)
	}
	root := &mimeproc.Part{Header: h}
	fields := root.Header.Fields()
	for fields.Next() {
		if strings.HasPrefix(strings.ToLower(fields.Key()), "content-") {
			fields.Del()
		}
	}
	stripGatewayHeaders(&root.Header)
	root.Header.Set("Content-Type", "multipart/mixed; boundary="+mimeproc.NewBoundary())
	if !root.Header.Has("Mime-Version") {
		root.Header.Set("MIME-Version", "1.0")
	}
	return root, nil
}

// fallbackFields and fallbackBytes bound the header salvaged from an oversized
// block, leaving room under mimeproc's limits for the gateway's own fields.
const (
	fallbackFields = mimeproc.MaxHeaderFields - 100
	fallbackBytes  = mimeproc.MaxHeaderBytes - 64<<10
)

// stripGatewayHeaders removes X-SecMail-* headers supplied by the sender so
// they cannot spoof a "processed" marker.
func stripGatewayHeaders(h *textproto.Header) {
	fields := h.Fields()
	for fields.Next() {
		if strings.HasPrefix(strings.ToLower(fields.Key()), "x-secmail-") {
			fields.Del()
		}
	}
}

// stripSpoofedAuthResults removes Authentication-Results header fields whose
// authserv-id matches this gateway (RFC 8601 §5). Fields authored by other
// (trusted upstream) authserv-ids are left in place.
func stripSpoofedAuthResults(h *textproto.Header, authservID string) {
	id := strings.ToLower(strings.TrimSpace(authservID))
	if id == "" {
		return
	}
	fields := h.Fields()
	for fields.Next() {
		if strings.EqualFold(fields.Key(), "Authentication-Results") && claimsAuthservID(fields.Value(), id) {
			fields.Del()
		}
	}
}

// authResultsID returns the lower-cased authserv-id of an Authentication-Results
// value: the first token, before any version number or the first ';'.
func authResultsID(v string) string {
	// RFC 8601: [CFWS] authserv-id [CFWS [version]] ";" ...; authserv-id is a
	// token or a quoted-string. Comments may nest.
	i := skipCFWS(v, 0)
	if i < len(v) && v[i] == '"' {
		var b strings.Builder
		for i++; i < len(v) && v[i] != '"'; i++ {
			if v[i] == '\\' && i+1 < len(v) {
				i++
			}
			b.WriteByte(v[i])
		}
		return strings.ToLower(strings.TrimSpace(b.String()))
	}
	j := i
	for j < len(v) && !strings.ContainsRune(" \t\r\n(;", rune(v[j])) {
		j++
	}
	return strings.ToLower(v[i:j])
}

// skipCFWS skips folding white space and (nested) comments from i.
func skipCFWS(v string, i int) int {
	for i < len(v) {
		switch c := v[i]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '(':
			depth := 0
			for ; i < len(v); i++ {
				if v[i] == '\\' && i+1 < len(v) {
					i++
					continue
				}
				if v[i] == '(' {
					depth++
				} else if v[i] == ')' {
					depth--
					if depth == 0 {
						i++
						break
					}
				}
			}
		default:
			return i
		}
	}
	return i
}

// claimsAuthservID reports whether an Authentication-Results value claims to
// come from id: its parsed authserv-id is id, or (defensively, for parsers
// that read comments or quotes differently) id appears anywhere before the
// first ';'.
func claimsAuthservID(v, id string) bool {
	if authResultsID(v) == id {
		return true
	}
	head := v
	if k := strings.IndexByte(head, ';'); k >= 0 {
		head = head[:k]
	}
	return strings.Contains(strings.ToLower(head), id)
}

func renameHeader(h *textproto.Header, from, to string) {
	vals := h.Values(from)
	if len(vals) == 0 {
		return
	}
	h.Del(from)
	for _, v := range vals {
		h.Add(to, v)
	}
}

func sanitizeHeaderValue(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
