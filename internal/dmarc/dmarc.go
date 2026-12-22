// Package dmarc evaluates DMARC (RFC 7489) alignment from already-computed SPF
// and DKIM results and renders an RFC 8601 "dmarc=" method result. It is
// evaluation-only: it never rejects mail, leaving enforcement to policy.
package dmarc

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/yiyuhki/p2/internal/authres"
)

// Resolver is the DNS surface DMARC needs (TXT lookups). *net.Resolver fits.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Signature is a DKIM outcome DMARC evaluates for alignment.
type Signature struct {
	Result string // pass/fail/...
	Domain string // header.d
}

// Evaluator holds the resolver and DNS timeout.
type Evaluator struct {
	resolver Resolver
	timeout  time.Duration
	sample   func(pct int) bool // pct= sampling (inSample; replaced in tests)
}

// New returns an Evaluator. A nil resolver uses the system resolver; a zero
// timeout defaults to 5s.
func New(resolver Resolver, timeout time.Duration) *Evaluator {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &Evaluator{resolver: resolver, timeout: timeout, sample: inSample}
}

// Evaluate computes the DMARC result for the From-header domain given the SPF
// result (and the domain SPF authenticated) and the DKIM signatures. It returns
// an RFC 8601 fragment: "dmarc=pass|fail|none|temperror header.from=<domain>".
// Result is a structured DMARC outcome.
type Result struct {
	AuthResults string // RFC 8601 fragment, e.g. "dmarc=fail header.from=ex.org"
	Verdict     string // pass | fail | none | temperror
	// Policy is the policy to apply: the published p= (or sp=, see policyOf)
	// for a pass, and for a
	// fail the policy after pct= sampling (RFC 7489 §6.6.4: a failing
	// message outside the pct% sample gets the next-lower policy, reject →
	// quarantine → none). "" when there is no record.
	Policy string // none | quarantine | reject
}

// Evaluate returns only the Authentication-Results fragment.
func (e *Evaluator) Evaluate(ctx context.Context, fromDomain, spfResult, spfDomain string, dkim []Signature) string {
	return e.EvaluateResult(ctx, fromDomain, spfResult, spfDomain, dkim).AuthResults
}

// EvaluateResult computes the DMARC verdict and the domain's published policy.
func (e *Evaluator) EvaluateResult(ctx context.Context, fromDomain, spfResult, spfDomain string, dkim []Signature) Result {
	fromDomain = strings.ToLower(authres.Sanitize(strings.TrimSpace(fromDomain)))
	frag := func(verdict string) string {
		if fromDomain == "" {
			return "dmarc=" + verdict
		}
		return "dmarc=" + verdict + " header.from=" + fromDomain
	}
	if fromDomain == "" {
		return Result{AuthResults: "dmarc=none", Verdict: "none"}
	}

	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	rec, atOrg, temp, found := e.lookupPolicy(ctx, fromDomain)
	if temp {
		return Result{AuthResults: frag("temperror"), Verdict: "temperror"}
	}
	if !found {
		return Result{AuthResults: frag("none"), Verdict: "none"}
	}
	adkim, aspf := alignmentModes(rec)
	policy := policyOf(rec, atOrg)

	for _, s := range dkim {
		if strings.EqualFold(s.Result, "pass") && aligned(s.Domain, fromDomain, adkim) {
			return Result{AuthResults: frag("pass"), Verdict: "pass", Policy: policy}
		}
	}
	if strings.EqualFold(spfResult, "pass") && aligned(spfDomain, fromDomain, aspf) {
		return Result{AuthResults: frag("pass"), Verdict: "pass", Policy: policy}
	}
	// Nothing aligned. A transient error on an identifier that would align →
	// temperror (retry), not a hard fail of legitimate mail. A temperror on an
	// unaligned identifier could never produce a pass, so it must not soften
	// the verdict: a sender could provoke one to get past p=reject.
	temp = isTemp(spfResult) && aligned(spfDomain, fromDomain, aspf)
	for _, s := range dkim {
		temp = temp || isTemp(s.Result) && aligned(s.Domain, fromDomain, adkim)
	}
	if temp {
		return Result{AuthResults: frag("temperror"), Verdict: "temperror", Policy: policy}
	}
	return Result{AuthResults: frag("fail"), Verdict: "fail", Policy: sampled(policy, pctOf(rec), e.sample)}
}

// sampled applies pct= sampling to the policy of a failing message: with
// probability pct/100 the policy stands, otherwise the next-lower one
// applies (RFC 7489 §6.6.4). sample(pct) reports whether this message is
// in the sample.
func sampled(policy string, pct int, sample func(int) bool) string {
	if policy == "none" || pct >= 100 || sample(pct) {
		return policy
	}
	if policy == "reject" {
		return "quarantine"
	}
	return "none"
}

// inSample draws a message into a pct% sample at random.
func inSample(pct int) bool { return pct > 0 && rand.IntN(100) < pct }

// pctOf parses the pct= tag: an integer 0-100, default 100. An invalid value
// is ignored (the default applies), as RFC 7489 §6.3 requires of tags with
// invalid values.
func pctOf(rec string) int {
	for _, tag := range strings.Split(rec, ";") {
		kv := strings.SplitN(strings.TrimSpace(tag), "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "pct") {
			n, err := strconv.Atoi(strings.TrimSpace(kv[1]))
			if err != nil || n < 0 || n > 100 {
				return 100
			}
			return n
		}
	}
	return 100
}

// policyOf returns the policy a record requests: p=, or, for mail from a
// subdomain governed by its organizational domain's record (subdomain), sp=
// when present, else p= (RFC 7489 §6.3). A tag with an unknown value counts
// as absent, and no policy at all is none. The first valid tag wins.
func policyOf(rec string, subdomain bool) string {
	p, sp := "", ""
	for _, tag := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(tag, "=")
		if !ok {
			continue
		}
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "none" && v != "quarantine" && v != "reject" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "p":
			if p == "" {
				p = v
			}
		case "sp":
			if sp == "" {
				sp = v
			}
		}
	}
	switch {
	case subdomain && sp != "":
		return sp
	case p != "":
		return p
	}
	return "none"
}

func isTemp(result string) bool { return strings.EqualFold(result, "temperror") }

// lookupPolicy fetches the DMARC record for the domain, falling back to its
// organizational domain (RFC 7489 §6.6.3). atOrg reports that the record is
// the organizational domain's, domain being a subdomain of it.
func (e *Evaluator) lookupPolicy(ctx context.Context, domain string) (rec string, atOrg, temp, found bool) {
	if rec, temp, ok := e.fetch(ctx, domain); ok || temp {
		return rec, false, temp, ok
	}
	org := orgDomain(domain)
	if org != "" && org != domain {
		rec, temp, ok := e.fetch(ctx, org)
		return rec, true, temp, ok
	}
	return "", false, false, false
}

// fetch returns (record, tempError, found).
func (e *Evaluator) fetch(ctx context.Context, domain string) (string, bool, bool) {
	txts, err := e.resolver.LookupTXT(ctx, "_dmarc."+domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return "", false, false // NXDOMAIN / no record
		}
		return "", true, false // temporary DNS failure
	}
	var found string
	n := 0
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
			found = t
			n++
		}
	}
	// RFC 7489 §6.6.3: more than one DMARC record means no discoverable policy.
	if n != 1 {
		return "", false, false
	}
	return found, false, true
}

// alignmentModes parses adkim/aspf tags; both default to relaxed ("r").
func alignmentModes(rec string) (adkim, aspf string) {
	adkim, aspf = "r", "r"
	for _, tag := range strings.Split(rec, ";") {
		kv := strings.SplitN(strings.TrimSpace(tag), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.ToLower(strings.TrimSpace(kv[1]))
		switch k {
		case "adkim":
			if v == "s" {
				adkim = "s"
			}
		case "aspf":
			if v == "s" {
				aspf = "s"
			}
		}
	}
	return adkim, aspf
}

// aligned reports whether authDomain aligns with fromDomain under the mode
// ("s" strict = exact match; "r" relaxed = same organizational domain).
func aligned(authDomain, fromDomain, mode string) bool {
	authDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(authDomain), "."))
	if authDomain == "" {
		return false
	}
	if strings.EqualFold(authDomain, fromDomain) {
		return true
	}
	if mode == "s" {
		return false
	}
	return orgDomain(authDomain) == orgDomain(fromDomain) && orgDomain(fromDomain) != ""
}

func orgDomain(domain string) string {
	d, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(domain, "."))
	if err != nil {
		return ""
	}
	return strings.ToLower(d)
}
