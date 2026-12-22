package arc

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/yiyuhki/p2/internal/mimeproc"
)

// arcSet is one ARC instance: its three header fields.
type arcSet struct {
	aar, ams, as *header
}

// collectSets groups the ARC header fields by instance. It returns the sets,
// the highest instance number seen and whether the chain is structurally
// intact (RFC 8617 §5.2 steps 1-3): every instance 1..N present exactly once
// with all three fields, and every i= tag parseable and in range.
func collectSets(hs []header) (map[int]*arcSet, int, bool) {
	sets := map[int]*arcSet{}
	maxI := 0
	intact := true
	for i := range hs {
		h := &hs[i]
		var slot func(*arcSet) **header
		switch strings.ToLower(strings.TrimSpace(h.name)) {
		case "arc-authentication-results":
			slot = func(s *arcSet) **header { return &s.aar }
		case "arc-message-signature":
			slot = func(s *arcSet) **header { return &s.ams }
		case "arc-seal":
			slot = func(s *arcSet) **header { return &s.as }
		default:
			continue
		}
		n, ok := instanceOf(h.value)
		if !ok || n < 1 || n > maxInstances {
			intact = false
			continue
		}
		if n > maxI {
			maxI = n
		}
		set := sets[n]
		if set == nil {
			set = &arcSet{}
			sets[n] = set
		}
		p := slot(set)
		if *p != nil {
			intact = false // duplicate field for this instance
			continue
		}
		*p = h
	}
	for i := 1; i <= maxI; i++ {
		s := sets[i]
		if s == nil || s.aar == nil || s.ams == nil || s.as == nil {
			intact = false
		}
	}
	return sets, maxI, intact
}

// instanceOf reads the i= tag of an ARC header value.
func instanceOf(v string) (int, bool) {
	for _, part := range strings.Split(unfold(v), ";") {
		k, val, ok := strings.Cut(part, "=")
		if !ok || strings.TrimSpace(k) != "i" {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(val))
		return n, err == nil
	}
	return 0, false
}

// tagList parses a DKIM-style tag=value list; whitespace inside values is
// removed (b=, bh= and h= may be folded).
func tagList(v string) map[string]string {
	m := map[string]string{}
	for _, part := range strings.Split(unfold(v), ";") {
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if _, dup := m[k]; dup || k == "" {
			continue
		}
		m[k] = strings.Join(strings.Fields(val), "")
	}
	return m
}

// stripB removes the value of the b= tag (not bh=), keeping everything else.
func stripB(v string) string {
	parts := strings.Split(v, ";")
	for i, p := range parts {
		t := strings.TrimLeft(p, " \t\r\n")
		if len(t) > 0 && t[0] == 'b' && strings.HasPrefix(strings.TrimLeft(t[1:], " \t\r\n"), "=") {
			parts[i] = p[:strings.IndexByte(p, '=')+1]
		}
	}
	return strings.Join(parts, ";")
}

// setInput is the relaxed-canonical AAR, AMS, AS of one set, CRLF separated,
// without a trailing CRLF; the AS has its b= value removed when stripSeal.
func setInput(s *arcSet, stripSeal bool) string {
	as := s.as.value
	if stripSeal {
		as = stripB(as)
	}
	return relaxedHeader("ARC-Authentication-Results", s.aar.value) + "\r\n" +
		relaxedHeader("ARC-Message-Signature", s.ams.value) + "\r\n" +
		relaxedHeader("ARC-Seal", as)
}

// Validate evaluates the ARC chain of a message as received (RFC 8617 §5.2)
// and returns the cv for the next seal: none (no chain), pass or fail. Every
// ARC-Seal and the latest ARC-Message-Signature are verified against the
// signers' DNS keys; anything that cannot be verified is a fail, including a
// header block over mimeproc's limits (not read at all).
func (s *Sealer) Validate(ctx context.Context, raw []byte) string {
	if s == nil {
		return CVNone
	}
	if _, ok := mimeproc.ScanHeader(raw); !ok {
		return CVFail
	}
	headers, body, ok := split(string(raw))
	if !ok {
		return CVFail
	}
	hs := parseHeaders(headers)
	sets, n, intact := collectSets(hs)
	if n == 0 && intact {
		return CVNone
	}
	if !intact {
		return CVFail
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if tagList(sets[n].as.value)["cv"] == CVFail {
		return CVFail
	}
	if err := s.verifyAMS(ctx, sets[n].ams, hs, body); err != nil {
		return CVFail
	}
	for i := n; i >= 1; i-- {
		tags := tagList(sets[i].as.value)
		want := CVPass
		if i == 1 {
			want = CVNone
		}
		if tags["cv"] != want {
			return CVFail
		}
		var in strings.Builder
		for j := 1; j <= i; j++ {
			if j > 1 {
				in.WriteString("\r\n")
			}
			in.WriteString(setInput(sets[j], j == i))
		}
		if err := s.verifySig(ctx, tags, in.String()); err != nil {
			return CVFail
		}
	}
	return CVPass
}

func (s *Sealer) verifyAMS(ctx context.Context, ams *header, hs []header, body string) error {
	tags := tagList(ams.value)
	if c := tags["c"]; c != "relaxed/relaxed" {
		return fmt.Errorf("unsupported canonicalization %q", c)
	}
	if tags["l"] != "" {
		return errors.New("body length limit not supported")
	}
	bh := base64.StdEncoding.EncodeToString(sha256Sum(relaxedBody(body)))
	if tags["bh"] != bh {
		return errors.New("body hash mismatch")
	}
	var names []string
	for _, n := range strings.Split(tags["h"], ":") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return errors.New("empty h=")
	}
	input := amsSigningInput(selectFrom(hs, names), stripB(ams.value))
	return s.verifySig(ctx, tags, input)
}

// verifySig checks the b= signature of a seal/AMS (tags) over input.
func (s *Sealer) verifySig(ctx context.Context, tags map[string]string, input string) error {
	sig, err := base64.StdEncoding.DecodeString(tags["b"])
	if err != nil || len(sig) == 0 {
		return errors.New("bad b=")
	}
	d, sel := tags["d"], tags["s"]
	if d == "" || sel == "" {
		return errors.New("missing d= or s=")
	}
	txts, err := s.lookupTXT(ctx, sel+"._domainkey."+d)
	if err != nil {
		return err
	}
	key, err := parseDNSKey(strings.Join(txts, ""))
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(input))
	switch a := tags["a"]; {
	case a == "rsa-sha256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type does not match a=")
		}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
	case a == "ed25519-sha256":
		pub, ok := key.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(pub, sum[:], sig) {
			return errors.New("ed25519 signature invalid")
		}
		return nil
	default:
		return fmt.Errorf("unsupported algorithm %q", a)
	}
}

// parseDNSKey parses a DKIM key record (v=DKIM1; k=rsa|ed25519; p=...).
func parseDNSKey(rec string) (crypto.PublicKey, error) {
	tags := tagList(rec)
	if v, ok := tags["v"]; ok && v != "DKIM1" {
		return nil, errors.New("bad key record version")
	}
	p := tags["p"]
	if p == "" {
		return nil, errors.New("key revoked or missing")
	}
	der, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return nil, err
	}
	switch k := tags["k"]; k {
	case "", "rsa":
		if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
			if rk, ok := pub.(*rsa.PublicKey); ok {
				return rk, nil
			}
			return nil, errors.New("k=rsa record is not an RSA key")
		}
		return x509.ParsePKCS1PublicKey(der)
	case "ed25519":
		if len(der) != ed25519.PublicKeySize {
			return nil, errors.New("bad ed25519 key")
		}
		return ed25519.PublicKey(der), nil
	default:
		return nil, fmt.Errorf("unsupported key type %q", k)
	}
}
