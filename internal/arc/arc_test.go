package arc

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRelaxedCanonicalizationRFC6376(t *testing.T) {
	// RFC 6376 §3.4.5 worked example.
	if got := relaxedHeader("A", " X"); got != "a:X" {
		t.Errorf("header A: got %q", got)
	}
	if got := relaxedHeader("B", " Y\r\n\tZ  "); got != "b:Y Z" {
		t.Errorf("header B: got %q", got)
	}
	if got := relaxedBody(" C \r\nD \t E\r\n\r\n\r\n"); got != " C\r\nD E\r\n" {
		t.Errorf("body: got %q", got)
	}
	if got := relaxedBody(""); got != "" {
		t.Errorf("empty body: got %q", got)
	}
}

func parseTags(v string) map[string]string {
	v = collapseWSP(strings.ReplaceAll(strings.ReplaceAll(v, "\r\n", ""), "\n", ""))
	m := map[string]string{}
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			continue
		}
		m[strings.TrimSpace(part[:eq])] = strings.TrimSpace(part[eq+1:])
	}
	return m
}

// emptyB replaces the final "b=..." tag value with empty, preserving order.
func emptyB(tags string) string {
	i := strings.LastIndex(tags, "b=")
	if i < 0 {
		return tags
	}
	return tags[:i] + "b="
}

func TestSealRoundTrip(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	s := New("gw.example.com", "arc1", "gw.example.com", key)
	s.now = func() time.Time { return time.Unix(1700000000, 0) }

	raw := "From: sender@ext.org\r\nTo: user@example.com\r\nSubject: hi\r\n" +
		"Date: Mon, 01 Jan 2026 00:00:00 +0000\r\nAuthentication-Results: gw.example.com; spf=pass\r\n" +
		"\r\nhello body\r\n"
	sealed, err := s.Seal([]byte(raw), "spf=pass; dkim=fail")
	if err != nil {
		t.Fatal(err)
	}
	out := string(sealed)
	// Structure: the three ARC headers are present, seal outermost.
	if !strings.HasPrefix(out, "ARC-Seal:") {
		t.Fatalf("ARC-Seal should be the first (outermost) header:\n%s", out[:120])
	}
	for _, h := range []string{"ARC-Seal:", "ARC-Message-Signature:", "ARC-Authentication-Results:"} {
		if !strings.Contains(out, h) {
			t.Fatalf("missing %s", h)
		}
	}

	parsed := parseHeaders(headerBlock(out))
	get := func(name string) string {
		for _, h := range parsed {
			if strings.EqualFold(h.name, name) {
				return collapseWSP(strings.ReplaceAll(strings.ReplaceAll(h.value, "\r\n", ""), "\n", ""))
			}
		}
		return ""
	}
	aar := get("ARC-Authentication-Results")
	ams := get("ARC-Message-Signature")
	as := get("ARC-Seal")
	if !strings.Contains(aar, "i=1;") || !strings.Contains(aar, "spf=pass; dkim=fail") {
		t.Fatalf("AAR unexpected: %q", aar)
	}

	amsTags := parseTags(ams)
	if amsTags["cv"] != "" { // AMS has no cv
		t.Fatal("AMS should not carry cv")
	}
	// Body hash must match the relaxed body.
	_, body, _ := split(out)
	wantBH := base64.StdEncoding.EncodeToString(sha256Sum(relaxedBody(body)))
	if amsTags["bh"] != wantBH {
		t.Fatalf("bh mismatch:\n got %s\nwant %s", amsTags["bh"], wantBH)
	}

	// Verify the ARC-Message-Signature RSA signature.
	present := selectHeaders(headerBlock(out), strings.Split(amsTags["h"], ":"))
	amsInput := amsSigningInput(present, emptyB(ams))
	if err := verify(&key.PublicKey, amsInput, amsTags["b"]); err != nil {
		t.Fatalf("AMS signature does not verify: %v", err)
	}

	// Verify the ARC-Seal signature (signs AAR, AMS-with-real-b, AS-with-empty-b).
	asTags := parseTags(as)
	if asTags["cv"] != "none" {
		t.Fatalf("cv = %q, want none", asTags["cv"])
	}
	sealInput := sealSigningInput(aar, ams, emptyB(as))
	if err := verify(&key.PublicKey, sealInput, asTags["b"]); err != nil {
		t.Fatalf("ARC-Seal signature does not verify: %v", err)
	}
}

func TestNilSealerPassthrough(t *testing.T) {
	if New("", "s", "a", nil) != nil {
		t.Fatal("missing fields should disable")
	}
	var s *Sealer
	out, err := s.Seal([]byte("x"), "")
	if err != nil || string(out) != "x" {
		t.Fatalf("nil sealer should pass through: %v %q", err, out)
	}
}

// selectHeaders needs the covered header names in the h= order; the names in
// the test message are known, so this also exercises ordering.
func headerBlock(msg string) string {
	i := strings.Index(strings.ReplaceAll(msg, "\r\n", "\n"), "\n\n")
	if i < 0 {
		return msg
	}
	return toCRLF(strings.ReplaceAll(msg, "\r\n", "\n")[:i+1])
}

func verify(pub *rsa.PublicKey, input, sigB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(input))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
}

func dnsFor(t *testing.T, name string, pub *rsa.PublicKey) func(context.Context, string) ([]string, error) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	rec := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
	return func(_ context.Context, q string) ([]string, error) {
		if q == name {
			return []string{rec}, nil
		}
		return nil, errors.New("nxdomain")
	}
}

// Regression: sealing a message that already carries an ARC set must continue
// the chain (i=N+1), not add a second i=1; and the received chain must be
// validated, with cv=pass only when its signatures verify.
func TestSealContinuesChain(t *testing.T) {
	k1, _ := rsa.GenerateKey(rand.Reader, 2048)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	hop1 := New("hop1.example", "s1", "hop1.example", k1)
	gw := New("gw.example", "s2", "gw.example", k2)
	gw.SetLookupTXT(dnsFor(t, "s1._domainkey.hop1.example", &k1.PublicKey))

	raw := "From: a@ext.org\r\nTo: u@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
	once, err := hop1.Seal([]byte(raw), "spf=pass")
	if err != nil {
		t.Fatal(err)
	}
	if cv := gw.Validate(context.Background(), once); cv != CVPass {
		t.Fatalf("valid one-set chain: cv=%s, want pass", cv)
	}
	twice, err := gw.SealCV(once, "arc=pass", gw.Validate(context.Background(), once))
	if err != nil {
		t.Fatal(err)
	}
	sets, n, intact := collectSets(parseHeaders(headerBlock(string(twice))))
	if n != 2 || !intact {
		t.Fatalf("want intact 2-instance chain, got n=%d intact=%v", n, intact)
	}
	if cv := tagList(sets[2].as.value)["cv"]; cv != CVPass {
		t.Fatalf("i=2 cv=%s, want pass", cv)
	}
	// The whole two-set chain must itself validate (both keys published).
	k2der, _ := x509.MarshalPKIXPublicKey(&k2.PublicKey)
	k1fn := dnsFor(t, "s1._domainkey.hop1.example", &k1.PublicKey)
	v := New("v.example", "s", "v.example", k1)
	v.SetLookupTXT(func(ctx context.Context, q string) ([]string, error) {
		if q == "s2._domainkey.gw.example" {
			return []string{"v=DKIM1; p=" + base64.StdEncoding.EncodeToString(k2der)}, nil
		}
		return k1fn(ctx, q)
	})
	if cv := v.Validate(context.Background(), twice); cv != CVPass {
		t.Fatalf("two-set chain: cv=%s, want pass", cv)
	}

	// Tampered body: the latest AMS no longer verifies -> fail.
	tampered := []byte(strings.Replace(string(once), "body", "b0dy", 1))
	if cv := gw.Validate(context.Background(), tampered); cv != CVFail {
		t.Fatalf("tampered chain: cv=%s, want fail", cv)
	}
	// Unknown key (cannot validate) -> fail, never none.
	gw.SetLookupTXT(func(context.Context, string) ([]string, error) { return nil, errors.New("servfail") })
	if cv := gw.Validate(context.Background(), once); cv != CVFail {
		t.Fatalf("unverifiable chain: cv=%s, want fail", cv)
	}
	// Seal without a validation result: continues at i=2 with cv=fail.
	out, err := gw.Seal(once, "x=y")
	if err != nil {
		t.Fatal(err)
	}
	sets, n, _ = collectSets(parseHeaders(headerBlock(string(out))))
	if n != 2 || tagList(sets[2].as.value)["cv"] != CVFail {
		t.Fatalf("Seal on existing chain: n=%d", n)
	}
	// A forged duplicate i=1 makes the chain structurally broken -> fail.
	dup := append([]byte("ARC-Seal: i=1; a=rsa-sha256; cv=none; d=x; s=y; b=AAAA\r\n"), once...)
	if cv := gw.Validate(context.Background(), dup); cv != CVFail {
		t.Fatalf("duplicate instance: cv=%s, want fail", cv)
	}
}

// Regression: the AMS must cover the bottom-most instance of a repeated header
// (the one verifiers select), not the topmost.
func TestAMSSelectsBottomMostHeader(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	s := New("gw.example", "s", "gw.example", key)
	raw := "Subject: top\r\nFrom: a@ext.org\r\nSubject: bottom\r\n\r\nx\r\n"
	got := selectHeaders(headerBlock(raw), []string{"Subject"})
	if len(got) != 1 || got[0].value != "bottom" {
		t.Fatalf("selected %+v, want bottom-most Subject", got)
	}
	sealed, err := s.Seal([]byte(raw), "none")
	if err != nil {
		t.Fatal(err)
	}
	s.SetLookupTXT(dnsFor(t, "s._domainkey.gw.example", &key.PublicKey))
	if cv := s.Validate(context.Background(), sealed); cv != CVPass {
		t.Fatalf("own seal must validate: %s", cv)
	}
}

// Regression: an ed25519 key was accepted and then stamped a=rsa-sha256.
func TestNonRSAKeyRejected(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	if New("d", "s", "a", edKey) != nil {
		t.Fatal("ed25519 key must not produce a sealer")
	}
	der, _ := x509.MarshalPKCS8PrivateKey(edKey)
	if _, err := parseKey(der); err == nil {
		t.Fatal("parseKey must reject a non-RSA key")
	}
}

// A header block over mimeproc's limits is not parsed: the chain is a fail.
func TestValidateOversizedHeader(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	gw := New("gw.example", "s", "gw.example", k)
	raw := "From: a@ext.org\r\n" + strings.Repeat("a:b\r\n", 1<<20) + "\r\nbody\r\n"
	if cv := gw.Validate(context.Background(), []byte(raw)); cv != CVFail {
		t.Fatalf("cv=%s, want fail", cv)
	}
}
