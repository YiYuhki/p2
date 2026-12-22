package dmarc

import (
	"context"
	"testing"
)

func evalPolicy(t *testing.T, e *Evaluator, rec string, pass bool) Result {
	t.Helper()
	e.resolver = fakeResolver{txt: map[string][]string{"_dmarc.example.com": {rec}}}
	spf := "fail"
	if pass {
		spf = "pass"
	}
	return e.EvaluateResult(context.Background(), "example.com", spf, "example.com", nil)
}

// pct= (RFC 7489 §6.6.4): a failing message outside the sample gets the
// next-lower policy; absent or invalid pct means 100.
func TestDMARCPct(t *testing.T) {
	e := New(nil, 0)
	for _, tc := range []struct{ rec, want string }{
		{"v=DMARC1; p=reject", "reject"},
		{"v=DMARC1; p=reject; pct=100", "reject"},
		{"v=DMARC1; p=reject; pct=0", "quarantine"},
		{"v=DMARC1; p=quarantine; pct=0", "none"},
		{"v=DMARC1; p=quarantine; pct=100", "quarantine"},
		{"v=DMARC1; p=quarantine", "quarantine"},
		{"v=DMARC1; p=none; pct=0", "none"},
		{"v=DMARC1; p=reject; pct=abc", "reject"}, // invalid: ignored
		{"v=DMARC1; p=reject; pct=101", "reject"},
		{"v=DMARC1; p=reject; pct=-1", "reject"},
		{"v=DMARC1; p=reject; pct = 0 ", "quarantine"},
	} {
		for range 50 { // random sampling: pct 0 and 100 must be exact
			if r := evalPolicy(t, e, tc.rec, false); r.Verdict != "fail" || r.Policy != tc.want {
				t.Fatalf("%q: verdict %s policy %s, want fail/%s", tc.rec, r.Verdict, r.Policy, tc.want)
			}
		}
	}
	// A pass is not sampled (and never enforced).
	if r := evalPolicy(t, e, "v=DMARC1; p=reject; pct=0", true); r.Verdict != "pass" || r.Policy != "reject" {
		t.Fatalf("pass: %+v", r)
	}
}

// Messages are sampled at pct%: in the sample the policy stands.
func TestDMARCPctSampling(t *testing.T) {
	e := New(nil, 0)
	var asked []int
	in := true
	e.sample = func(pct int) bool { asked = append(asked, pct); return in }
	if r := evalPolicy(t, e, "v=DMARC1; p=reject; pct=30", false); r.Policy != "reject" {
		t.Fatalf("in sample: %s", r.Policy)
	}
	in = false
	if r := evalPolicy(t, e, "v=DMARC1; p=reject; pct=30", false); r.Policy != "quarantine" {
		t.Fatalf("out of sample: %s", r.Policy)
	}
	if len(asked) != 2 || asked[0] != 30 {
		t.Fatalf("sampler asked %v", asked)
	}
	// The real sampler: roughly pct% of draws.
	n := 0
	for range 10000 {
		if inSample(30) {
			n++
		}
	}
	if n < 2500 || n > 3500 {
		t.Fatalf("inSample(30): %d/10000", n)
	}
	for range 1000 {
		if inSample(0) || !inSample(100) {
			t.Fatal("inSample bounds")
		}
	}
}
