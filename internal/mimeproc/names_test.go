package mimeproc

import (
	"slices"
	"strings"
	"testing"
)

func namedPart(cd, ct string) []byte {
	return crlf("From: a@ext.com\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"B\"\n\n" +
		"--B\nContent-Type: text/plain\n\nhello\n" +
		"--B\nContent-Type: " + ct + "\n" + cd + "\n\n<script>evil</script>\n--B--\n")
}

// A name in either header makes a part an attachment, and blocked-extension
// checks see every name variant.
func TestNameInEitherHeaderIsAttachment(t *testing.T) {
	blockHTA := func(n string) bool { return strings.HasSuffix(strings.ToLower(n), ".hta") }
	for _, tc := range []struct {
		cd, ct string
		names  []string
	}{
		// The reported case: empty disposition filename, name in Content-Type.
		{`Content-Disposition: inline; filename=""`, `text/plain; name="evil.hta"`, []string{"evil.hta"}},
		// A disposition filename that sanitises to nothing hides the
		// Content-Type name from Filename.
		{`Content-Disposition: inline; filename="."`, `text/plain; name="evil.hta"`, []string{"evil.hta"}},
		{`Content-Disposition: inline; filename="  "`, `text/plain; name="evil.hta"`, []string{"evil.hta"}},
		// Two different names: a client may use either.
		{`Content-Disposition: inline; filename="notes.txt"`, `text/plain; name="evil.hta"`, []string{"notes.txt", "evil.hta"}},
		// Strict and lenient readings of a repeated parameter differ.
		{`Content-Disposition: inline; filename="notes.txt"; filename="evil.hta"`, `text/plain`, nil},
		// A raw RFC 2231 value next to a plain one.
		{`Content-Disposition: inline; filename="notes.txt"; filename*=utf-8''evil%2Ehta`, `text/plain`, nil},
	} {
		raw := namedPart(tc.cd, tc.ct)
		root := mustParse(t, raw)
		p := root.Children[1]
		got := p.Filenames()
		if !slices.ContainsFunc(got, blockHTA) {
			t.Errorf("%s / %s: names %q miss evil.hta", tc.cd, tc.ct, got)
		}
		for _, n := range tc.names {
			if !slices.Contains(got, n) {
				t.Errorf("%s / %s: names %q miss %q", tc.cd, tc.ct, got, n)
			}
		}
		if !isAttachment(p, Options{}) {
			t.Errorf("%s / %s: not treated as an attachment", tc.cd, tc.ct)
		}
		res, out := rewrite(t, raw, Options{})
		if len(res.Attachments) != 1 || strings.Contains(out, "<script>") {
			t.Errorf("%s / %s: part not extracted (%d attachments)", tc.cd, tc.ct, len(res.Attachments))
		} else if !slices.ContainsFunc(res.Attachments[0].Names, blockHTA) {
			t.Errorf("%s / %s: Extracted.Names %q miss evil.hta", tc.cd, tc.ct, res.Attachments[0].Names)
		}
		// Signed passthrough is refused for a blocked name in any variant.
		signed := crlf("From: a@ext.com\nMIME-Version: 1.0\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha256; boundary=\"S\"\n\n" +
			"--S\n" + strings.SplitN(string(raw), "\r\n", 3)[2] +
			"--S\nContent-Type: application/pgp-signature\n\n-----BEGIN PGP SIGNATURE-----\n\niQ==\n-----END PGP SIGNATURE-----\n--S--\n")
		if res, _ := rewrite(t, signed, Options{SignedPassthrough: true, Blocked: blockHTA}); res.Skipped != "" {
			t.Errorf("%s / %s: signed passthrough despite blocked name", tc.cd, tc.ct)
		}
	}
	// A nameless inline text part stays a body.
	root := mustParse(t, namedPart("Content-Disposition: inline", "text/plain"))
	if n := root.Children[1].Filenames(); len(n) != 0 || isAttachment(root.Children[1], Options{}) {
		t.Fatalf("nameless inline text treated as attachment: %q", n)
	}
}

// A genuine detached signature is recognised only when every name it
// carries is a signature name.
func TestDetachedSignatureAllNames(t *testing.T) {
	sig := func(ct, cd string) *Part {
		raw := crlf("Content-Type: " + ct + "\n" + cd + "\n\n" + pgpSig + "\n")
		return mustParse(t, raw)
	}
	if !IsDetachedSignature(sig(`application/pgp-signature; name="signature.asc"`, `Content-Disposition: attachment; filename="signature.asc"`)) {
		t.Fatal("genuine signature not recognised")
	}
	if IsDetachedSignature(sig(`application/pgp-signature; name="evil.hta"`, `Content-Disposition: attachment; filename="signature.asc"`)) {
		t.Fatal("signature part also named evil.hta treated as a genuine signature")
	}
}
