package mimeproc

import (
	"errors"
	"strings"
	"testing"
)

// Regression tests for quarantine escapes found in review (round 1). Each
// message used to reach the recipient with the dangerous part still inline.

const (
	exeB64     = "TVqQAAMAAAAEAAAA" // "MZ\x90\x00..." PE header
	pngB64     = "iVBORw0KGgo="     // PNG signature
	smimeSig   = "MIAGCSqGSIb3DQEHAqCAMIACAQEx"
	envelopedB = "MIAGCSqGSIb3DQEHA6CAMIACAQAx"
	pgpSig     = "-----BEGIN PGP SIGNATURE-----\n\niQEzBAEBCAAdFiEE\n-----END PGP SIGNATURE-----"
)

func names(res *Result) []string {
	var out []string
	for _, a := range res.Attachments {
		out = append(out, a.Filename)
	}
	return out
}

func hasName(res *Result, n string) bool {
	for _, a := range res.Attachments {
		if a.Filename == n {
			return true
		}
	}
	return false
}

// Finding 1: multipart/signed only looked at its first child.
func TestSignedExtraChildIsExtracted(t *testing.T) {
	raw := crlf(`From: a@ext.com
Content-Type: multipart/signed; protocol="application/pgp-signature"; micalg=pgp-sha256; boundary="S"

--S
Content-Type: text/plain

hello
--S
Content-Type: application/octet-stream; name="evil.exe"
Content-Transfer-Encoding: base64

` + exeB64 + `
--S--
`)
	for _, opts := range []Options{{}, {SignedPassthrough: true}} {
		res, out := rewrite(t, raw, opts)
		if !hasName(res, "evil.exe") || strings.Contains(out, exeB64) {
			t.Fatalf("opts %+v: evil.exe must be extracted, got %v\n%s", opts, names(res), out)
		}
		if res.Skipped != "" || !res.SignatureRemoved {
			t.Fatalf("opts %+v: malformed signed must be unwrapped, not passed: %+v", opts, res)
		}
	}
}

// Finding 1: a "signature" part that is really a named executable.
func TestSignedFakeSignaturePartIsExtracted(t *testing.T) {
	raw := crlf(`Content-Type: multipart/signed; protocol="application/pkcs7-signature"; boundary="S"

--S
Content-Type: text/plain

hello
--S
Content-Type: application/pkcs7-signature; name="evil.exe"
Content-Transfer-Encoding: base64

` + exeB64 + `
--S--
`)
	res, out := rewrite(t, raw, Options{SignedPassthrough: true})
	if res.Skipped != "" || strings.Contains(out, exeB64) || !hasName(res, "evil.exe") {
		t.Fatalf("fake signature must be extracted: %+v %v", res, names(res))
	}
}

func TestValidSignedStillPassesThrough(t *testing.T) {
	for _, sig := range []string{
		"Content-Type: application/pgp-signature; name=\"signature.asc\"\n\n" + pgpSig,
		"Content-Type: application/pkcs7-signature; name=smime.p7s\nContent-Transfer-Encoding: base64\n\n" + smimeSig,
	} {
		raw := crlf("Content-Type: multipart/signed; protocol=\"x\"; boundary=\"S\"\n\n--S\nContent-Type: text/plain\n\nhello\n--S\n" + sig + "\n--S--\n")
		res, _ := rewrite(t, raw, Options{SignedPassthrough: true})
		if res.Skipped != "signed" {
			t.Fatalf("genuine signed message should pass through: %+v", res)
		}
		// Without passthrough and with nothing to strip, the wrapper stays.
		res, out := rewrite(t, raw, Options{})
		if res.SignatureRemoved || !strings.Contains(out, "multipart/signed") {
			t.Fatalf("untouched signed message must keep its signature: %+v", res)
		}
	}
}

// Blocked filenames disable signed passthrough even inside the signed content.
func TestSignedPassthroughBlockedName(t *testing.T) {
	raw := crlf(`Content-Type: multipart/signed; protocol="application/pkcs7-signature"; boundary="S"

--S
Content-Type: multipart/mixed; boundary="M"

--M
Content-Type: text/plain

hi
--M
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="run.exe"
Content-Transfer-Encoding: base64

` + exeB64 + `
--M--
--S
Content-Type: application/pkcs7-signature; name=smime.p7s
Content-Transfer-Encoding: base64

` + smimeSig + `
--S--
`)
	blocked := func(n string) bool { return strings.HasSuffix(strings.ToLower(n), ".exe") }
	res, out := rewrite(t, raw, Options{SignedPassthrough: true, Blocked: blocked})
	if res.Skipped != "" || !hasName(res, "run.exe") || strings.Contains(out, exeB64) {
		t.Fatalf("blocked name must disable passthrough: %+v %v", res, names(res))
	}
}

// Finding 2: nested multipart/encrypted was kept uninspected, and a root
// multipart/encrypted let any children through.
func TestFakeEncryptedIsInspected(t *testing.T) {
	nested := crlf(`Content-Type: multipart/mixed; boundary="M"

--M
Content-Type: text/plain

hi
--M
Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="E"

--E
Content-Type: application/octet-stream; name="evil.exe"
Content-Transfer-Encoding: base64

` + exeB64 + `
--E--
--M--
`)
	res, out := rewrite(t, nested, Options{})
	if !hasName(res, "evil.exe") || strings.Contains(out, exeB64) {
		t.Fatalf("nested fake encrypted: evil.exe must be extracted, got %v", names(res))
	}
	if _, err := Extract(mustParse(t, nested), Options{EncryptedReject: true}); !errors.Is(err, ErrEncrypted) {
		t.Fatalf("EncryptedReject must apply at every depth, got %v", err)
	}

	root := crlf(`Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="E"

--E
Content-Type: text/plain

innocent
--E
Content-Type: application/x-msdownload; name="evil.exe"
Content-Transfer-Encoding: base64

` + exeB64 + `
--E--
`)
	res, out = rewrite(t, root, Options{})
	if res.Skipped != "" || !hasName(res, "evil.exe") || strings.Contains(out, exeB64) {
		t.Fatalf("root fake encrypted must be processed: %+v %v", res, names(res))
	}
}

func TestValidEncryptedPassesThrough(t *testing.T) {
	pgp := crlf(`Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="E"

--E
Content-Type: application/pgp-encrypted

Version: 1
--E
Content-Type: application/octet-stream; name="encrypted.asc"

-----BEGIN PGP MESSAGE-----

hQEMA1234
-----END PGP MESSAGE-----
--E--
`)
	if res, _ := rewrite(t, pgp, Options{}); res.Skipped != "encrypted" {
		t.Fatalf("valid PGP/MIME should pass: %+v", res)
	}
	// Blocked name on the data part disables passthrough.
	evil := []byte(strings.Replace(string(pgp), "encrypted.asc", "encrypted.exe", 1))
	blocked := func(n string) bool { return strings.HasSuffix(n, ".exe") }
	if res, _ := rewrite(t, evil, Options{Blocked: blocked}); res.Skipped != "" || !hasName(res, "encrypted.exe") {
		t.Fatalf("blocked name must disable encrypted passthrough: %+v", res)
	}
	// Opaque signed-data is not encrypted: it is processed (extracted).
	signedData := crlf("Content-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n\n" + smimeSig + "\n")
	if res, _ := rewrite(t, signedData, Options{}); res.Skipped != "" || len(res.Attachments) != 1 {
		t.Fatalf("signed-data must not pass as encrypted: %+v", res)
	}
	// pkcs7-mime whose body is not enveloped-data.
	fake := crlf("Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n\n" + exeB64 + "\n")
	if res, _ := rewrite(t, fake, Options{}); res.Skipped != "" {
		t.Fatalf("non-CMS body must not pass as encrypted: %+v", res)
	}
	env := crlf("Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n\n" + envelopedB + "\n")
	if res, _ := rewrite(t, env, Options{}); res.Skipped != "encrypted" {
		t.Fatalf("enveloped-data should pass: %+v", res)
	}
}

// Finding 3: keep_inline_images kept any image/* with a Content-ID.
func TestInlineImageMustBeGenuine(t *testing.T) {
	part := func(ct, body string) []byte {
		return crlf(`Content-Type: multipart/related; boundary="R"

--R
Content-Type: text/html

<img src="cid:x">
--R
Content-Type: ` + ct + `
Content-ID: <x>
Content-Transfer-Encoding: base64

` + body + `
--R--
`)
	}
	for name, raw := range map[string][]byte{
		"exe name":       part(`image/png; name="evil.exe"`, pngB64),
		"wrong magic":    part(`image/png`, exeB64),
		"svg":            part(`image/svg+xml`, "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4="),
		"jpeg says png":  part(`image/jpeg; name="a.jpg"`, pngB64),
		"non-raster ext": part(`image/png; name="a.html"`, pngB64),
	} {
		res, _ := rewrite(t, raw, Options{KeepInlineImages: true})
		if len(res.Attachments) != 1 {
			t.Errorf("%s: must be extracted, got %v", name, names(res))
		}
	}
	for name, raw := range map[string][]byte{
		"nameless png": part(`image/png`, pngB64),
		"named png":    part(`image/png; name="logo.png"`, pngB64),
	} {
		if res, _ := rewrite(t, raw, Options{KeepInlineImages: true}); len(res.Attachments) != 0 {
			t.Errorf("%s: genuine inline image should be kept, got %v", name, names(res))
		}
	}
}

// Finding 5: message/partial and message/external-body passed through.
func TestMessageTypesExtracted(t *testing.T) {
	for _, mt := range []string{
		`message/partial; id="abc"; number=1; total=2`,
		`message/external-body; access-type=URL; URL="http://evil.example/x.exe"`,
		`message/news`,
	} {
		raw := crlf("Content-Type: multipart/mixed; boundary=\"M\"\n\n--M\nContent-Type: text/plain\n\nhi\n--M\nContent-Type: " + mt + "\n\nContent-Type: application/octet-stream\n\nMZ\n--M--\n")
		if res, _ := rewrite(t, raw, Options{}); len(res.Attachments) != 1 {
			t.Errorf("%s must be extracted, got %v", mt, names(res))
		}
	}
	dsn := crlf("Content-Type: multipart/report; report-type=delivery-status; boundary=\"M\"\n\n--M\nContent-Type: text/plain\n\nbounce\n--M\nContent-Type: message/delivery-status\n\nReporting-MTA: dns; x\n--M--\n")
	if res, _ := rewrite(t, dsn, Options{}); len(res.Attachments) != 0 {
		t.Errorf("delivery-status reports stay inline, got %v", names(res))
	}
}

// Finding 5: duplicate Content-* headers were first-wins; clients that take
// the last one saw an attachment we never inspected.
func TestConflictingContentHeaders(t *testing.T) {
	raw := crlf(`Content-Type: multipart/mixed; boundary="M"

--M
Content-Type: text/plain

hi
--M
Content-Type: text/plain
Content-Type: application/x-msdownload; name="evil.exe"
Content-Transfer-Encoding: base64

` + exeB64 + `
--M--
`)
	res, out := rewrite(t, raw, Options{})
	if len(res.Attachments) != 1 || res.Attachments[0].Filename != "ambiguous-part.eml" || strings.Contains(out, exeB64) {
		t.Fatalf("conflicting part must be quarantined whole: %v", names(res))
	}
	if !strings.Contains(string(res.Attachments[0].Data), "evil.exe") {
		t.Fatal("quarantined entity must keep its headers")
	}
	// Identical duplicates are not a conflict.
	same := crlf("Content-Type: multipart/mixed; boundary=\"M\"\n\n--M\nContent-Type: text/plain\nContent-Type: text/plain\n\nhi\n--M--\n")
	if res, _ := rewrite(t, same, Options{}); len(res.Attachments) != 0 {
		t.Fatalf("identical duplicates must not be quarantined: %v", names(res))
	}
	// At the top level the whole message must be quarantined by the caller.
	top := crlf("Content-Type: text/plain\nContent-Disposition: inline\nContent-Disposition: attachment; filename=evil.exe\n\nMZ\n")
	if _, err := Extract(mustParse(t, top), Options{}); !errors.Is(err, ErrConflictingHeaders) {
		t.Fatalf("top-level conflict: want ErrConflictingHeaders, got %v", err)
	}
}
