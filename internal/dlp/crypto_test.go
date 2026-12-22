package dlp

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/base64"
	"strings"
	"testing"
)

// ---- fixtures: structurally valid encrypted blobs ----

func smimeContentInfo(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	inner, err := asn1.Marshal(struct {
		Version int
		Recips  asn1.RawValue
	}{0, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: []byte{}}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{oid, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var (
	oidEnveloped     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidAuthEnveloped = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23}
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

func pgpPkt(tag byte, body []byte) []byte {
	return append([]byte{0xC0 | tag, byte(len(body))}, body...)
}

// pgpEncrypted is a PKESK (v3) + SEIPD (v1) OpenPGP message.
func pgpEncrypted() []byte {
	pkesk := append([]byte{3, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 8}, bytes.Repeat([]byte{0xAA}, 32)...)
	seipd := append([]byte{1}, bytes.Repeat([]byte{0x5C}, 64)...)
	return append(pgpPkt(1, pkesk), pgpPkt(18, seipd)...)
}

func crc24(b []byte) uint32 {
	c := uint32(0xB704CE)
	for _, x := range b {
		c ^= uint32(x) << 16
		for range 8 {
			if c <<= 1; c&0x1000000 != 0 {
				c ^= 0x1864CFB
			}
		}
	}
	return c & 0xFFFFFF
}

func pgpArmor(data []byte) string {
	c := crc24(data)
	return "-----BEGIN PGP MESSAGE-----\n\n" + base64.StdEncoding.EncodeToString(data) + "\n=" +
		base64.StdEncoding.EncodeToString([]byte{byte(c >> 16), byte(c >> 8), byte(c)}) + "\n-----END PGP MESSAGE-----"
}

func scanRaw(t *testing.T, raw string) *Report {
	t.Helper()
	return newScanner(t).ScanMessage(context.Background(), []byte(strings.ReplaceAll(raw, "\n", "\r\n")))
}

// Regression (H1): outbound DLP scanned the armor of PGP-encrypted mail as
// text (allow, no event) and reported S/MIME enveloped-data as merely
// uninspectable. Both are now Encrypted so dlp.actions.encrypted applies.
func TestEncryptedMailReportedAsEncrypted(t *testing.T) {
	armored := pgpArmor(pgpEncrypted())
	envB64 := base64.StdEncoding.EncodeToString(smimeContentInfo(t, oidEnveloped))
	authB64 := base64.StdEncoding.EncodeToString(smimeContentInfo(t, oidAuthEnveloped))
	cases := map[string]string{
		"pgp/mime": `From: a@corp.example
Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="E"

--E
Content-Type: application/pgp-encrypted

Version: 1
--E
Content-Type: application/octet-stream; name="encrypted.asc"

` + armored + `
--E--
`,
		"inline pgp": "From: a@corp.example\nContent-Type: text/plain\n\nHi,\n\n" + armored + "\n",
		"binary gpg attachment": `From: a@corp.example
Content-Type: multipart/mixed; boundary="M"

--M
Content-Type: text/plain

see file
--M
Content-Type: application/octet-stream; name="data.gpg"
Content-Disposition: attachment; filename="data.gpg"
Content-Transfer-Encoding: base64

` + base64.StdEncoding.EncodeToString(pgpEncrypted()) + `
--M--
`,
		"asc attachment pgp-encrypted type": `From: a@corp.example
Content-Type: multipart/mixed; boundary="M"

--M
Content-Type: application/pgp-encrypted; name="data.asc"
Content-Disposition: attachment; filename="data.asc"

` + armored + `
--M--
`,
		"smime enveloped": "From: a@corp.example\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\n" +
			"Content-Transfer-Encoding: base64\n\n" + envB64 + "\n",
		"smime authEnveloped": "From: a@corp.example\nContent-Type: application/pkcs7-mime; smime-type=authEnveloped-data; name=smime.p7m\n" +
			"Content-Transfer-Encoding: base64\n\n" + authB64 + "\n",
		"p7m attachment": `From: a@corp.example
Content-Type: multipart/mixed; boundary="M"

--M
Content-Type: application/octet-stream; name="report.p7m"
Content-Disposition: attachment; filename="report.p7m"
Content-Transfer-Encoding: base64

` + envB64 + `
--M--
`,
	}
	for name, raw := range cases {
		rep := scanRaw(t, raw)
		if !rep.HasEncrypted() {
			t.Errorf("%s: want Encrypted, got %+v", name, rep)
		}
		if len(rep.Uninspectable) != 0 {
			t.Errorf("%s: unexpected Uninspectable %v", name, rep.Uninspectable)
		}
	}

	// Armor whose packets are readable (literal data) is not encrypted, and
	// cannot be read as text either: uninspectable, never silently clean.
	lit := pgpArmor(pgpPkt(11, []byte("b\x00\x00\x00\x00\x00secret")))
	rep := scanRaw(t, "From: a@corp.example\nContent-Type: text/plain\n\n"+lit+"\n")
	if rep.HasEncrypted() || len(rep.Uninspectable) == 0 {
		t.Fatalf("literal-data armor: want uninspectable, got %+v", rep)
	}
	// opaque signed-data is not encrypted.
	sd := base64.StdEncoding.EncodeToString(smimeContentInfo(t, oidSignedData))
	rep = scanRaw(t, "From: a@corp.example\nContent-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n\n"+sd+"\n")
	if rep.HasEncrypted() {
		t.Fatalf("signed-data must not be reported encrypted: %+v", rep)
	}
}

// Regression (M5): every S/MIME-signed outbound message was flagged
// uninspectable because the detached signature part is binary.
func TestDetachedSignaturesNotUninspectable(t *testing.T) {
	for name, sig := range map[string]string{
		"smime": "Content-Type: application/pkcs7-signature; name=smime.p7s\nContent-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=smime.p7s\n\n" +
			base64.StdEncoding.EncodeToString(smimeContentInfo(t, oidSignedData)) + "\n",
		"x-smime": "Content-Type: application/x-pkcs7-signature; name=smime.p7s\nContent-Transfer-Encoding: base64\n\n" +
			base64.StdEncoding.EncodeToString(smimeContentInfo(t, oidSignedData)) + "\n",
		"pgp": "Content-Type: application/pgp-signature; name=signature.asc\n\n-----BEGIN PGP SIGNATURE-----\n\niQEzBAEBCAAdFiEE\n-----END PGP SIGNATURE-----\n",
	} {
		raw := `From: a@corp.example
Content-Type: multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="S"

--S
Content-Type: text/plain

주민번호 900101-1234567
--S
` + sig + `--S--
`
		rep := scanRaw(t, raw)
		if len(rep.Uninspectable) != 0 || rep.HasEncrypted() {
			t.Errorf("%s: signed message flagged: %+v", name, rep)
		}
		if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
			t.Errorf("%s: signed content not scanned", name)
		}
	}
	// A binary blob in the signature slot that is too large is still
	// inspected (and reported as an unknown format).
	big := base64.StdEncoding.EncodeToString(append([]byte{0x30}, bytes.Repeat([]byte{0x01}, 70<<10)...))
	raw := "From: a@corp.example\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=\"S\"\n\n--S\nContent-Type: text/plain\n\nhi\n--S\n" +
		"Content-Type: application/pkcs7-signature; name=smime.p7s\nContent-Transfer-Encoding: base64\n\n" + big + "\n--S--\n"
	if rep := scanRaw(t, raw); len(rep.Uninspectable) == 0 {
		t.Fatal("oversized signature part must not be exempt")
	}
}

// Regression (M1): DLP used the first of duplicate Content-* fields, so a
// part declared 7bit then base64 (the recipient's client may decode it) was
// scanned as harmless base64 text.
func TestConflictingContentHeadersScannedEveryWay(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("주민번호 900101-1234567\n"))
	raw := `From: a@corp.example
Content-Type: multipart/mixed; boundary="M"

--M
Content-Type: text/plain
Content-Transfer-Encoding: 7bit
Content-Transfer-Encoding: base64

` + secret + `
--M--
`
	rep := scanRaw(t, raw)
	if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
		t.Fatalf("base64 interpretation not scanned: %+v", rep)
	}
	if len(rep.Uninspectable) == 0 {
		t.Fatal("ambiguous part must be reported uninspectable")
	}

	// Conflicting Content-Type on the root: text/plain vs a multipart whose
	// parts only the second interpretation reveals.
	raw = `From: a@corp.example
Content-Type: text/plain
Content-Type: multipart/mixed; boundary="X"

--X
Content-Type: text/plain
Content-Transfer-Encoding: base64

` + secret + `
--X--
`
	rep = scanRaw(t, raw)
	if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
		t.Fatalf("multipart interpretation not scanned: %+v", rep)
	}
	if len(rep.Uninspectable) == 0 {
		t.Fatal("ambiguous root must be reported uninspectable")
	}

	// Identical duplicates are not ambiguous.
	rep = scanRaw(t, "From: a@corp.example\nContent-Type: text/plain\nContent-Type: text/plain\n\nhello\n")
	if len(rep.Uninspectable) != 0 {
		t.Fatalf("identical duplicates flagged: %v", rep.Uninspectable)
	}
}
