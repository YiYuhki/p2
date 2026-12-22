package mimeproc

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"strings"
	"testing"
)

// ---- fixtures: structurally valid encrypted blobs ----

// cmsContentInfo builds a DER ContentInfo {contentType, [0] EXPLICIT SEQUENCE}.
func cmsContentInfo(t testing.TB, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	inner, err := asn1.Marshal(struct {
		Version int
		Recips  asn1.RawValue
	}{0, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: []byte{}}})
	if err != nil {
		t.Fatal(err)
	}
	return contentInfo(t, oid, inner)
}

// contentInfo wraps content as ContentInfo {oid, [0] EXPLICIT content}.
func contentInfo(t testing.TB, oid asn1.ObjectIdentifier, content []byte) []byte {
	t.Helper()
	b, err := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{oid, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: content}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// berIndefinite re-encodes a DER ContentInfo with an indefinite-length
// outer SEQUENCE, as some S/MIME clients produce.
func berIndefinite(der []byte) []byte {
	_, _, hdr, _, _ := berHeader(der)
	out := append([]byte{0x30, 0x80}, der[hdr:]...)
	return append(out, 0, 0)
}

func pgpNewPacket(tag byte, body []byte) []byte {
	if len(body) >= 192 {
		panic("fixture packet too long")
	}
	return append([]byte{0xC0 | tag, byte(len(body))}, body...)
}

// pgpEncryptedBinary is a PKESK (v3) followed by a SEIPD (v1) packet.
func pgpEncryptedBinary() []byte {
	pkesk := append([]byte{3, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 8}, bytes.Repeat([]byte{0xAA}, 32)...)
	seipd := append([]byte{1}, bytes.Repeat([]byte{0x5C}, 64)...)
	return append(pgpNewPacket(1, pkesk), pgpNewPacket(18, seipd)...)
}

func armor(data []byte) string {
	c := crc24(data)
	return armorCRC(data, base64.StdEncoding.EncodeToString([]byte{byte(c >> 16), byte(c >> 8), byte(c)}))
}

func armorCRC(data []byte, crc string) string {
	enc := base64.StdEncoding.EncodeToString(data)
	var sb strings.Builder
	sb.WriteString(armorMessageBegin + "\nVersion: test\n\n")
	for len(enc) > 64 {
		sb.WriteString(enc[:64] + "\n")
		enc = enc[64:]
	}
	sb.WriteString(enc + "\n=" + crc + "\n" + armorMessageEnd)
	return sb.String()
}

func envelopedB64(t testing.TB) string {
	return base64.StdEncoding.EncodeToString(cmsContentInfo(t, oidEnvelopedData))
}

// ---- unit tests ----

func TestIsSMIMEEnveloped(t *testing.T) {
	env := cmsContentInfo(t, oidEnvelopedData)
	auth := cmsContentInfo(t, oidAuthEnvelopedData)
	signed := cmsContentInfo(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})
	for name, c := range map[string]struct {
		b    []byte
		want bool
	}{
		"enveloped":      {env, true},
		"authEnveloped":  {auth, true},
		"ber indefinite": {berIndefinite(env), true},
		"signed-data":    {signed, false},
		"truncated":      {env[:len(env)-3], false},
		"trailing data":  {append(append([]byte{}, env...), 'X'), false},
		// The OID appears early but is not the first element of the
		// outer SEQUENCE (it sits inside an INTEGER-led sequence).
		"oid not first": {func() []byte {
			b, _ := asn1.Marshal(struct {
				N   int
				OID asn1.ObjectIdentifier
				C   asn1.RawValue
			}{1, oidEnvelopedData, asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: []byte{0x30, 0}}})
			return b
		}(), false},
		"old truncated fixture": {func() []byte {
			b, _ := base64.StdEncoding.DecodeString("MIAGCSqGSIb3DQEHA6CAMIACAQAx")
			return b
		}(), false},
		"not der": {[]byte("MZ\x90\x00"), false},
	} {
		if got := IsSMIMEEnveloped(c.b); got != c.want {
			t.Errorf("%s: got %v want %v", name, got, c.want)
		}
	}
}

func TestClassifyPGP(t *testing.T) {
	enc := pgpEncryptedBinary()
	literal := pgpNewPacket(11, []byte("b\x00\x00\x00\x00\x00secret plaintext"))
	compressed := pgpNewPacket(8, []byte{1, 0x2B, 0x49, 0x2D})
	onePass := pgpNewPacket(4, []byte{3, 0, 8, 1, 1, 2, 3, 4, 5, 6, 7, 8, 1})
	seipdOnly := pgpNewPacket(18, append([]byte{1}, bytes.Repeat([]byte{1}, 40)...))
	trailing := append(append([]byte{}, enc...), literal...)
	badArmor := armorCRC(enc, "AAAA") // wrong checksum
	skesk := append(pgpNewPacket(3, []byte{4, 9, 3, 2, 1, 2, 3, 4, 5, 6, 7, 8, 96}), pgpNewPacket(18, append([]byte{1}, make([]byte, 30)...))...)
	for name, c := range map[string]struct {
		b    []byte
		want PGPKind
	}{
		"armored encrypted":    {[]byte(armor(enc)), PGPEncrypted},
		"binary encrypted":     {enc, PGPEncrypted},
		"skesk":                {[]byte(armor(skesk)), PGPEncrypted},
		"armored literal":      {[]byte(armor(literal)), PGPOther},
		"armored compressed":   {[]byte(armor(compressed)), PGPOther},
		"armored one-pass sig": {[]byte(armor(onePass)), PGPOther},
		"seipd without esk":    {[]byte(armor(seipdOnly)), PGPOther},
		"literal after seipd":  {[]byte(armor(trailing)), PGPOther},
		"bad crc":              {[]byte(badArmor), PGPOther},
		"garbage armor":        {[]byte(armorMessageBegin + "\n\nhQEMA1234\n" + armorMessageEnd), PGPOther},
		"plain text":           {[]byte("hello world"), PGPNone},
	} {
		if got := ClassifyPGP(c.b); got != c.want {
			t.Errorf("%s: got %v want %v", name, got, c.want)
		}
	}
}

// Regression (M3): encrypted passthrough accepted forged structures — an
// S/MIME blob that only mentioned the enveloped-data OID somewhere in its
// first bytes, and a PGP/MIME data part that merely started with the armor
// line. Such parts are now inspected (extracted) like any other.
func TestForgedEncryptedNotPassedThrough(t *testing.T) {
	// signed-data whose content happens to embed the enveloped-data OID.
	forgedDER := contentInfo(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2},
		append([]byte{0x30, 11}, mustOID(t, oidEnvelopedData)...))
	forged := crlf("Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n\n" +
		base64.StdEncoding.EncodeToString(forgedDER) + "\n")
	if res, _ := rewrite(t, forged, Options{}); res.Skipped != "" || len(res.Attachments) != 1 {
		t.Fatalf("forged S/MIME must be inspected: %+v", res)
	}

	pgpMIME := func(armored string) []byte {
		return crlf(`Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="E"

--E
Content-Type: application/pgp-encrypted

Version: 1
--E
Content-Type: application/octet-stream; name="encrypted.asc"

` + armored + `
--E--
`)
	}
	literal := pgpNewPacket(11, []byte("b\x00\x00\x00\x00\x00MZ payload in the clear"))
	if res, _ := rewrite(t, pgpMIME(armor(literal)), Options{}); res.Skipped != "" || len(res.Attachments) == 0 {
		t.Fatalf("literal-data PGP must be inspected: %+v", res)
	}
	if res, _ := rewrite(t, pgpMIME(armorMessageBegin+"\n\nhQEMA1234\n"+armorMessageEnd), Options{}); res.Skipped != "" {
		t.Fatalf("garbage armor must be inspected: %+v", res)
	}
	if res, _ := rewrite(t, pgpMIME(armor(pgpEncryptedBinary())), Options{}); res.Skipped != "encrypted" {
		t.Fatalf("genuine PGP/MIME must pass: %+v", res)
	}
	ber := crlf("Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n\n" +
		base64.StdEncoding.EncodeToString(berIndefinite(cmsContentInfo(t, oidEnvelopedData))) + "\n")
	if res, _ := rewrite(t, ber, Options{}); res.Skipped != "encrypted" {
		t.Fatalf("BER enveloped-data must pass: %+v", res)
	}
}

func mustOID(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	b, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Regression (M4): a blocked file inside an attached message/rfc822 did not
// disable signed passthrough, because the attached message was treated as a
// leaf.
func TestSignedPassthroughBlockedInsideAttachedMessage(t *testing.T) {
	inner := "From: x@ext.com\nContent-Type: multipart/mixed; boundary=\"I\"\n\n--I\nContent-Type: text/plain\n\nhi\n--I\n" +
		"Content-Type: application/octet-stream; name=\"evil.exe\"\nContent-Disposition: attachment; filename=\"evil.exe\"\nContent-Transfer-Encoding: base64\n\n" +
		exeB64 + "\n--I--\n"
	nested := "From: y@ext.com\nContent-Type: message/rfc822\n\n" + inner
	raw := crlf(`From: a@ext.com
Content-Type: multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="S"

--S
Content-Type: multipart/mixed; boundary="M"

--M
Content-Type: text/plain

see attached
--M
Content-Type: message/rfc822

` + nested + `
--M--
--S
Content-Type: application/pkcs7-signature; name=smime.p7s
Content-Transfer-Encoding: base64

` + smimeSig + `
--S--
`)
	blocked := func(n string) bool { return strings.HasSuffix(n, ".exe") }
	res, _ := rewrite(t, raw, Options{SignedPassthrough: true, Blocked: blocked})
	if res.Skipped != "" {
		t.Fatalf("blocked file in nested message must disable signed passthrough: %+v", res)
	}
	clean := []byte(strings.ReplaceAll(string(raw), "evil.exe", "notes.txt"))
	if res, _ := rewrite(t, clean, Options{SignedPassthrough: true, Blocked: blocked}); res.Skipped != "signed" {
		t.Fatalf("clean signed message should still pass: %+v", res)
	}
}
