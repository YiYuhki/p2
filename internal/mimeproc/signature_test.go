package mimeproc

import (
	_ "embed"
	"encoding/base64"
	"strings"
	"testing"
)

// Genuine signatures made with openssl (cms -sign, EC P-256 self-signed
// certificate) and gpg (ed25519 key) over a small text part.
var (
	//go:embed testdata/smime-detached.p7s
	smimeDetachedDER []byte
	//go:embed testdata/smime-opaque.p7m
	smimeOpaqueDER []byte // signed-data with the content embedded (DER)
	//go:embed testdata/smime-opaque-ber.p7m
	smimeOpaqueBER []byte // the same, streamed BER with indefinite lengths
	//go:embed testdata/pgp-detached.asc
	pgpDetachedArmor string
	//go:embed testdata/pgp-signed-message.asc
	pgpSignedMessageArmor string // one-pass signature + literal data + signature
)

var (
	smimeSig = wrap76(base64.StdEncoding.EncodeToString(smimeDetachedDER))
	pgpSig   = strings.TrimSpace(pgpDetachedArmor)
)

func wrap76(s string) string {
	var b strings.Builder
	for len(s) > 76 {
		b.WriteString(s[:76] + "\n")
		s = s[76:]
	}
	b.WriteString(s)
	return b.String()
}

// indefinite re-encodes the outer element of der with the BER
// indefinite-length form.
func indefinite(t *testing.T, der []byte) []byte {
	t.Helper()
	_, length, hdr, indef, ok := berHeader(der)
	if !ok || indef || hdr+length != len(der) {
		t.Fatal("indefinite: not a definite-length element")
	}
	out := append([]byte{der[0], 0x80}, der[hdr:]...)
	return append(out, 0, 0)
}

// armorAs ASCII-armors data under the given label with a CRC-24.
func armorAs(label string, data []byte) string {
	c := crc24(data)
	sum := base64.StdEncoding.EncodeToString([]byte{byte(c >> 16), byte(c >> 8), byte(c)})
	return "-----BEGIN PGP " + label + "-----\n\n" + wrap76(base64.StdEncoding.EncodeToString(data)) +
		"\n=" + sum + "\n-----END PGP " + label + "-----\n"
}

// Regression (M1): any DER SEQUENCE (first byte 0x30) passed as a CMS
// signature and any PGP SIGNATURE armor header as a PGP signature.
func TestIsCMSDetachedSignature(t *testing.T) {
	if !IsCMSDetachedSignature(smimeDetachedDER) {
		t.Fatal("genuine detached DER signature rejected")
	}
	// The same signature with the ContentInfo and its [0] in BER
	// indefinite-length form.
	ci := smimeDetachedDER
	_, _, hdr, _, _ := berHeader(ci)
	const oidLen = 11 // 06 09 <signedData>
	ber := append([]byte{0x30, 0x80}, ci[hdr:hdr+oidLen]...)
	ber = append(append(ber, indefinite(t, ci[hdr+oidLen:])...), 0, 0)
	if !IsCMSDetachedSignature(ber) {
		t.Fatal("genuine detached BER signature rejected")
	}

	fakes := map[string][]byte{
		"opaque DER":    smimeOpaqueDER,
		"opaque BER":    smimeOpaqueBER,
		"trailing data": append(append([]byte{}, smimeDetachedDER...), []byte("900101-1234567")...),
		"truncated":     smimeDetachedDER[:len(smimeDetachedDER)-1],
		"text":          []byte("0 주민번호 900101-1234567"),
		"empty":         {0x30, 0x00},
		"enveloped":     {0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03, 0xa0, 0x00},
		// signed-data with only a version and an empty SET (no
		// encapContentInfo, no signerInfos).
		"skeleton": {0x30, 0x16, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
			0xa0, 0x09, 0x30, 0x07, 0x02, 0x01, 0x01, 0x31, 0x00, 0x31, 0x00},
	}
	for name, b := range fakes {
		if IsCMSDetachedSignature(b) {
			t.Errorf("%s accepted as a detached CMS signature", name)
		}
	}
}

func TestIsPGPDetachedSignature(t *testing.T) {
	if !IsPGPDetachedSignature([]byte(pgpDetachedArmor)) {
		t.Fatal("genuine detached PGP signature rejected")
	}
	if !IsPGPDetachedSignature([]byte(strings.ReplaceAll(pgpDetachedArmor, "\n", "\r\n"))) {
		t.Fatal("genuine CRLF PGP signature rejected")
	}
	signedMsg, ok := Dearmor([]byte(pgpSignedMessageArmor))
	if !ok {
		t.Fatal("fixture: dearmor signed message")
	}
	sigData, ok := dearmor([]byte(pgpDetachedArmor), armorSignatureBegin, armorSignatureEnd)
	if !ok {
		t.Fatal("fixture: dearmor signature")
	}
	literal := append([]byte{0xC0 | 11, 22, 'b', 0}, []byte("\x00\x00\x00\x00900101-1234567\n")...)
	lines := strings.Split(strings.TrimSpace(pgpDetachedArmor), "\n")
	crcLine := len(lines) - 2
	wrong := []byte(lines[crcLine])
	wrong[1] ^= 1
	lines[crcLine] = string(wrong)
	badCRC := strings.Join(lines, "\n")

	fakes := map[string]string{
		"text":          "-----BEGIN PGP SIGNATURE-----\n\n주민번호 900101-1234567\n-----END PGP SIGNATURE-----\n",
		"signed msg":    armorAs("SIGNATURE", signedMsg),
		"literal":       armorAs("SIGNATURE", literal),
		"sig+literal":   armorAs("SIGNATURE", append(append([]byte{}, sigData...), literal...)),
		"bad crc":       badCRC,
		"text before":   "주민번호 900101-1234567\n" + pgpDetachedArmor,
		"text after":    pgpDetachedArmor + "주민번호 900101-1234567\n",
		"two blocks":    pgpDetachedArmor + pgpDetachedArmor,
		"message label": armorAs("MESSAGE", sigData),
	}
	for name, b := range fakes {
		if IsPGPDetachedSignature([]byte(b)) {
			t.Errorf("%s accepted as a detached PGP signature", name)
		}
	}
}

// A forged signature part in multipart/signed is not trusted inbound: the
// message is not passed through as signed, the wrapper is dropped and the
// "signature" is handled as an ordinary attachment.
func TestForgedSignatureNotTrustedInbound(t *testing.T) {
	forged := map[string]string{
		"cms": "Content-Type: application/pkcs7-signature; name=smime.p7s\nContent-Transfer-Encoding: base64\n\n" +
			wrap76(base64.StdEncoding.EncodeToString(smimeOpaqueDER)),
		"cms-text": "Content-Type: application/pkcs7-signature; name=smime.p7s\n\n0 주민번호 900101-1234567",
		"pgp":      "Content-Type: application/pgp-signature; name=signature.asc\n\n-----BEGIN PGP SIGNATURE-----\n\n주민번호 900101-1234567\n-----END PGP SIGNATURE-----",
	}
	for name, sig := range forged {
		raw := crlf("Content-Type: multipart/signed; protocol=\"x\"; boundary=\"S\"\n\n--S\nContent-Type: text/plain\n\nhello\n--S\n" + sig + "\n--S--\n")
		res, out := rewrite(t, raw, Options{SignedPassthrough: true})
		if res.Skipped != "" || !res.SignatureRemoved {
			t.Errorf("%s: forged signature trusted: %+v", name, res)
		}
		if len(res.Attachments) != 1 || strings.Contains(out, "900101") {
			t.Errorf("%s: forged signature part must be extracted as an attachment: %v", name, names(res))
		}
	}
	// The genuine ones pass (see TestValidSignedStillPassesThrough).
}
