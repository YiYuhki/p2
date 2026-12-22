package dlp

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/yiyuhki/p2/internal/mimeproc"
)

// der encodes one DER element (definite length).
func der(tag byte, content ...[]byte) []byte {
	c := bytes.Join(content, nil)
	var l []byte
	switch n := len(c); {
	case n < 0x80:
		l = []byte{byte(n)}
	case n < 0x100:
		l = []byte{0x81, byte(n)}
	default:
		l = []byte{0x82, byte(n >> 8), byte(n)}
	}
	return append(append([]byte{tag}, l...), c...)
}

func signedMessage(sigPart string) string {
	return "From: a@corp.example\nContent-Type: multipart/signed; protocol=\"x\"; boundary=\"S\"\n\n" +
		"--S\nContent-Type: text/plain\n\nhello\n--S\n" + sigPart + "--S--\n"
}

const sigRRNs = "주민번호 900101-1234567, 880202-2345678, 770303-1456789"

// Regression (M3): the content of a genuine detached signature was never
// scanned, but CMS certificates / CRLs / attributes and PGP subpackets can
// carry arbitrary data.
func TestGenuineSignatureContentScanned(t *testing.T) {
	// CMS SignedData, detached, whose "certificate" holds an OCTET STRING
	// with resident registration numbers.
	oidSignedData := []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02}
	oidData := []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01}
	cert := der(0x30, der(0x30, der(0x02, []byte{1}), der(0x04, []byte(sigRRNs))))
	sd := der(0x30,
		der(0x02, []byte{1}),
		der(0x31),
		der(0x30, der(0x06, oidData)),
		der(0xA0, cert),
		der(0x31, der(0x30, der(0x02, []byte{1}))))
	cms := der(0x30, der(0x06, oidSignedData), der(0xA0, sd))
	if !mimeproc.IsCMSDetachedSignature(cms) {
		t.Fatal("test CMS is not a genuine detached signature")
	}

	// PGP v4 signature packet whose hashed notation subpacket holds the
	// same text.
	val := []byte(sigRRNs)
	notation := append([]byte{20, 0x80, 0, 0, 0, 0, 4, byte(len(val) >> 8), byte(len(val))}, "note"...)
	notation = append(notation, val...)
	hashed := append([]byte{byte(len(notation))}, notation...)
	hashed = append(hashed, 5, 2, 0x65, 0x00, 0x00, 0x01) // creation time
	unhashed := []byte{9, 16, 1, 2, 3, 4, 5, 6, 7, 8}     // issuer
	body := []byte{4, 0x00, 1, 8, byte(len(hashed) >> 8), byte(len(hashed))}
	body = append(body, hashed...)
	body = append(body, 0, byte(len(unhashed)))
	body = append(body, unhashed...)
	body = append(body, 0xAB, 0xCD, 0x00, 0x08, 0x5A) // hash prefix, MPI
	if len(body) >= 192 {
		t.Fatal("test packet too long for a one-octet length")
	}
	pkt := append([]byte{0xC2, byte(len(body))}, body...)
	armor := "-----BEGIN PGP SIGNATURE-----\n\n" + base64.StdEncoding.EncodeToString(pkt) + "\n-----END PGP SIGNATURE-----\n"
	if !mimeproc.IsPGPDetachedSignature([]byte(armor)) {
		t.Fatal("test PGP packet is not a genuine detached signature")
	}

	for name, part := range map[string]string{
		"cms": "Content-Type: application/pkcs7-signature; name=smime.p7s\nContent-Transfer-Encoding: base64\n\n" +
			base64.StdEncoding.EncodeToString(cms) + "\n",
		"pgp": "Content-Type: application/pgp-signature; name=signature.asc\n\n" + armor,
	} {
		rep := scanRaw(t, signedMessage(part))
		if _, ok := ids(rep.Findings)["kr_rrn"]; !ok {
			t.Errorf("%s: data inside a genuine signature not found: %+v", name, rep)
		}
		if len(rep.Uninspectable) != 0 {
			t.Errorf("%s: genuine signature reported uninspectable: %v", name, rep.Uninspectable)
		}
	}

	// Real openssl / gpg signatures produce no findings.
	for name, part := range map[string]string{
		"openssl": "Content-Type: application/pkcs7-signature; name=smime.p7s\nContent-Transfer-Encoding: base64\n\n" +
			base64.StdEncoding.EncodeToString(readSigFixture(t, "smime-detached.p7s")) + "\n",
		"gpg": "Content-Type: application/pgp-signature; name=signature.asc\n\n" + string(readSigFixture(t, "pgp-detached.asc")),
	} {
		rep := scanRaw(t, signedMessage(part))
		if len(rep.Findings) != 0 || len(rep.Uninspectable) != 0 {
			t.Errorf("%s: genuine signature flagged: %+v", name, rep)
		}
	}
	if txt := mimeproc.SignatureText(cms); !strings.Contains(txt, "900101-1234567") {
		t.Errorf("SignatureText misses the OCTET STRING: %q", txt)
	}
}
