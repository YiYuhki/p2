package mimeproc

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"strings"
)

// This file holds the structural checks that decide whether a blob really is
// an encrypted S/MIME or OpenPGP message. Both the inbound rewriter
// (encrypted passthrough) and the outbound DLP scanner (encrypted policy)
// rely on them, so a label or a magic string alone is never enough: a forged
// "encrypted" part carrying readable data must be inspected like any other.

var (
	oidEnvelopedData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidAuthEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23}
)

// berHeader reads one BER/DER identifier+length header. indefinite is set
// for the BER indefinite-length form (0x80), in which case length is -1.
func berHeader(b []byte) (tag byte, length, hdr int, indefinite, ok bool) {
	if len(b) < 2 || b[0]&0x1f == 0x1f { // high tag numbers never occur here
		return 0, 0, 0, false, false
	}
	tag = b[0]
	l := b[1]
	switch {
	case l < 0x80:
		return tag, int(l), 2, false, true
	case l == 0x80:
		return tag, -1, 2, true, true
	}
	n := int(l & 0x7f)
	if n > 4 || len(b) < 2+n {
		return 0, 0, 0, false, false
	}
	length = 0
	for _, c := range b[2 : 2+n] {
		length = length<<8 | int(c)
	}
	if length < 0 {
		return 0, 0, 0, false, false
	}
	return tag, length, 2 + n, false, true
}

// IsSMIMEEnveloped reports whether b (the decoded body of a part) is a CMS
// ContentInfo whose contentType is enveloped-data or authEnveloped-data:
// an outer SEQUENCE whose very first element is that OID, followed by the
// [0] EXPLICIT content. Searching the first bytes for the OID is not
// enough: it would accept a signed-data or arbitrary blob that merely
// mentions the OID.
func IsSMIMEEnveloped(b []byte) bool {
	tag, length, hdr, indef, ok := berHeader(b)
	if !ok || tag != 0x30 {
		return false
	}
	inner := b[hdr:]
	if indef {
		// BER indefinite length: the encoding ends with end-of-contents.
		if len(inner) < 2 || !bytes.HasSuffix(inner, []byte{0, 0}) {
			return false
		}
		inner = inner[:len(inner)-2]
	} else {
		if length != len(inner) { // no truncation, no trailing data
			return false
		}
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(inner, &oid)
	if err != nil || !(oid.Equal(oidEnvelopedData) || oid.Equal(oidAuthEnvelopedData)) {
		return false
	}
	ctag, clen, chdr, cindef, ok := berHeader(rest)
	if !ok || ctag != 0xA0 { // [0] EXPLICIT, constructed
		return false
	}
	if !cindef && chdr+clen != len(rest) {
		return false
	}
	// The content itself is an EnvelopedData / AuthEnvelopedData SEQUENCE.
	stag, _, _, _, ok := berHeader(rest[chdr:])
	return ok && stag == 0x30
}

const (
	armorMessageBegin = "-----BEGIN PGP MESSAGE-----"
	armorMessageEnd   = "-----END PGP MESSAGE-----"
)

// HasPGPArmor reports whether b starts (after whitespace) with an OpenPGP
// message armor header.
func HasPGPArmor(b []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(b), []byte(armorMessageBegin))
}

// Dearmor decodes the first ASCII-armored "PGP MESSAGE" block in b (RFC 4880
// section 6 / RFC 9580 section 6). The CRC-24 checksum is verified when
// present. ok is false for a missing or malformed block.
func Dearmor(b []byte) (data []byte, ok bool) {
	s := string(b)
	i := strings.Index(s, armorMessageBegin)
	if i < 0 {
		return nil, false
	}
	s = s[i+len(armorMessageBegin):]
	j := strings.Index(s, armorMessageEnd)
	if j < 0 {
		return nil, false
	}
	lines := strings.Split(strings.ReplaceAll(s[:j], "\r\n", "\n"), "\n")
	// lines[0] is the remainder of the BEGIN line (must be blank).
	if strings.TrimSpace(lines[0]) != "" {
		return nil, false
	}
	lines = lines[1:]
	// Armor headers ("Key: Value") run up to the first blank line.
	k := 0
	for k < len(lines) && strings.TrimSpace(lines[k]) != "" {
		if !strings.Contains(lines[k], ": ") {
			break // no headers: body starts directly (tolerated)
		}
		k++
	}
	if k < len(lines) && strings.TrimSpace(lines[k]) == "" {
		k++
	} else if k > 0 {
		return nil, false // headers not terminated by a blank line
	}
	var body strings.Builder
	crc := ""
	for _, ln := range lines[k:] {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if crc != "" {
			return nil, false // data after the checksum line
		}
		if strings.HasPrefix(ln, "=") && len(ln) == 5 {
			crc = ln[1:]
			continue
		}
		body.WriteString(ln)
	}
	data, err := base64.StdEncoding.DecodeString(body.String())
	if err != nil || len(data) == 0 {
		return nil, false
	}
	if crc != "" {
		want, err := base64.StdEncoding.DecodeString(crc)
		if err != nil || len(want) != 3 {
			return nil, false
		}
		got := crc24(data)
		if want[0] != byte(got>>16) || want[1] != byte(got>>8) || want[2] != byte(got) {
			return nil, false
		}
	}
	return data, true
}

func crc24(b []byte) uint32 {
	const (
		init = 0xB704CE
		poly = 0x1864CFB
	)
	c := uint32(init)
	for _, x := range b {
		c ^= uint32(x) << 16
		for range 8 {
			c <<= 1
			if c&0x1000000 != 0 {
				c ^= poly
			}
		}
	}
	return c & 0xFFFFFF
}

// OpenPGP packet tags (RFC 9580 section 5).
const (
	pgpTagPKESK  = 1
	pgpTagSKESK  = 3
	pgpTagSED    = 9
	pgpTagMarker = 10
	pgpTagSEIPD  = 18
	pgpTagAEAD   = 20
)

// pgpPacket reads one packet header from b. It returns the tag, the body
// (for partial lengths, the concatenated chunk boundaries are validated and
// body is nil) and the total number of bytes the packet occupies.
func pgpPacket(b []byte) (tag int, body []byte, n int, ok bool) {
	if len(b) < 2 || b[0]&0x80 == 0 {
		return 0, nil, 0, false
	}
	if b[0]&0x40 == 0 { // legacy format
		tag = int(b[0]>>2) & 0x0f
		var l, hdr int
		switch b[0] & 3 {
		case 0:
			l, hdr = int(b[1]), 2
		case 1:
			if len(b) < 3 {
				return 0, nil, 0, false
			}
			l, hdr = int(b[1])<<8|int(b[2]), 3
		case 2:
			if len(b) < 5 {
				return 0, nil, 0, false
			}
			l, hdr = int(b[1])<<24|int(b[2])<<16|int(b[3])<<8|int(b[4]), 5
		case 3: // indeterminate: runs to the end
			return tag, b[1:], len(b), true
		}
		if l < 0 || hdr+l > len(b) {
			return 0, nil, 0, false
		}
		return tag, b[hdr : hdr+l], hdr + l, true
	}
	tag = int(b[0] & 0x3f)
	pos := 1
	partial := false
	for {
		if pos >= len(b) {
			return 0, nil, 0, false
		}
		o := int(b[pos])
		var l, hdr int
		switch {
		case o < 192:
			l, hdr = o, 1
		case o < 224:
			if pos+1 >= len(b) {
				return 0, nil, 0, false
			}
			l, hdr = (o-192)<<8+int(b[pos+1])+192, 2
		case o == 255:
			if pos+4 >= len(b) {
				return 0, nil, 0, false
			}
			l, hdr = int(b[pos+1])<<24|int(b[pos+2])<<16|int(b[pos+3])<<8|int(b[pos+4]), 5
		default: // partial body length chunk
			l, hdr = 1<<(o&0x1f), 1
			if pos+hdr+l > len(b) {
				return 0, nil, 0, false
			}
			partial = true
			pos += hdr + l
			continue
		}
		if l < 0 || pos+hdr+l > len(b) {
			return 0, nil, 0, false
		}
		if partial {
			return tag, nil, pos + hdr + l, true
		}
		return tag, b[pos+hdr : pos+hdr+l], pos + hdr + l, true
	}
}

// IsPGPEncrypted reports whether b (binary OpenPGP data) is an encrypted
// message: one or more PKESK/SKESK session-key packets (marker packets
// allowed) followed by exactly one encrypted data packet (SEIPD, AEAD or
// the legacy SED) that ends the data. A literal-data, compressed or
// one-pass-signature packet means the content is readable, not encrypted.
func IsPGPEncrypted(b []byte) bool {
	esk := 0
	for len(b) > 0 {
		tag, body, n, ok := pgpPacket(b)
		if !ok {
			return false
		}
		switch tag {
		case pgpTagMarker:
		case pgpTagPKESK:
			if len(body) < 2 || (body[0] != 3 && body[0] != 6) {
				return false
			}
			esk++
		case pgpTagSKESK:
			if len(body) < 2 || body[0] < 4 || body[0] > 6 {
				return false
			}
			esk++
		case pgpTagSEIPD, pgpTagAEAD, pgpTagSED:
			if esk == 0 || n != len(b) {
				return false
			}
			if tag == pgpTagSEIPD && body != nil && (len(body) < 2 || (body[0] != 1 && body[0] != 2)) {
				return false
			}
			return n > 2
		default:
			return false
		}
		b = b[n:]
	}
	return false
}

// PGPKind classifies OpenPGP data found in a part.
type PGPKind int

const (
	PGPNone      PGPKind = iota // not OpenPGP data
	PGPEncrypted                // a genuine encrypted message
	PGPOther                    // OpenPGP-looking but not encrypted or malformed
)

// ClassifyPGP inspects a decoded part body: an armored "PGP MESSAGE" block
// (PGPEncrypted or PGPOther) or a binary OpenPGP encrypted message
// (PGPEncrypted; any other binary data is PGPNone).
func ClassifyPGP(b []byte) PGPKind {
	if HasPGPArmor(b) {
		data, ok := Dearmor(b)
		if ok && IsPGPEncrypted(data) {
			return PGPEncrypted
		}
		return PGPOther
	}
	// Binary data is only recognised when it is a complete encrypted
	// message: a lone leading byte that looks like a packet header is too
	// weak a signal (UTF-8 text can start with one).
	if IsPGPEncrypted(b) {
		return PGPEncrypted
	}
	return PGPNone
}

// IsPGPControlPart reports the PGP/MIME (RFC 3156) control part: an
// application/pgp-encrypted body holding only "Version: 1".
func IsPGPControlPart(p *Part) bool {
	if mt, _ := p.MediaType(); mt != "application/pgp-encrypted" || p.IsMultipart() {
		return false
	}
	b := p.DecodeBody()
	if len(b) > 1024 {
		return false
	}
	version := false
	for _, ln := range strings.Split(string(b), "\n") {
		switch strings.TrimSpace(ln) {
		case "":
		case "Version: 1":
			version = true
		default:
			return false
		}
	}
	return version
}

const maxSignatureBytes = 64 << 10

// IsDetachedSignature reports whether sig is a genuine detached signature
// part (the second child of multipart/signed): PGP or CMS, small, with a
// signature-like name (or none) and an armored / DER body.
func IsDetachedSignature(sig *Part) bool {
	if sig.IsMultipart() || conflictingContentHeaders(sig) || len(sig.Body) > maxSignatureBytes {
		return false
	}
	smt, _ := sig.MediaType()
	pgp := false
	switch smt {
	case "application/pgp-signature":
		pgp = true
	case "application/pkcs7-signature", "application/x-pkcs7-signature":
	default:
		return false
	}
	switch strings.ToLower(sig.Filename()) {
	case "", "smime.p7s", "signature.asc", "openpgp_signature.asc", "openpgp_signature":
	default:
		return false
	}
	b := sig.DecodeBody()
	if pgp {
		return bytes.HasPrefix(bytes.TrimSpace(b), []byte("-----BEGIN PGP SIGNATURE-----"))
	}
	return len(b) > 0 && b[0] == 0x30 // DER SEQUENCE (CMS ContentInfo)
}

// ConflictingContentHeaders reports duplicate Content-Type,
// Content-Transfer-Encoding or Content-Disposition fields with different
// values on p itself.
func ConflictingContentHeaders(p *Part) bool { return conflictingContentHeaders(p) }
