package mimeproc

import (
	"bytes"
	"strings"
)

// Thunderbird (mimeunty.cpp) shows a uuencode, yEnc or BinHex block in a
// text/plain body as an attachment, starting at a line it recognises by
// its first characters alone. Guessing which of those lines are "real" is
// a losing game (its decoder accepts any characters, so no data-line test
// tells a file from text), so the gateway does not guess:
//
//   - every such line in a text part that stays in the message is
//     defanged (DefangEncodedLines): DefangPrefix goes in front of it, so
//     it no longer starts at column 0 and Thunderbird shows plain text;
//   - a copy of every block, decoded as leniently as Thunderbird decodes
//     it (EncodedFiles), is quarantined like any attachment, so a real
//     file still reaches the portal and the analyzer;
//   - outbound DLP scans the text as it is and the decoded copies.

// EncodedKind is the encoding of an embedded file.
type EncodedKind int

const (
	EncodedUU EncodedKind = iota + 1
	EncodedYEnc
	EncodedBinHex
)

// EncodedFile is a file embedded in text with uuencode, yEnc or BinHex.
type EncodedFile struct {
	Kind EncodedKind
	Name string // as on the "begin" / "=ybegin" line (raw, unsanitised)
	// Data is the decoded file (uuencode, yEnc) or, for BinHex, which is
	// not decoded here, the block's text from its marker line on.
	Data []byte
	// WellFormed reports a uuencode block that looks like the output of an
	// encoder (see uuWellFormed), not prose that happens to follow a
	// "begin" line; always true for yEnc and BinHex. Thunderbird decodes
	// both alike: this only says whether data that is no known format is
	// worth reporting.
	WellFormed bool

	uuLines, uuGood int  // uuencode data lines with a length, and those whose length fits
	uuClosed        bool // closed by an "end" line or after a zero-length line
	uuZero          bool // the last data line had length zero
}

// uuWellFormed reports a uuencode block that ends the way encoders end
// one (a zero-length line or an "end" line) and whose data lines mostly
// have the length their first character announces.
func (f *EncodedFile) uuWellFormed() bool {
	return (f.uuClosed || f.uuZero) && f.uuLines > 0 && f.uuGood*2 >= f.uuLines
}

// uuLineFits reports a uuencode data line whose length fits the byte count
// its first character announces (give or take stripped trailing spaces or
// one extra character), and whether that count is zero.
func uuLineFits(line []byte) (fits, zero bool) {
	if len(line) == 0 {
		return false, true
	}
	n := int((line[0] - ' ') & 0x3f)
	if n == 0 {
		return true, true
	}
	want := 1 + (n+2)/3*4
	return len(line) >= want-2 && len(line) <= want+1, false
}

// MaxEncodedFiles bounds the embedded files decoded per text (and, inbound,
// per message).
const MaxEncodedFiles = 64

// DefangPrefix is put in front of every line Thunderbird would open an
// attachment at (see DefangEncodedLines): one space, the smallest change
// that moves "begin", "=ybegin " or the BinHex marker off column 0. A
// format=flowed part gets two, as RFC 3676 readers remove one
// (space-stuffing).
const DefangPrefix = " "

// isUUTransferEncoding reports a uuencode Content-Transfer-Encoding.
func isUUTransferEncoding(p *Part) bool {
	switch transferEncoding(p) {
	case "x-uuencode", "x-uue", "uuencode", "x-uu":
		return true
	}
	return false
}

// IsUUTransferEncoding reports a leaf whose Content-Transfer-Encoding is
// uuencode: its body is a file whatever its type says.
func IsUUTransferEncoding(p *Part) bool { return isUUTransferEncoding(p) }

// RawEncodedFiles returns the embedded files (see EncodedFiles) of a
// text/plain leaf's body as transmitted when it differs from the decoded
// body (base64, quoted-printable): Thunderbird ignores the transfer
// encoding of an untyped body and opens the begin lines it finds there.
func RawEncodedFiles(p *Part) []EncodedFile {
	if mt, _ := p.mediaType(); mt != "text/plain" || !transferEncoded(p) {
		return nil
	}
	return EncodedFiles(p.Body)
}

// uuTransferName is the "begin" line name of a part whose transfer
// encoding is uuencode, or "".
func (p *Part) uuTransferName() string {
	if !isUUTransferEncoding(p) {
		return ""
	}
	if f, ok := firstUU(p.Body); ok {
		return f.Name
	}
	return ""
}

// firstUU is the first non-empty uuencoded file in b (Thunderbird, given
// a uuencode transfer encoding, decodes the first one that carries data),
// else the first empty one.
func firstUU(b []byte) (EncodedFile, bool) {
	fs, _ := encodedBlocks(b, MaxEncodedFiles)
	i := firstUUIndex(fs)
	if i < 0 {
		return EncodedFile{}, false
	}
	return fs[i], true
}

// firstUUIndex is the index in fs of the file firstUU picks, or -1.
func firstUUIndex(fs []EncodedFile) int {
	first := -1
	for i, f := range fs {
		if f.Kind != EncodedUU {
			continue
		}
		if len(f.Data) > 0 {
			return i
		}
		if first < 0 {
			first = i
		}
	}
	return first
}

// UUTransferExtraFiles returns, for a leaf whose Content-Transfer-Encoding
// is uuencode, the non-empty embedded files of its body other than the
// one DecodeBody returns (a body may hold several "begin" blocks), and
// the offset of the text beyond MaxEncodedFiles files, or -1.
func UUTransferExtraFiles(p *Part) (files []EncodedFile, more int) {
	if !isUUTransferEncoding(p) {
		return nil, -1
	}
	fs, more := encodedBlocks(p.Body, MaxEncodedFiles)
	skip := firstUUIndex(fs)
	for i, f := range fs {
		if i != skip && len(f.Data) > 0 {
			files = append(files, f)
		}
	}
	return files, more
}

// forEachLine calls f with every line of b (without its line ending) and
// the offset it starts at, until f returns false. Lines end at LF, CRLF or
// a bare CR, as in Thunderbird's line buffer (mimebuf.cpp).
func forEachLine(b []byte, f func(line []byte, start int) bool) {
	for i := 0; i < len(b); {
		j := i
		for j < len(b) && b[j] != '\n' && b[j] != '\r' {
			j++
		}
		next := j
		if j < len(b) {
			next = j + 1
			if b[j] == '\r' && next < len(b) && b[next] == '\n' {
				next++
			}
		}
		if !f(b[i:j], i) {
			return
		}
		i = next
	}
}

// uuBegin parses a uuencode begin line, at least as broadly as Thunderbird
// (mimeunty.cpp MimeUntypedText_uu_begin_line_p): at column 0, "begin",
// spaces or tabs, three or four octal digits, a space or tab and anything
// (the name, possibly empty).
func uuBegin(line []byte) (name string, ok bool) {
	rest, found := bytes.CutPrefix(line, []byte("begin"))
	if !found || len(rest) == 0 || (rest[0] != ' ' && rest[0] != '\t') {
		return "", false
	}
	rest = bytes.TrimLeft(rest, " \t")
	n := 0
	for n < len(rest) && n < 5 && rest[n] >= '0' && rest[n] <= '7' {
		n++
	}
	if n < 3 || n > 4 || n == len(rest) || (rest[n] != ' ' && rest[n] != '\t') {
		return "", false
	}
	return strings.TrimSpace(string(rest[n+1:])), true
}

// yBegin parses a yEnc begin line: any line starting with "=ybegin "
// (Thunderbird also wants line=, size= and name=). The name is what
// follows "name=", or "".
func yBegin(line []byte) (name string, ok bool) {
	if !bytes.HasPrefix(line, []byte("=ybegin ")) {
		return "", false
	}
	i := bytes.Index(line, []byte(" name="))
	if i < 0 {
		return "", true
	}
	return strings.TrimSpace(string(line[i+len(" name="):])), true
}

// binHexMarker is the line Thunderbird opens a BinHex attachment at
// (mimeunty.cpp BINHEX_MAGIC, there "... BinHex 4.0)"; any version here).
var binHexMarker = []byte("(This file must be converted with BinHex")

// encodedBegin reports a line Thunderbird would open an attachment at, and
// the name it gives.
func encodedBegin(line []byte) (EncodedKind, string) {
	if name, ok := uuBegin(line); ok {
		return EncodedUU, name
	}
	if name, ok := yBegin(line); ok {
		return EncodedYEnc, name
	}
	if bytes.HasPrefix(line, binHexMarker) {
		return EncodedBinHex, ""
	}
	return 0, ""
}

// mayHaveEncodedLine is a cheap pre-check for encodedBegin on any line of b.
func mayHaveEncodedLine(b []byte) bool {
	return bytes.Contains(b, []byte("begin")) || bytes.Contains(b, binHexMarker)
}

// HasEncodedLine reports a line in b at which Thunderbird would open a
// uuencode, yEnc or BinHex attachment (see encodedBegin).
func HasEncodedLine(b []byte) bool {
	if !mayHaveEncodedLine(b) {
		return false
	}
	found := false
	forEachLine(b, func(line []byte, _ int) bool {
		k, _ := encodedBegin(line)
		found = k != 0
		return !found
	})
	return found
}

// DefangEncodedLines returns b with prefix inserted in front of every line
// at which Thunderbird would open a uuencode, yEnc or BinHex attachment,
// and how many lines it changed. Nothing else changes. Linear in len(b).
func DefangEncodedLines(b []byte, prefix string) ([]byte, int) {
	if !mayHaveEncodedLine(b) {
		return b, 0
	}
	var out []byte
	last, n := 0, 0
	forEachLine(b, func(line []byte, start int) bool {
		if k, _ := encodedBegin(line); k != 0 {
			if out == nil {
				out = make([]byte, 0, len(b)+16)
			}
			out = append(out, b[last:start]...)
			out = append(out, prefix...)
			last = start
			n++
		}
		return true
	})
	if n == 0 {
		return b, 0
	}
	return append(out, b[last:]...), n
}

// uuEndLine reports a line that closes a uuencoded attachment in
// Thunderbird (MimeUntypedText_uu_end_line_p): one starting with a space,
// a tab or "end" in any case.
func uuEndLine(line []byte) bool {
	if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
		return true
	}
	return len(line) >= 3 && strings.EqualFold(string(line[:3]), "end")
}

// uuDecodeLine appends the bytes of one uuencoded line to dst, as
// Thunderbird's decoder does (mimeenc.cpp mime_decode_uue_buffer): the
// length character says how many bytes (capped at what the line holds),
// characters beyond them are ignored, nothing is range-checked (DEC(c) =
// (c - ' ') & 077, so lowercase-shifted data decodes the same), and blank
// and zero-length lines add nothing.
func uuDecodeLine(dst, line []byte) []byte {
	if len(line) == 0 {
		return dst
	}
	n := int((line[0] - ' ') & 0x3f)
	if avail := (len(line) - 1) * 3 / 4; n > avail {
		n = avail
	}
	ch := func(i int) byte {
		if i < len(line) {
			return (line[i] - ' ') & 0x3f
		}
		return 0
	}
	for i, got := 1, 0; got < n; i += 4 {
		a, b, c, d := ch(i), ch(i+1), ch(i+2), ch(i+3)
		for _, v := range [3]byte{a<<2 | b>>4, b<<4 | c>>2, c<<6 | d} {
			if got < n {
				dst = append(dst, v)
				got++
			}
		}
	}
	return dst
}

// yDecodeLine appends the bytes of one yEnc data line to dst.
func yDecodeLine(dst, line []byte) []byte {
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '=' && i+1 < len(line) {
			i++
			c = line[i] - 64
		}
		dst = append(dst, c-42)
	}
	return dst
}

// maxEmptyBlocks bounds the empty files encodedBlocks returns, per file
// allowed.
const maxEmptyBlocks = 4

// encodedBlocks decodes up to max embedded files in b, without any guess
// about whether a block is real: a block opens at every line encodedBegin
// recognises and runs to the line that closes it in Thunderbird (uuencode:
// see uuEndLine; yEnc: "=yend"; BinHex: the second ':'), the next begin
// line or the end of b. Lines are decoded leniently (see uuDecodeLine).
// A file may be empty; empty files do not count against max (and beyond
// maxEmptyBlocks*max of them they are left out, as they carry nothing).
// more is the offset of the first begin line beyond max non-empty files,
// or -1. Linear in len(b).
func encodedBlocks(b []byte, max int) (out []EncodedFile, more int) {
	return encodedBlocksKeep(b, max, nil)
}

// encodedBlocksKeep is encodedBlocks where a non-empty file for which keep
// (when not nil) returns false is left out and does not count against max
// (a file already quarantined from another reading of the same text).
func encodedBlocksKeep(b []byte, max int, keep func(*EncodedFile) bool) (out []EncodedFile, more int) {
	more = -1
	if !mayHaveEncodedLine(b) {
		return nil, more
	}
	var cur *EncodedFile
	colon := false // BinHex: the opening ':' was seen
	full := 0      // non-empty files in out
	flush := func() {
		if cur == nil {
			return
		}
		cur.WellFormed = cur.Kind != EncodedUU || cur.uuWellFormed()
		switch {
		case len(cur.Data) > 0:
			if keep == nil || keep(cur) {
				full++
				out = append(out, *cur)
			}
		case len(out) < maxEmptyBlocks*max:
			out = append(out, *cur)
		}
		cur = nil
	}
	forEachLine(b, func(line []byte, start int) bool {
		if k, name := encodedBegin(line); k != 0 {
			flush()
			if full >= max {
				more = start
				return false
			}
			cur, colon = &EncodedFile{Kind: k, Name: name}, false
			if k == EncodedBinHex {
				cur.Data = append(append(cur.Data, line...), '\n')
			}
			return true
		}
		if cur == nil {
			return true
		}
		switch cur.Kind {
		case EncodedUU:
			if uuEndLine(line) {
				if _, zero := uuLineFits(line); zero || len(line) >= 3 && strings.EqualFold(string(line[:3]), "end") {
					cur.uuClosed = true
				}
				if string(line) != "end" {
					// Thunderbird hands the closing line to the decoder too.
					cur.Data = uuDecodeLine(cur.Data, line)
				}
				flush()
				return true
			}
			fits, zero := uuLineFits(line)
			if cur.uuZero = zero; !zero {
				cur.uuLines++
				if fits {
					cur.uuGood++
				}
			}
			cur.Data = uuDecodeLine(cur.Data, line)
		case EncodedYEnc:
			switch {
			case bytes.HasPrefix(line, []byte("=yend")):
				flush()
			case bytes.HasPrefix(line, []byte("=ypart ")):
			default:
				cur.Data = yDecodeLine(cur.Data, line)
			}
		case EncodedBinHex:
			cur.Data = append(append(cur.Data, line...), '\n')
			rest := line
			if !colon {
				i := bytes.IndexByte(line, ':')
				if i < 0 {
					return true
				}
				colon, rest = true, line[i+1:]
			}
			if bytes.IndexByte(rest, ':') >= 0 {
				flush()
			}
		}
		return true
	})
	if more < 0 {
		flush()
	}
	return out, more
}

// HasBinHex reports a BinHex 4.0 block in text b: a line starting with
// "(This file must be converted with BinHex". Thunderbird shows what
// follows as an attachment; it is not decoded here.
func HasBinHex(b []byte) bool {
	if !bytes.Contains(b, binHexMarker) {
		return false
	}
	found := false
	forEachLine(b, func(line []byte, _ int) bool {
		found = bytes.HasPrefix(line, binHexMarker)
		return !found
	})
	return found
}

// EncodedFiles returns the uuencoded, yEnc and BinHex blocks embedded in
// text b (at most MaxEncodedFiles), decoded as leniently as Thunderbird
// decodes them (see encodedBlocks). Linear in len(b).
func EncodedFiles(b []byte) []EncodedFile {
	out, _ := encodedBlocks(b, MaxEncodedFiles)
	return out
}
