package mimeproc

import (
	"bytes"
	"strings"
)

// EncodedFile is a file embedded in text with uuencode or yEnc.
type EncodedFile struct {
	Name string // as on the "begin" / "=ybegin" line (raw, unsanitised)
	Data []byte
}

// MaxEncodedFiles bounds the embedded files EncodedFiles returns.
const MaxEncodedFiles = 64

// isUUTransferEncoding reports a uuencode Content-Transfer-Encoding.
func isUUTransferEncoding(p *Part) bool {
	switch strings.ToLower(strings.TrimSpace(p.Header.Get("Content-Transfer-Encoding"))) {
	case "x-uuencode", "x-uue", "uuencode", "x-uu":
		return true
	}
	return false
}

// uuTransferName is the "begin" line name of a part whose transfer
// encoding is uuencode, or "".
func (p *Part) uuTransferName() string {
	if !isUUTransferEncoding(p) {
		return ""
	}
	if fs := uuFiles(p.Body, 1); len(fs) > 0 {
		return fs[0].Name
	}
	return ""
}

// lineIter yields the lines of a byte slice without their line endings.
type lineIter struct{ b []byte }

func (it *lineIter) next() ([]byte, bool) {
	if len(it.b) == 0 {
		return nil, false
	}
	line := it.b
	if i := bytes.IndexByte(it.b, '\n'); i >= 0 {
		line, it.b = it.b[:i], it.b[i+1:]
	} else {
		it.b = nil
	}
	return bytes.TrimRight(line, "\r"), true
}

// uuBegin parses a uuencode "begin MODE NAME" line as Thunderbird does
// (mimeunty.cpp MimeUntypedText_uu_begin_line_p): "begin", then three or
// four octal digits, a space and the name (which may be empty). The begin
// line alone opens an attachment there, whatever follows it.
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

// uuProseName reports a begin-line "name" that reads like prose ("begin
// 644 lines of text"): several words and no file extension. Such a line
// only counts when a uuencoded data line follows it (see uuDataFollows).
func uuProseName(name string) bool {
	if !strings.ContainsAny(name, " \t") {
		return false
	}
	for i := 0; i+1 < len(name); i++ {
		if c := name[i+1]; name[i] == '.' && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// uuDataFollows reports whether the next non-blank line of it looks like
// uuencoded data: a non-zero length character and only characters in
// ' '..'`' (prose has lowercase letters). it is not advanced.
func uuDataFollows(it lineIter) bool {
	for {
		line, ok := it.next()
		if !ok {
			return false
		}
		if len(line) == 0 {
			continue
		}
		if len(line) < 2 || (line[0]-' ')&0x3f == 0 {
			return false
		}
		for _, c := range line {
			if c < ' ' || c > '`' {
				return false
			}
		}
		return true
	}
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
// characters beyond them are ignored, nothing is range-checked, and blank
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

// uuFiles decodes up to max uuencoded files in b. As in Thunderbird, a
// block opens at a begin line alone (see uuBegin; a prose-like name needs
// a data line after it) and runs to an end line (see uuEndLine), the next
// begin line or the end of b; its lines are decoded leniently (see
// uuDecodeLine). A file may be empty.
func uuFiles(b []byte, max int) []EncodedFile {
	var out []EncodedFile
	if max <= 0 {
		return nil
	}
	it := &lineIter{b: b}
	var cur *EncodedFile
	for {
		line, ok := it.next()
		if !ok {
			break
		}
		if name, ok := uuBegin(line); ok && (!uuProseName(name) || uuDataFollows(*it)) {
			if cur != nil {
				if out = append(out, *cur); len(out) >= max {
					return out
				}
			}
			cur = &EncodedFile{Name: name}
			continue
		}
		if cur == nil {
			continue
		}
		if uuEndLine(line) {
			if string(line) != "end" {
				// Thunderbird hands the closing line to the decoder too.
				cur.Data = uuDecodeLine(cur.Data, line)
			}
			if out = append(out, *cur); len(out) >= max {
				return out
			}
			cur = nil
			continue
		}
		cur.Data = uuDecodeLine(cur.Data, line)
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}

// yBegin parses a yEnc "=ybegin" line. Thunderbird needs "=ybegin line=N
// size=N name=NAME"; any "=ybegin " line with a name= (possibly empty)
// counts here, so the check is at least as broad.
func yBegin(line []byte) (name string, ok bool) {
	if !bytes.HasPrefix(line, []byte("=ybegin ")) {
		return "", false
	}
	i := bytes.Index(line, []byte(" name="))
	if i >= 0 {
		i++
	} else if i = bytes.Index(line, []byte("name=")); i < 0 {
		return "", false
	}
	return strings.TrimSpace(string(line[i+len("name="):])), true
}

// yEncFiles decodes up to max yEnc files in b: from a "=ybegin" line to
// "=yend", the next "=ybegin" line or the end of b, "=ypart" lines
// skipped. A file may be empty.
func yEncFiles(b []byte, max int) []EncodedFile {
	var out []EncodedFile
	if max <= 0 {
		return nil
	}
	it := &lineIter{b: b}
	var cur *EncodedFile
	for {
		line, ok := it.next()
		if !ok {
			break
		}
		if name, ok := yBegin(line); ok {
			if cur != nil {
				if out = append(out, *cur); len(out) >= max {
					return out
				}
			}
			cur = &EncodedFile{Name: name}
			continue
		}
		if cur == nil {
			continue
		}
		switch {
		case bytes.HasPrefix(line, []byte("=yend")):
			if out = append(out, *cur); len(out) >= max {
				return out
			}
			cur = nil
			continue
		case bytes.HasPrefix(line, []byte("=ypart ")):
			continue
		}
		for i := 0; i < len(line); i++ {
			c := line[i]
			if c == '=' && i+1 < len(line) {
				i++
				c = line[i] - 64
			}
			cur.Data = append(cur.Data, c-42)
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}

// binHexMarker is the line Thunderbird opens a BinHex attachment at
// (mimeunty.cpp BINHEX_MAGIC, there "... BinHex 4.0)"; any version here).
var binHexMarker = []byte("(This file must be converted with BinHex")

// HasBinHex reports a BinHex 4.0 block in text b: a line starting with
// "(This file must be converted with BinHex". Thunderbird shows what
// follows as an attachment; it is not decoded here.
func HasBinHex(b []byte) bool {
	if !bytes.Contains(b, binHexMarker) {
		return false
	}
	it := &lineIter{b: b}
	for {
		line, ok := it.next()
		if !ok {
			return false
		}
		if bytes.HasPrefix(line, binHexMarker) {
			return true
		}
	}
}

// EncodedFiles returns the uuencoded and yEnc files embedded in text b
// (at most MaxEncodedFiles). Mail clients such as Thunderbird show such
// blocks in a text/plain body as attachments. Linear in len(b). BinHex
// blocks are not decoded (see HasBinHex).
func EncodedFiles(b []byte) []EncodedFile {
	out := uuFiles(b, MaxEncodedFiles)
	return append(out, yEncFiles(b, MaxEncodedFiles-len(out))...)
}

// HasEncodedFile reports whether text b embeds a uuencoded, yEnc or BinHex
// file the way Thunderbird recognises one: by its begin line alone (see
// uuBegin, yBegin, HasBinHex), whatever follows. Ordinary text that
// merely mentions "begin" is not one: the line must be "begin", three or
// four octal digits and a name, and a prose-like name ("begin 644 lines
// of text") needs a uuencoded data line after it.
func HasEncodedFile(b []byte) bool {
	if bytes.Contains(b, []byte("=ybegin ")) && len(yEncFiles(b, 1)) > 0 {
		return true
	}
	if HasBinHex(b) {
		return true
	}
	return bytes.Contains(b, []byte("begin")) && len(uuFiles(b, 1)) > 0
}
