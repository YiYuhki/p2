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

// uuBegin parses a uuencode "begin MODE NAME" line (MODE: 3-4 octal
// digits).
func uuBegin(line []byte) (name string, ok bool) {
	rest, found := bytes.CutPrefix(line, []byte("begin"))
	if !found || len(rest) == 0 || (rest[0] != ' ' && rest[0] != '\t') {
		return "", false
	}
	rest = bytes.TrimLeft(rest, " \t")
	n := 0
	for n < len(rest) && rest[n] >= '0' && rest[n] <= '7' {
		n++
	}
	if n < 3 || n > 4 || n == len(rest) || (rest[n] != ' ' && rest[n] != '\t') {
		return "", false
	}
	nm := strings.TrimSpace(string(rest[n:]))
	return nm, nm != ""
}

// uuLineLen returns the decoded length of a uuencoded data line, and
// false when the line is not one: a length character, then characters in
// ' '..'`' at least covering that length (trailing spaces a transport
// stripped are allowed for).
func uuLineLen(line []byte) (int, bool) {
	if len(line) == 0 {
		return 0, false
	}
	for _, c := range line {
		if c < ' ' || c > '`' {
			return 0, false
		}
	}
	n := int((line[0] - ' ') & 0x3f)
	need := (n + 2) / 3 * 4
	if len(line)-1 < need-3 || len(line)-1 > need+4 {
		return 0, false
	}
	return n, true
}

func uuDecodeLine(dst, line []byte, n int) []byte {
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

// uuFiles decodes up to max uuencoded files in b. A block is a "begin"
// line followed directly by a well-formed data line with data; it ends at
// a zero-length line, an "end" line or the first line that is not data.
func uuFiles(b []byte, max int) []EncodedFile {
	var out []EncodedFile
	it := &lineIter{b: b}
	var cur *EncodedFile
	for len(out) < max {
		line, ok := it.next()
		if !ok {
			break
		}
		if cur != nil {
			n, ok := uuLineLen(line)
			if ok && n > 0 {
				cur.Data = uuDecodeLine(cur.Data, line, n)
				continue
			}
			if len(cur.Data) > 0 {
				out = append(out, *cur)
			}
			cur = nil
			if ok || bytes.Equal(bytes.TrimSpace(line), []byte("end")) {
				continue
			}
		}
		if name, ok := uuBegin(line); ok {
			cur = &EncodedFile{Name: name}
		}
	}
	if cur != nil && len(cur.Data) > 0 && len(out) < max {
		out = append(out, *cur)
	}
	return out
}

// yBegin parses a yEnc "=ybegin ... name=NAME" line (it must carry size=
// and name=, name last).
func yBegin(line []byte) (name string, ok bool) {
	if !bytes.HasPrefix(line, []byte("=ybegin ")) {
		return "", false
	}
	i := bytes.Index(line, []byte(" name="))
	if i < 0 || !bytes.Contains(line[:i+1], []byte(" size=")) {
		return "", false
	}
	nm := strings.TrimSpace(string(line[i+len(" name="):]))
	return nm, nm != ""
}

// yEncFiles decodes up to max yEnc files in b: from a "=ybegin" line to
// "=yend" (or the end of b), "=ypart" lines skipped.
func yEncFiles(b []byte, max int) []EncodedFile {
	var out []EncodedFile
	it := &lineIter{b: b}
	var cur *EncodedFile
	for len(out) < max {
		line, ok := it.next()
		if !ok {
			break
		}
		if cur == nil {
			if name, ok := yBegin(line); ok {
				cur = &EncodedFile{Name: name}
			}
			continue
		}
		switch {
		case bytes.HasPrefix(line, []byte("=yend")):
			out = append(out, *cur)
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
	if cur != nil && len(out) < max {
		out = append(out, *cur)
	}
	return out
}

// EncodedFiles returns the uuencoded and yEnc files embedded in text b
// (at most MaxEncodedFiles). Mail clients such as Thunderbird show such
// blocks in a text/plain body as attachments. Linear in len(b).
func EncodedFiles(b []byte) []EncodedFile {
	out := uuFiles(b, MaxEncodedFiles)
	return append(out, yEncFiles(b, MaxEncodedFiles-len(out))...)
}

// HasEncodedFile reports whether text b embeds a uuencoded or yEnc file
// (see EncodedFiles). Ordinary text that merely mentions "begin" is not
// one: a uuencode block needs a "begin MODE NAME" line directly followed
// by a well-formed data line, a yEnc one a "=ybegin" line with size= and
// name=.
func HasEncodedFile(b []byte) bool {
	if bytes.Contains(b, []byte("=ybegin ")) && len(yEncFiles(b, 1)) > 0 {
		return true
	}
	return bytes.Contains(b, []byte("begin")) && len(uuFiles(b, 1)) > 0
}
