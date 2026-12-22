package mimeproc

import (
	"bytes"
	"slices"
	"strings"
)

// This file lists what other mail software may read as a Content-Type or
// Content-Disposition parameter. The same as the Rust rust/src/paramread.rs.
//
// The MIME tree uses one reading of a header. Clients and servers differ on
// unquoted special characters, comments, quoted pairs, folding, RFC 2231
// forms, repeated parameters and overlong values, so for the values that
// decide what a recipient sees (a multipart's boundary, a file name) every
// reading is listed instead: wherever the parameter's name is followed by
// "=" in the raw field, whatever is around it, its value is read in each of
// those ways.

const (
	// maxBoundaryLen is the most characters of a boundary software is known
	// to compare at least (RFC 2046 allows 70; Dovecot keeps 80): longer
	// ones are compared by this prefix.
	maxBoundaryLen = 70
	// maxOccurrences is the most places in a field that are read as the
	// parameter; a field with more is not read at all (see the callers: it
	// fails closed).
	maxOccurrences = 16
	// maxBetween is the most bytes looked at between names and their "=" in
	// one field (a comment without an end is looked at to the end of the
	// field), so that a hostile field is read in linear time. A field with
	// more fails closed as well.
	maxBetween = 64 << 10
	// maxBoundaryRead is how much of a boundary value is read (only its
	// start matters), maxNameRead how much of a name.
	maxBoundaryRead = 1024
	maxNameRead     = 8 * 1024
)

func isWS(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// isTokenChar reports the RFC 2045 token characters.
func isTokenChar(c byte) bool {
	return c > 32 && c < 127 && strings.IndexByte("()<>@,;:\\\"/[]?=", c) < 0
}

func notToken(c byte) bool { return !isTokenChar(c) }

func trimWS(v []byte) []byte { return bytes.Trim(v, " \t\r\n") }

// untilByte is v up to the first byte stop reports.
func untilByte(v []byte, stop func(byte) bool) []byte {
	for i, c := range v {
		if stop(c) {
			return v[:i]
		}
	}
	return v
}

func isSemicolon(c byte) bool { return c == ';' }

// commentLen is the length of the (nested) comment at the start of v, -1
// when it has no end.
func commentLen(v []byte) int {
	depth := 0
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// stripComments is v without its RFC 822 comments (outside quoted strings).
// One without an end is left in.
func stripComments(v string) string {
	if !strings.Contains(v, "(") {
		return v
	}
	b, out, quoted := []byte(v), make([]byte, 0, len(v)), false
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '\\' && quoted && i+1 < len(b):
			out = append(out, b[i])
			i++
		case b[i] == '"':
			quoted = !quoted
		case b[i] == '(' && !quoted:
			n := commentLen(b[i:])
			if n < 0 {
				return string(append(out, b[i:]...))
			}
			i += n - 1
			continue
		}
		out = append(out, b[i])
	}
	return string(out)
}

// skipCFWS is v after leading white space and comments.
func skipCFWS(v []byte) []byte {
	for {
		v = bytes.TrimLeft(v, " \t\r\n")
		if len(v) == 0 || v[0] != '(' {
			return v
		}
		n := commentLen(v)
		if n < 0 {
			return v
		}
		v = v[n:]
	}
}

// unfoldings lists the ways a folded value is unfolded: the line break
// removed, the fold replaced by one space, the fold removed.
func unfoldings(raw []byte) [][]byte {
	raw = trimWS(raw)
	if !bytes.ContainsAny(raw, "\r\n") {
		return [][]byte{raw}
	}
	var out [3][]byte
	for i := 0; i < len(raw); {
		if raw[i] != '\r' && raw[i] != '\n' {
			for k := range out {
				out[k] = append(out[k], raw[i])
			}
			i++
			continue
		}
		for ; i < len(raw) && isWS(raw[i]); i++ {
			if raw[i] != '\r' && raw[i] != '\n' {
				out[0] = append(out[0], raw[i])
			}
		}
		out[1] = append(out[1], ' ')
	}
	return out[:]
}

type occurrence struct {
	val []byte // what follows the "="
	ext bool   // with an RFC 2231 mark ("*")
}

// occurrences finds what follows the "=" wherever name (lower case) is
// followed by one, with only an RFC 2231 section, white space, comments,
// quotes, backslashes or control characters between them. ok is false when
// there are too many.
func occurrences(v []byte, name string) (out []occurrence, ok bool) {
	n, between := len(name), 0
	for i := 0; i+n < len(v); {
		if !strings.EqualFold(string(v[i:i+n]), name) {
			i++
			continue
		}
		i += n
		rest, ext := v[i:], false
		for {
			rest = skipCFWS(rest)
			if len(rest) == 0 {
				break
			}
			c := rest[0]
			if c == '*' {
				ext = true
			} else if c != '"' && c != '\\' && c >= ' ' && !(ext && isTokenChar(c)) {
				break
			}
			rest = rest[1:]
		}
		if between += len(v) - i; len(rest) == 0 || rest[0] != '(' { // else without an end
			between -= len(rest)
		}
		if between > maxBetween {
			return nil, false
		}
		if len(rest) > 0 && rest[0] == '=' {
			if len(out) == maxOccurrences {
				return nil, false
			}
			out = append(out, occurrence{rest[1:], ext})
		}
	}
	return out, true
}

// quotedString reads the quoted string at the start of v: its content with
// quoted pairs resolved and as it is, and what follows it.
func quotedString(v []byte) (val, raw, rest []byte) {
	i := 1
	for ; i < len(v) && v[i] != '"'; i++ {
		if v[i] == '\\' && i+1 < len(v) {
			i++
		}
		val = append(val, v[i])
	}
	return val, v[1:i], v[min(i+1, len(v)):]
}

// valueReadings lists the readings of the parameter value at the start of v.
func valueReadings(v []byte, ext bool) (out [][]byte) {
	plain, bare := bytes.TrimLeft(v, " \t\r\n"), skipCFWS(v)
	starts := [][]byte{bare}
	if len(plain) != len(bare) {
		starts = append(starts, plain)
	}
	var vals [][]byte
	for _, s := range starts {
		if len(s) > 0 && s[0] == '"' {
			val, raw, rest := quotedString(s)
			tail := untilByte(rest, isSemicolon)
			if len(skipCFWS(tail)) > 0 {
				vals = append(vals, append(slices.Clone(val), bytes.ReplaceAll(trimWS(tail), []byte(`"`), nil)...))
			}
			vals = append(vals, untilByte(raw, func(c byte) bool { return c == '"' }), untilByte(raw, isSemicolon), raw, val)
		} else {
			vals = append(vals, untilByte(s, notToken), trimWS(untilByte(s, isSemicolon)))
		}
	}
	for _, v := range vals {
		for _, t := range [][]byte{v, trimWS(v)} {
			out = append(out, t)
			if n := len(t); n >= 2 && (t[0] == '<' && t[n-1] == '>' || t[0] == '\'' && t[n-1] == '\'') {
				out = append(out, t[1:n-1])
			}
			if bytes.IndexByte(t, '\\') >= 0 {
				out = append(out, slices.DeleteFunc(slices.Clone(t), func(c byte) bool { return c == '\\' || c == '"' }))
			}
			if bytes.Contains(t, []byte("=?")) {
				out = append(out, []byte(DecodeHeader(string(t))))
			}
			if ext {
				// charset'language'value, percent-encoded.
				bare := t
				if p := bytes.SplitN(t, []byte("'"), 3); len(p) == 3 {
					bare = p[2]
				}
				out = append(out, bare, percentDecodeLenient(string(t)), percentDecodeLenient(string(bare)))
			}
		}
	}
	return out
}

// paramReadings lists every reading of the values of parameter name in the
// raw field value raw; ok is false when there are too many places to read.
func paramReadings(raw []byte, name string, limit int) (out [][]byte, ok bool) {
	for _, v := range unfoldings(raw) {
		occ, ok := occurrences(v, name)
		if !ok {
			return nil, false
		}
		for _, o := range occ {
			out = append(out, valueReadings(o.val[:min(len(o.val), limit)], o.ext)...)
		}
	}
	slices.SortFunc(out, bytes.Compare)
	return slices.CompactFunc(out, bytes.Equal), true
}

// delimiters is how a multipart is split by software that reads its boundary
// parameter, or compares delimiter lines, differently.
type delimiters struct {
	// needles: a line starting with one of them may be taken for a
	// delimiter: "--" and the reading, without those that start with
	// another one.
	needles [][]byte
	// ambiguous: some software may read another boundary, or none, so it
	// may take a close delimiter for an opening one or not split the body
	// at all.
	ambiguous bool
}

// dashBoundary is what is compared of the delimiter lines of boundary.
func dashBoundary(boundary string) []byte {
	return []byte("--" + boundary[:min(len(boundary), maxBoundaryLen)])
}

// readDelimiters reads the delimiters of a multipart split at boundary whose
// raw Content-Type value is raw.
func readDelimiters(raw []byte, boundary string) (d delimiters) {
	all, ok := paramReadings(raw, "boundary", maxBoundaryRead)
	if !ok {
		all = [][]byte{nil} // any line starting with "--"
	}
	d.ambiguous = len(boundary) > maxBoundaryLen || !isStrictValue(raw) ||
		slices.ContainsFunc(all, func(v []byte) bool { return string(v) != boundary })
	lines := [][]byte{dashBoundary(boundary)}
	for _, v := range all {
		lines = append(lines, dashBoundary(string(v)))
	}
	slices.SortFunc(lines, bytes.Compare)
	for _, l := range lines { // sorted, a value follows its prefixes
		if n := len(d.needles); n == 0 || !bytes.HasPrefix(l, d.needles[n-1]) {
			d.needles = append(d.needles, l)
		}
	}
	return d
}

// hidesParts reports a part that is no multipart but has a boundary
// parameter and a line that starts like a delimiter of it: some software
// (Email::MIME) splits it there whatever the type. (Without such a line the
// parameter is harmless; mailing list software leaves one.) So does one in a
// multipart/digest with header fields in its body: it is a message to
// software that does not read its Content-Type field ("Content-Type\t: x").
func (p *Part) hidesParts() bool {
	if p.IsMultipart() {
		return false
	}
	if p.defaultType != "" && frameHasPart(p.Body) {
		return true
	}
	all, ok := paramReadings(p.rawValue("Content-Type"), "boundary", maxBoundaryRead)
	return !ok || slices.ContainsFunc(all, func(v []byte) bool {
		return len(v) > 0 && countLines(p.Body, append([]byte("--"), v...)) > 0
	})
}

// boundaryConflict reports a Content-Type with a plain boundary next to an
// RFC 2231 one that differs, or one with a quoted pair: software differs on
// which one, and on whether the backslash, counts.
func boundaryConflict(p *Part) bool {
	loose := looseParams(p.Header.Get("Content-Type"))
	if plain, ok := loose["boundary"]; ok {
		if _, v, ok := rfc2231Value(loose, "boundary"); ok && string(v) != plain {
			return true
		}
	}
	for _, v := range unfoldings(p.rawValue("Content-Type")) {
		occ, ok := occurrences(v, "boundary")
		if !ok {
			return true
		}
		for _, o := range occ {
			if s := skipCFWS(o.val); len(s) > 0 && s[0] == '"' {
				if _, raw, _ := quotedString(s); bytes.IndexByte(raw, '\\') >= 0 {
					return true
				}
			}
		}
	}
	return false
}

// isMediaType reports "type/subtype" made of RFC 2045 tokens.
func isMediaType(mt string) bool {
	t, s, ok := strings.Cut(mt, "/")
	return ok && t != "" && s != "" && len(untilByte([]byte(t+s), notToken)) == len(t+s)
}

// isStrictValue reports a Content-Type value every parser reads alike:
// "type/subtype" tokens, then "; name=value" parameters whose values are
// tokens or quoted strings (white space around the separators and empty
// parameters allowed).
func isStrictValue(raw []byte) bool {
	v := raw
	ws := func() { v = bytes.TrimLeft(v, " \t\r\n") }
	token := func() bool {
		n := len(untilByte(v, notToken))
		v = v[n:]
		return n > 0
	}
	char := func(c byte) bool {
		if len(v) == 0 || v[0] != c {
			return false
		}
		v = v[1:]
		return true
	}
	ws()
	if !token() || !char('/') || !token() {
		return false
	}
	for ws(); len(v) > 0; ws() {
		if !char(';') {
			return false
		}
		if ws(); len(v) == 0 || v[0] == ';' {
			continue
		}
		if !token() {
			return false
		}
		if ws(); !char('=') {
			return false
		}
		if ws(); len(v) == 0 || v[0] != '"' {
			if !token() {
				return false
			}
			continue
		}
		_, q, rest := quotedString(v)
		if len(q)+2 > len(v) || slices.ContainsFunc(q, func(c byte) bool { return c < ' ' && !isWS(c) }) {
			return false
		}
		v = rest
	}
	return true
}

// nameReadings lists the names (raw: not yet decoded or sanitised) a raw
// Content-Type or Content-Disposition value may give the part: every reading
// of a "name" or "filename" parameter, in any RFC 2231 form. The start of an
// unquoted value before a special character is only listed when it has an
// extension. ok is false when there are too many places to read.
func nameReadings(raw []byte) (out []string, ok bool) {
	all, ok := paramReadings(raw, "name", maxNameRead)
	if !ok {
		return nil, false
	}
	all = slices.DeleteFunc(all, func(v []byte) bool { return len(bytes.TrimSpace(v)) == 0 })
	for _, v := range all {
		start := func(o []byte) bool { return len(o) > len(v) && bytes.HasPrefix(o, v) }
		if bytes.IndexByte(v, '.') >= 0 || !slices.ContainsFunc(all, start) {
			out = append(out, string(v))
		}
	}
	return out, true
}

// rawValue is what follows the colon of p's first field k, as received.
func (p *Part) rawValue(k string) []byte {
	fields := p.Header.FieldsByKey(k)
	if !fields.Next() {
		return nil
	}
	b, err := fields.Raw()
	if err != nil {
		return []byte(fields.Value())
	}
	return b[bytes.IndexByte(b, ':')+1:]
}

// mayHaveName reports that some software may read a file name from p's
// headers, whether or not one that means anything here.
func (p *Part) mayHaveName() bool {
	for _, k := range []string{"Content-Disposition", "Content-Type"} {
		if names, ok := nameReadings(p.rawValue(k)); !ok || len(names) > 0 {
			return true
		}
	}
	return false
}

// hasInvalidType reports a Content-Type that is not a media type: software
// that reads one from it anyway may see a multipart, say.
func (p *Part) hasInvalidType() bool {
	ct := p.Header.Get("Content-Type")
	return strings.TrimSpace(ct) != "" && !isMediaType(strings.TrimSpace(stripComments(SplitParams(ct)[0])))
}

// isAttachmentDisposition reports a disposition that is neither absent,
// empty nor inline (RFC 2183 2.8 for unknown types).
func (p *Part) isAttachmentDisposition() bool {
	d := p.Disposition()
	return d != "" && d != "inline"
}

// frameHasPart reports text outside the parts of a multipart (a preamble or
// an epilogue) with a Content-Type or Content-Disposition field on a line: a
// part to software that finds other delimiters, or (Email::MIME) that takes a
// preamble with header fields for one. No mailer writes one there.
func frameHasPart(b []byte) bool {
	for _, l := range bytes.FieldsFunc(b, func(r rune) bool { return r == '\r' || r == '\n' }) {
		for _, n := range []string{"content-type", "content-disposition"} {
			if len(l) >= len(n) && strings.EqualFold(string(l[:len(n)]), n) {
				if rest := trimWS(l[len(n):]); len(rest) == 0 || rest[0] == ':' {
					return true
				}
			}
		}
	}
	return false
}

// headerlessReading is a part without header fields whose body starts with
// some, as software reads it that looks for the header after the blank line
// (Email::MIME); nil for any other part. ok is false when it does not parse.
func (p *Part) headerlessReading() (r *Part, ok bool) {
	if p.IsMultipart() || p.Header.Len() > 0 {
		return nil, true
	}
	body := bytes.TrimLeft(p.Body, " \t\r\n")
	head, rest := body, []byte(nil)
	for _, sep := range []string{"\r\n\r\n", "\n\n"} {
		if i := bytes.Index(head, []byte(sep)); i >= 0 {
			head, rest = body[:i], body[i+len(sep):]
		}
	}
	if !frameHasPart(head) {
		return nil, true
	}
	// Only the Content-* fields: any other line may not be one.
	var raw []byte
	keep := false
	for _, l := range bytes.SplitAfter(head, []byte("\n")) {
		if len(l) > 0 && l[0] != ' ' && l[0] != '\t' {
			keep = len(l) >= 8 && strings.EqualFold(string(l[:8]), "content-")
		}
		if keep {
			raw = append(raw, l...)
		}
	}
	raw = append(append(bytes.TrimRight(raw, "\r\n"), "\r\n\r\n"...), rest...)
	r, err := Parse(raw)
	return r, err == nil
}

// isBlank reports nothing but line breaks and white space.
func isBlank(b []byte) bool { return len(trimWS(b)) == 0 }
