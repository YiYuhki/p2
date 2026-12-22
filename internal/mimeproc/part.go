// Package mimeproc parses a MIME message into a mutable tree, strips
// attachment parts and injects the download-link banner.
//
// The tree keeps the raw (still transfer-encoded) body of every leaf so that
// untouched parts are written back byte-for-byte; only parts that are removed
// or receive the banner are re-encoded.
package mimeproc

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"slices"
	"strings"

	"github.com/emersion/go-message/textproto"
)

const (
	maxDepth = 32
	// maxParts caps the total number of MIME parts across the whole tree. A
	// legitimate message has at most a few dozen; a much larger count is a
	// crafted amplification attack (millions of tiny parts fit in a few MB, each
	// forcing an allocation). Hitting the cap fails the parse, so the processor
	// quarantines the whole message instead — mail is still delivered.
	maxParts = 10000

	// MaxHeaderFields and MaxHeaderBytes bound one entity's header block.
	// go-message's textproto.ReadHeader (and go-msgauth's DKIM reader) read
	// every field with no limit, at roughly 100 bytes of allocation per field:
	// a 50 MB message of "a:b" lines with no blank line was 10M fields and
	// gigabytes of heap. A block over either limit is refused before it is
	// parsed (ErrHeaderTooLarge), so callers fail closed.
	MaxHeaderFields = 1000
	MaxHeaderBytes  = 1 << 20
)

var (
	ErrTooDeep        = errors.New("mimeproc: MIME nesting too deep")
	ErrTooManyParts   = errors.New("mimeproc: too many MIME parts")
	ErrHeaderTooLarge = errors.New("mimeproc: header block too large")
)

// ScanHeader checks the header block at the start of b against
// MaxHeaderFields and MaxHeaderBytes without allocating, reading at most
// MaxHeaderBytes of b. A field is a line that does not start with SP/HT (the
// count is never below what a parser sees); the block ends at the first empty
// line or at the end of b. keep is the length of the longest prefix of whole
// fields within both limits (the whole field lines when ok), so a caller can
// salvage a bounded header from an oversized block.
func ScanHeader(b []byte) (keep int, ok bool) {
	return ScanHeaderLimits(b, MaxHeaderFields, MaxHeaderBytes)
}

// ScanHeaderLimits is ScanHeader with explicit limits.
func ScanHeaderLimits(b []byte, maxFields, maxBytes int) (keep int, ok bool) {
	lim := min(len(b), maxBytes)
	fields, pos := 0, 0
	for pos < len(b) {
		if b[pos] == '\n' || (b[pos] == '\r' && pos+1 < len(b) && b[pos+1] == '\n') {
			return pos, true // the blank line ending the block
		}
		if b[pos] != ' ' && b[pos] != '\t' {
			keep = pos // the previous field is complete
			if fields++; fields > maxFields {
				return keep, false
			}
		}
		if pos >= lim {
			return keep, false
		}
		i := bytes.IndexByte(b[pos:lim], '\n')
		if i < 0 {
			if lim < len(b) {
				return keep, false
			}
			return len(b), true // last line, no newline
		}
		pos += i + 1
	}
	return pos, true
}

// Part is one node of the MIME tree.
type Part struct {
	Header textproto.Header
	// Body is the raw, transfer-encoded body. Nil for multipart nodes.
	Body     []byte
	Children []*Part
	// Preamble/Epilogue of multipart nodes (usually empty). Preamble is
	// exactly what precedes the first delimiter line, its trailing line
	// break included (a parsed preamble always ends at a line start; one
	// set by hand without a line break gets a CRLF when written).
	// Epilogue is written as it is after the close delimiter line.
	Preamble []byte
	Epilogue []byte
	// Raw is the entity body exactly as parsed (for multipart nodes too),
	// so a part can be re-parsed under another interpretation of its
	// headers (see ParseEntity). It is not updated when the tree is
	// modified; a subtree that has not been modified since it was parsed
	// is serialised from it (see prepareBoundaries), byte for byte.
	Raw []byte
	// Boundary is the boundary a multipart body was split on when parsed.
	// With a repeated boundary parameter it is the last value, or the
	// first when the body does not parse with the last (see parseEntity),
	// so callers can tell which reading the tree is.
	Boundary string
	// defaultType is the type of the part when it has no Content-Type:
	// message/rfc822 for a child of multipart/digest (RFC 2046 5.1.5),
	// else "" (text/plain, RFC 2045).
	defaultType string
	// inDigest: some multipart around the part as parsed is a
	// multipart/digest.
	inDigest bool
	// closeTail is what follows "--boundary--" on the close delimiter line
	// as parsed (LWSP and the line break, or nothing when the close
	// delimiter ends the body, as a nested one directly followed by the
	// parent's delimiter does). nil on a part that was not parsed: CRLF.
	closeTail []byte
	// nl is the line break of the delimiter lines as parsed ("\n" in an
	// LF-only body); "" is CRLF. A modified node is written with it, as a
	// parser fixes it at the first delimiter line.
	nl string
	// orig is the state of the part as parsed (nil for a part built by
	// hand), against which prepareBoundaries tells whether it was modified.
	orig *origState
	// wire is the boundary a multipart is written with ("" for any other
	// part): as parsed, then as prepareBoundaries leaves it.
	wire string
	// Set by prepareBoundaries for write: the header, and the body, are
	// as parsed (written from orig.rawHeader, and Raw).
	hdrClean, bodyClean bool
}

// origState records a parsed part: the slices it was parsed into (compared
// by identity, as every change to the tree replaces them) and its header
// fields as read.
type origState struct {
	rawHeader []byte   // the header block as in the input, blank line included; nil: unknown
	fields    [][]byte // the raw header fields, top to bottom
	raw       []byte
	children  []*Part
	preamble  []byte
	epilogue  []byte
	closeTail []byte
	boundary  string // Boundary
	param     string // the boundary parameter in effect when parsed
	multipart bool
	// stray is the answer of strayDelimiter, once checked.
	checked, stray bool
}

// snapshot records p as just parsed; rawHeader is its header block as in
// the input (nil when not known).
func (p *Part) snapshot(rawHeader []byte, param string) {
	o := &origState{rawHeader: rawHeader, raw: p.Raw, preamble: p.Preamble, epilogue: p.Epilogue,
		closeTail: p.closeTail, boundary: p.Boundary, param: param, multipart: p.Children != nil}
	if o.multipart {
		p.wire = p.Boundary
	}
	if len(p.Children) > 0 {
		o.children = append(make([]*Part, 0, len(p.Children)), p.Children...)
	}
	if rawHeader != nil {
		o.fields = make([][]byte, 0, p.Header.Len())
		fields := p.Header.Fields()
		for fields.Next() {
			b, err := fields.Raw()
			if err != nil {
				o.rawHeader = nil
				break
			}
			o.fields = append(o.fields, b)
		}
	}
	p.orig = o
}

// sameSlice reports whether a and b are the same slice (not merely equal
// bytes): the tree is modified by replacing slices, never in place.
func sameSlice(a, b []byte) bool {
	if len(a) != len(b) || (a == nil) != (b == nil) {
		return false
	}
	return len(a) == 0 || &a[0] == &b[0]
}

// headerUnmodified reports that p's header holds exactly the fields it was
// parsed with, in the same order, so the header block as in the input
// (orig.rawHeader) is its serialisation.
func (p *Part) headerUnmodified() bool {
	o := p.orig
	if o == nil || o.rawHeader == nil || p.Header.Len() != len(o.fields) {
		return false
	}
	fields := p.Header.Fields()
	for i := 0; fields.Next(); i++ {
		b, err := fields.Raw()
		if err != nil || !(sameSlice(b, o.fields[i]) || bytes.Equal(b, o.fields[i])) {
			return false
		}
	}
	return true
}

// bodyUnmodified reports that p's body serialises to Raw: a leaf still has
// its parsed body; a multipart node its parsed boundary, preamble,
// epilogue, close delimiter and children, each of them unmodified, header
// included, and no boundary collision. The children's flags must be set (prepareBoundaries).
func (p *Part) bodyUnmodified() bool {
	o := p.orig
	if o == nil || !sameSlice(p.Raw, o.raw) {
		return false
	}
	mt, params := p.MediaType()
	if mp := strings.HasPrefix(mt, "multipart/"); mp != o.multipart {
		return false
	} else if !mp {
		return sameSlice(p.Body, o.raw)
	}
	if p.Boundary != o.boundary || params["boundary"] != o.param ||
		!sameSlice(p.Preamble, o.preamble) || !sameSlice(p.Epilogue, o.epilogue) ||
		!sameSlice(p.closeTail, o.closeTail) || len(p.Children) != len(o.children) {
		return false
	}
	for i, c := range p.Children {
		if c != o.children[i] || !c.hdrClean || !c.bodyClean {
			return false
		}
	}
	return !p.strayDelimiter()
}

// A boundary collision is what lets software that reads the boundary or
// compares delimiter lines differently see a part that was never inspected
// here. The rule covers every reading of the boundary parameter (see
// readDelimiters), so it does not depend on what one client does. A
// multipart collides when
//
//   - a line in it starts with "--" and one of the readings without being one
//     of the delimiter lines the body was split at. Whatever follows does not
//     matter: RFC 2046 5.1.1 lets a parser compare only the start of the
//     line, and Dovecot does, so "--B20", "--B2 x" or "--B2:" is a delimiter
//     of boundary "B2" there. The one exception is a delimiter line of a
//     multipart nested in it whose boundary is longer (B20 nested in B2 is
//     fine): parsers match the longest open boundary. A line starts after a
//     CR, an LF or a CRLF, and lines in part headers, the preamble and the
//     epilogue count too;
//   - its Content-Type is ambiguous (readings differ, or it does not parse
//     strictly) and its preamble or epilogue is not blank: its own close
//     delimiter may open a part there, or be a delimiter of the multipart
//     around it, and the epilogue is that part. (Any other delimiter line of
//     its own starts a part that was inspected, whichever multipart it is
//     counted to; a blank epilogue is an empty part.)
//   - its Content-Type is ambiguous and it is, is in, or contains a
//     multipart/digest: which multipart a part is counted to decides its
//     default type.

// frameCollides reports the last two cases for a multipart with delimiters d.
func (p *Part) frameCollides(d delimiters) bool {
	return d.ambiguous && (!isBlank(p.Preamble) || !isBlank(p.Epilogue) || p.inDigest || p.hasDigest())
}

// hasDigest reports a multipart/digest in p's subtree.
func (p *Part) hasDigest() bool {
	if len(p.Children) == 0 {
		return false
	}
	if mt, _ := p.MediaType(); mt == "multipart/digest" {
		return true
	}
	return slices.ContainsFunc(p.Children, (*Part).hasDigest)
}

// delimiterLines counts the lines of p that rightly start with needle: its
// own delimiter lines (one per child and the close delimiter), split at
// boundary, and those of longer boundaries nested in it.
func (p *Part) delimiterLines(needle []byte, boundary string) int {
	n := p.nestedDelimiters(needle)
	if bytes.HasPrefix(dashBoundary(boundary), needle) {
		n += len(p.Children) + 1
	}
	return n
}

// nestedDelimiters counts the delimiter lines of the multiparts below p that
// start with needle and belong to a longer boundary.
func (p *Part) nestedDelimiters(needle []byte) int {
	n := 0
	for _, c := range p.Children {
		if c.wire == "" {
			continue // not a multipart
		}
		if d := dashBoundary(c.wire); len(d) > len(needle) && bytes.HasPrefix(d, needle) {
			n += len(c.Children) + 1
		}
		n += c.nestedDelimiters(needle)
	}
	return n
}

// strayDelimiter reports a boundary collision in the body of a multipart as
// parsed (Raw); p must be unmodified. Such a body must not be written
// verbatim: it gets a fresh boundary, see prepareBoundaries. The answer is
// kept, so asking at every level of a deep tree stays cheap.
func (p *Part) strayDelimiter() bool {
	if o := p.orig; !o.checked {
		d := readDelimiters(p.rawValue("Content-Type"), p.Boundary)
		o.stray = p.frameCollides(d) || slices.ContainsFunc(d.needles, func(needle []byte) bool {
			return countLines(p.Raw, needle) != p.delimiterLines(needle, p.Boundary)
		})
		o.checked = true
	}
	return p.orig.stray
}

// hasStrayDelimiter reports a multipart in p's subtree, as parsed, with a
// boundary collision.
func (p *Part) hasStrayDelimiter() bool {
	if p.wire == "" {
		return false
	}
	if p.strayDelimiter() {
		return true
	}
	for _, c := range p.Children {
		if c.hasStrayDelimiter() {
			return true
		}
	}
	return false
}

// countLines counts the lines of b (which starts at the start of a line; CR,
// LF and CRLF end one) that start with needle. Linear.
func countLines(b, needle []byte) int {
	n := 0
	for pos := 0; ; {
		i := bytes.Index(b[pos:], needle)
		if i < 0 {
			return n
		}
		at := pos + i
		if at == 0 || b[at-1] == '\n' || b[at-1] == '\r' {
			n++
		}
		// The next match worth looking at starts a later line.
		j := bytes.IndexAny(b[at:], "\r\n")
		if j < 0 {
			return n
		}
		pos = at + j + 1
	}
}

// BodyUnmodified reports whether p's entity body is still exactly as
// parsed (Raw): nothing in the subtree was changed, so a relay can carry
// Raw unchanged after header-only edits (see HeaderBytes). It is false for a
// body with a boundary collision (see strayDelimiter).
func (p *Part) BodyUnmodified() bool {
	p.prepareBoundaries()
	return p.bodyClean
}

// HeaderBytes serialises p's header block (blank line included): the
// block as in the input when the header is unmodified.
func (p *Part) HeaderBytes() ([]byte, error) {
	if p.headerUnmodified() {
		return append([]byte(nil), p.orig.rawHeader...), nil
	}
	var buf bytes.Buffer
	if err := textproto.WriteHeader(&buf, p.Header); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MediaType returns the lower-cased media type and params. A missing
// Content-Type defaults to text/plain as per RFC 2045, or to message/rfc822
// in a multipart/digest (RFC 2046 5.1.5).
func (p *Part) MediaType() (string, map[string]string) {
	ct := p.Header.Get("Content-Type")
	if ct == "" {
		if p.defaultType != "" {
			return p.defaultType, map[string]string{}
		}
		return "text/plain", map[string]string{}
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		// Salvage the type even if params are malformed.
		mt = strings.ToLower(strings.TrimSpace(stripComments(SplitParams(ct)[0])))
		if !isMediaType(mt) {
			// Text is still displayed with something after the type (the
			// ";" before charset= forgotten); anything else is a file.
			if t, _, _ := strings.Cut(mt, " "); strings.HasPrefix(t, "text/") && isMediaType(t) {
				mt = t
			} else {
				mt = "application/octet-stream"
			}
		}
		params = looseParams(ct)
	}
	return mt, params
}

func (p *Part) IsMultipart() bool {
	mt, _ := p.MediaType()
	return strings.HasPrefix(mt, "multipart/")
}

// Parse reads a complete RFC 5322 message.
//
// Every Part.Body, Part.Preamble and Part.Epilogue is a sub-slice of raw (capacity-capped,
// so appending to one never overwrites its neighbours) rather than a copy
// made at each nesting level: a deeply nested message costs O(len(raw))
// memory, not O(depth*len(raw)). Callers must not modify raw afterwards.
func Parse(raw []byte) (*Part, error) {
	ps := &parser{}
	h, n, err := ps.readHeader(raw)
	if err != nil {
		return nil, fmt.Errorf("mimeproc: read header: %w", err)
	}
	count := 1 // the root entity itself
	return ps.parseEntity(h, raw[:n:n], raw[n:], 0, &count, "")
}

// ParseEntity parses one entity from an already separated header and body
// (e.g. Part.Raw under a different header interpretation).
func ParseEntity(h textproto.Header, body []byte) (*Part, error) {
	ps := &parser{}
	count := 1
	return ps.parseEntity(h, nil, body, 0, &count, "")
}

// Reparse parses p's entity body (Raw) again under header h, in p's
// context: a part of a multipart/digest stays message/rfc822 without a
// Content-Type.
func (p *Part) Reparse(h textproto.Header) (*Part, error) {
	ps := &parser{}
	count := 1
	return ps.parseEntity(h, nil, p.Raw, 0, &count, p.defaultType)
}

// parser carries a reusable bufio.Reader for header parsing.
type parser struct {
	rd bytes.Reader
	br *bufio.Reader
	// digests is the number of multipart/digest entities being parsed.
	digests int
}

// readHeader parses the header block at the start of b and returns it with
// the number of bytes it occupied.
func (ps *parser) readHeader(b []byte) (textproto.Header, int, error) {
	if _, ok := ScanHeader(b); !ok {
		return textproto.Header{}, 0, ErrHeaderTooLarge
	}
	ps.rd.Reset(b)
	if ps.br == nil {
		ps.br = bufio.NewReader(&ps.rd)
	} else {
		ps.br.Reset(&ps.rd)
	}
	h, err := textproto.ReadHeader(ps.br)
	if err != nil {
		return h, 0, err
	}
	return h, len(b) - ps.rd.Len() - ps.br.Buffered(), nil
}

// parseEntity parses one entity; defaultType is its type without a
// Content-Type ("": text/plain). rawHeader is h's block as in the input
// (nil when not known).
func (ps *parser) parseEntity(h textproto.Header, rawHeader, body []byte, depth int, count *int, defaultType string) (*Part, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	p := &Part{Header: h, Raw: body[:len(body):len(body)], defaultType: defaultType, inDigest: ps.digests > 0}
	mt, params := p.MediaType()
	childType := ""
	if mt == "multipart/digest" {
		childType = "message/rfc822"
		ps.digests++
		defer func() { ps.digests-- }()
	}
	if !strings.HasPrefix(mt, "multipart/") {
		p.Body = body[:len(body):len(body)]
		p.snapshot(rawHeader, "")
		return p, nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, fmt.Errorf("mimeproc: %s without boundary", mt)
	}
	split := func(boundary string) error {
		p.Children, p.Preamble, p.Epilogue, p.closeTail, p.nl, p.Boundary = nil, nil, nil, nil, "", boundary
		sp, err := ps.splitMultipart(body, boundary, func(ch textproto.Header, chRaw, pb []byte) error {
			if *count++; *count > maxParts {
				return ErrTooManyParts
			}
			child, err := ps.parseEntity(ch, chRaw, pb, depth+1, count, childType)
			if err != nil {
				return err
			}
			p.Children = append(p.Children, child)
			return nil
		})
		if err != nil {
			return err
		}
		if sp.preEnd > 0 {
			p.Preamble = body[:sp.preEnd:sp.preEnd]
		}
		p.closeTail = body[sp.tail:sp.epi:sp.epi]
		if sp.nl != "\r\n" {
			p.nl = sp.nl
		}
		if sp.epi < len(body) {
			p.Epilogue = body[sp.epi:len(body):len(body)]
		}
		return nil
	}
	err := split(boundary)
	if err != nil && !errors.Is(err, ErrTooManyParts) && !errors.Is(err, ErrTooDeep) {
		// A repeated boundary parameter (boundary="A"; boundary="Z"): the
		// last value is used above, but clients that keep the first one
		// read the body split on that. Fall back to it rather than fail
		// the whole message. The part is reported as conflicting (see
		// conflictingContentHeaders).
		if fb := firstParam(h.Get("Content-Type"), "boundary"); fb != "" && fb != boundary {
			err = split(fb)
		}
	}
	if err != nil {
		return nil, err
	}
	if len(p.Children) == 0 {
		return nil, fmt.Errorf("mimeproc: %s has no parts", mt)
	}
	p.snapshot(rawHeader, boundary)
	return p, nil
}

// splitResult is where splitMultipart found the parts of a multipart body:
// the end of the preamble (the start of the first delimiter line), the
// start of what follows "--boundary--" on the close delimiter line, and
// the start of the epilogue (after the close delimiter line).
type splitResult struct {
	preEnd, tail, epi int
	nl                string
}

// splitMultipart walks the body parts of a multipart entity and calls fn with
// each part's header, its header block as in the input and its body (both
// sub-slices of body), and returns where the preamble ends and the close
// delimiter line and epilogue are (see splitResult). It follows
// the delimiter rules of go-message's textproto.MultipartReader (derived from
// mime/multipart) so parse results are unchanged; it only avoids the copy that
// reading every part through an io.Reader would make at each nesting level.
func (ps *parser) splitMultipart(body []byte, boundary string, fn func(textproto.Header, []byte, []byte) error) (splitResult, error) {
	dashBoundary := []byte("--" + boundary)
	nl := []byte("\r\n")
	partsRead := 0
	expectNewPart := false
	pos := 0
	var sp splitResult
	closeAt := func(lineStart, epi int) splitResult {
		sp.tail, sp.epi, sp.nl = lineStart+len(dashBoundary)+2, epi, string(nl)
		return sp
	}
	for {
		// NextPart: read lines until a delimiter line.
		if pos >= len(body) {
			return sp, fmt.Errorf("mimeproc: multipart: NextPart: %w", io.EOF)
		}
		var line []byte
		if end := bytes.IndexByte(body[pos:], '\n'); end >= 0 {
			line = body[pos : pos+end+1]
		} else {
			// Last line without a newline: only a close delimiter is valid.
			if isFinalBoundary(body[pos:], dashBoundary, nl) {
				return closeAt(pos, len(body)), nil
			}
			return sp, fmt.Errorf("mimeproc: multipart: NextPart: %w", io.EOF)
		}
		lineStart := pos
		pos += len(line)
		if isDelimiterLine(line, dashBoundary, &nl, partsRead) {
			if partsRead == 0 {
				sp.preEnd = lineStart
			}
			partsRead++
			// Headers are parsed independently of boundaries, exactly as
			// MultipartReader does, then the body runs to the next delimiter.
			h, hlen, err := ps.readHeader(body[pos:])
			if err != nil {
				return sp, fmt.Errorf("mimeproc: multipart: %w", err)
			}
			bs := pos + hlen
			be, next, err := findBodyEnd(body, bs, dashBoundary, nl)
			if err != nil {
				return sp, err
			}
			if err := fn(h, body[pos:bs:bs], body[bs:be]); err != nil {
				return sp, err
			}
			pos = next
			// The newline before the delimiter was consumed by findBodyEnd,
			// which is what MultipartReader's "expect a new part" state does.
			expectNewPart = true
			continue
		}
		if isFinalBoundary(line, dashBoundary, nl) {
			return closeAt(lineStart, pos), nil
		}
		if expectNewPart {
			return sp, fmt.Errorf("mimeproc: multipart: expecting a new Part; got line %q", line)
		}
		if partsRead == 0 {
			continue // preamble
		}
		return sp, fmt.Errorf("mimeproc: multipart: unexpected line %q", line)
	}
}

// findBodyEnd returns the end of the part body starting at bs (the newline
// before the delimiter is not part of the body) and the offset of the
// delimiter line that follows it.
func findBodyEnd(body []byte, bs int, dashBoundary, nl []byte) (end, next int, err error) {
	if bytes.HasPrefix(body[bs:], dashBoundary) && matchAfter(body[bs:], len(dashBoundary)) {
		return bs, bs, nil // empty body directly followed by the delimiter
	}
	nlDash := make([]byte, 0, len(nl)+len(dashBoundary))
	nlDash = append(append(nlDash, nl...), dashBoundary...)
	from := bs
	for {
		i := bytes.Index(body[from:], nlDash)
		if i < 0 {
			return 0, 0, fmt.Errorf("mimeproc: multipart body: %w", io.ErrUnexpectedEOF)
		}
		at := from + i
		if matchAfter(body[at:], len(nlDash)) {
			return at, at + len(nl), nil
		}
		from = at + len(nlDash)
	}
}

// matchAfter reports whether a delimiter prefix of length n at the start of
// buf is a real delimiter: followed by LWSP, a newline, '-' or end of input.
func matchAfter(buf []byte, n int) bool {
	if len(buf) == n {
		return true
	}
	switch buf[n] {
	case ' ', '\t', '\r', '\n', '-':
		return true
	}
	return false
}

func isFinalBoundary(line, dashBoundary, nl []byte) bool {
	if !bytes.HasPrefix(line, dashBoundary) {
		return false
	}
	rest := line[len(dashBoundary):]
	if !bytes.HasPrefix(rest, []byte("--")) {
		return false
	}
	rest = skipLWSP(rest[2:])
	return len(rest) == 0 || bytes.Equal(rest, nl)
}

func isDelimiterLine(line, dashBoundary []byte, nl *[]byte, partsRead int) bool {
	if !bytes.HasPrefix(line, dashBoundary) {
		return false
	}
	rest := skipLWSP(line[len(dashBoundary):])
	if partsRead == 0 && len(rest) == 1 && rest[0] == '\n' {
		*nl = []byte("\n")
	}
	return bytes.Equal(rest, *nl)
}

func skipLWSP(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

// WriteTo serialises the tree.
func (p *Part) WriteTo(w io.Writer) (int64, error) {
	b, err := p.Bytes()
	if err != nil {
		return 0, err
	}
	n, err := w.Write(b)
	return int64(n), err
}

// Bytes serialises the tree into a single buffer. A subtree that was not
// modified since it was parsed is written exactly as it was parsed, so
// Parse followed by Bytes is the identity (signatures over the content,
// DKIM body hashes, stay valid), except for a multipart with a boundary
// collision: it gets a new boundary (see strayDelimiter).
func (p *Part) Bytes() ([]byte, error) {
	p.prepareBoundaries()
	var buf bytes.Buffer
	buf.Grow(len(p.Raw) + 4096)
	if err := p.write(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// prepareBoundaries sets, bottom-up, which parts are unmodified since they
// were parsed (hdrClean, bodyClean: such a subtree is written from its
// input bytes; bodyUnmodified has checked it for collisions) and
// fixes the boundary of every other multipart, so the single pass of write never has to buffer a
// subtree: a node whose boundary is missing or collides with a line (see
// strayDelimiter) of its preamble, epilogue or one of its (already fixed)
// children's serialisation gets a fresh one. The
// collision check streams each child through a matcher and allocates
// O(1) regardless of the message size.
func (p *Part) prepareBoundaries() {
	defer func() { p.hdrClean = p.headerUnmodified() }()
	if !p.IsMultipart() {
		p.wire = ""
		p.bodyClean = p.bodyUnmodified()
		return
	}
	for _, c := range p.Children {
		c.prepareBoundaries()
	}
	if p.bodyClean = p.bodyUnmodified(); p.bodyClean {
		p.wire = p.Boundary
		return
	}
	mt, params := p.MediaType()
	boundary := params["boundary"]
	collides := boundary == ""
	if !collides {
		// p's own preamble and epilogue too, and the children one by one:
		// the only such lines left may be those of nested longer boundaries.
		d := readDelimiters(p.rawValue("Content-Type"), boundary)
		m := &lineMatcher{needles: d.needles, lines: make([]int, len(d.needles))}
		m.check(func(w writer) { w.Write(p.Preamble) })
		m.check(func(w writer) { w.Write(p.Epilogue) })
		for _, c := range p.Children {
			m.check(func(w writer) { c.write(w) })
		}
		collides = p.frameCollides(d)
		for i, needle := range d.needles {
			collides = collides || m.lines[i] != p.nestedDelimiters(needle)
		}
	}
	if collides {
		params["boundary"] = NewBoundary()
		ct := mime.FormatMediaType(mt, params)
		if ct == "" || readDelimiters([]byte(ct), params["boundary"]).ambiguous {
			// Odd parameters: keep only the boundary.
			ct = mime.FormatMediaType(mt, map[string]string{"boundary": params["boundary"]})
		}
		if ct == "" {
			ct = "multipart/mixed; boundary=" + params["boundary"]
		}
		p.Header.Set("Content-Type", ct)
		p.hdrClean = false
		boundary = params["boundary"]
	}
	p.wire = boundary
}

type writer interface {
	io.Writer
	io.StringWriter
}

// writeHeader writes p's header block: as in the input when unmodified.
func (p *Part) writeHeader(w writer) error {
	if p.hdrClean {
		_, err := w.Write(p.orig.rawHeader)
		return err
	}
	return textproto.WriteHeader(w, p.Header)
}

// write serialises p; prepareBoundaries must have run first.
func (p *Part) write(w writer) error {
	if err := p.writeHeader(w); err != nil {
		return err
	}
	if !p.IsMultipart() {
		_, err := w.Write(p.Body)
		return err
	}
	if p.bodyClean {
		_, err := w.Write(p.Raw)
		return err
	}
	_, params := p.MediaType()
	boundary := params["boundary"]
	if boundary == "" {
		return errors.New("mimeproc: multipart without boundary")
	}
	nl := p.nl
	if nl == "" {
		nl = "\r\n"
	}
	if len(p.Preamble) > 0 {
		w.Write(p.Preamble)
		if p.Preamble[len(p.Preamble)-1] != '\n' {
			w.WriteString(nl)
		}
	}
	for i, c := range p.Children {
		if i > 0 {
			w.WriteString(nl)
		}
		w.WriteString("--" + boundary + nl)
		if err := c.write(w); err != nil {
			return err
		}
	}
	if len(p.Children) > 0 {
		w.WriteString(nl)
	}
	_, err := w.WriteString("--" + boundary + "--")
	tail := p.closeTail
	if tail == nil || (len(p.Epilogue) > 0 && !bytes.HasSuffix(tail, []byte("\n"))) {
		tail = []byte(nl)
	}
	w.Write(tail)
	if len(p.Epilogue) > 0 {
		_, err = w.Write(p.Epilogue)
	}
	return err
}

// lineMatcher counts, for each of its needles (dash-boundaries, see
// countLines), the lines in the bytes written to it that start with it.
// Matches span Write calls; the state is O(1).
type lineMatcher struct {
	needles [][]byte
	lines   []int
	start   []byte // the start of the current line, while it may match
	skip    bool   // done with this line
}

// check streams one segment, which starts at the start of a line.
func (m *lineMatcher) check(fn func(writer)) {
	m.start, m.skip = m.start[:0], false
	fn(m)
	m.endLine()
}

// endLine counts the line start gathered and skips the rest of the line.
func (m *lineMatcher) endLine() {
	if !m.skip {
		for i, needle := range m.needles {
			if bytes.HasPrefix(m.start, needle) {
				m.lines[i]++
			}
		}
	}
	m.start, m.skip = m.start[:0], true
}

func (m *lineMatcher) Write(b []byte) (int, error) {
	n := len(b)
	for len(b) > 0 {
		if m.skip {
			i := bytes.IndexAny(b, "\r\n")
			if i < 0 {
				return n, nil
			}
			b = b[i+1:]
			m.skip = false
			continue
		}
		c := b[0]
		b = b[1:]
		if c == '\n' || c == '\r' {
			m.endLine()
			m.skip = false
			continue
		}
		m.start = append(m.start, c)
		if l := len(m.start); l <= 2 && c != '-' {
			m.start, m.skip = m.start[:0], true
		} else if l == maxBoundaryLen+2 {
			m.endLine()
		}
	}
	return n, nil
}

func (m *lineMatcher) WriteString(s string) (int, error) {
	return m.Write([]byte(s))
}

func NewBoundary() string {
	var b [12]byte
	rand.Read(b[:])
	return "secmail-" + hex.EncodeToString(b[:])
}

// SplitParams splits a header value at the ';' separators that are not
// inside a quoted string, so `name="logo.gif;.js"` stays one parameter.
// The first element is the value before the first parameter.
func SplitParams(v string) []string {
	var out []string
	quoted, esc, start := false, false, 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case esc:
			esc = false
		case quoted && c == '\\':
			esc = true
		case c == '"':
			quoted = !quoted
		case c == ';' && !quoted:
			out = append(out, v[start:i])
			start = i + 1
		}
	}
	return append(out, v[start:])
}

// ParamPair splits one "key=value" segment of SplitParams: the key is
// lower-cased, without RFC 822 comments and leading zeros of an RFC 2231
// section number, and a quoted value is unquoted (backslash escapes removed).
func ParamPair(seg string) (key, val string, ok bool) {
	k, val, ok := strings.Cut(seg, "=")
	if !ok {
		return "", "", false
	}
	k = sectionNumber(strings.ToLower(strings.TrimSpace(stripComments(k))))
	val = strings.TrimSpace(val)
	if len(val) >= 1 && val[0] == '"' {
		var b strings.Builder
		esc := false
		for i := 1; i < len(val); i++ {
			c := val[i]
			if esc {
				b.WriteByte(c)
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				break
			}
			b.WriteByte(c)
		}
		val = b.String()
	}
	return k, val, k != ""
}

// sectionNumber removes leading zeros from the RFC 2231 section number of a
// parameter name: name*00 is name*0 to lenient readers.
func sectionNumber(k string) string {
	i := strings.IndexByte(k, '*') + 1
	if i == 0 {
		return k
	}
	n := strings.TrimLeft(k[i:], "0")
	if n == k[i:] {
		return k
	}
	if n == "" || n[0] < '0' || n[0] > '9' {
		n = "0" + n
	}
	return k[:i] + n
}

// firstParam returns the first value of parameter key in a header value, or
// "" (see repeatedParams).
func firstParam(v, key string) string {
	for _, s := range SplitParams(v)[1:] {
		if k, val, ok := ParamPair(s); ok && k == key {
			return val
		}
	}
	return ""
}

// repeatedParams reports whether header value v repeats a parameter with
// different values. mime.ParseMediaType rejects any repeat, and the lenient
// fallback keeps the last value, while other clients keep the first.
func repeatedParams(v string) bool {
	if !strings.Contains(v, ";") {
		return false
	}
	if _, _, err := mime.ParseMediaType(v); err == nil {
		return false
	}
	seen := map[string]string{}
	for _, s := range SplitParams(v)[1:] {
		k, val, ok := ParamPair(s)
		if !ok {
			continue
		}
		if prev, dup := seen[k]; dup && prev != val {
			return true
		}
		seen[k] = val
	}
	return false
}

// looseParams extracts key=value pairs from a header that
// mime.ParseMediaType rejected (unquoted spaces, raw 8-bit bytes, ...),
// keeping the last value of a repeated parameter. Quoted values may contain
// ';'.
func looseParams(v string) map[string]string {
	out := map[string]string{}
	for _, s := range SplitParams(v)[1:] {
		if k, val, ok := ParamPair(s); ok {
			out[k] = val
		}
	}
	return out
}
