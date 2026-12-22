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
	"maps"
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
	// Set by prepareBoundaries for write: the header, and the body, are
	// as parsed (written from orig.rawHeader, and Raw).
	hdrClean, bodyClean bool
	// collides: a line of the part as it is to be written may pass for one of
	// its delimiters (set by write to a collisionSink).
	collides bool
	// cache holds what was read from the headers.
	cache partCache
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
	ctype     []byte // the raw Content-Type value
	// For a multipart: whether it is in a multipart/digest or holds one, the
	// state of its children, and where in raw their delimiter lines, their
	// bodies and the close delimiter line (-1: there is none) start.
	digest  bool
	kids    []*origState
	kidAt   [][2]int
	closeAt int
	// tree is what p was parsed with; stray is the answer of strayDelimiter
	// once that is checked.
	tree  *parsedTree
	stray bool
}

// parsedTree is one parsed entity with all below it: its boundary collisions
// are looked for in one pass.
type parsedTree struct {
	root    *origState
	checked bool
	limits  *limits // shared with the message it was found in
}

// snapshot records p as just parsed; rawHeader is its header block as in
// the input (nil when not known).
func (ps *parser) snapshot(p *Part, rawHeader []byte, param string, sp splitResult) {
	o := &origState{rawHeader: rawHeader, raw: p.Raw, preamble: p.Preamble, epilogue: p.Epilogue,
		closeTail: p.closeTail, boundary: p.Boundary, param: param, multipart: p.Children != nil}
	o.tree = ps.tree
	if o.multipart {
		o.ctype, o.kidAt, o.closeAt = p.rawValue("Content-Type"), sp.kidAt, sp.closeAt
		o.digest = p.inDigest || p.hasDigest()
		for _, c := range p.Children {
			o.kids = append(o.kids, c.orig)
		}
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
	mt, params := p.mediaType()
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

// frameCollides is the same for a multipart as parsed.
func (o *origState) frameCollides(d delimiters) bool {
	return d.ambiguous && (!isBlank(o.preamble) || !isBlank(o.epilogue) || o.digest)
}

// hasDigest reports a multipart/digest in p's subtree.
func (p *Part) hasDigest() bool {
	if len(p.Children) == 0 {
		return false
	}
	if mt, _ := p.mediaType(); mt == "multipart/digest" {
		return true
	}
	return slices.ContainsFunc(p.Children, (*Part).hasDigest)
}

// strayDelimiter reports a boundary collision in the body of a multipart as
// parsed (Raw). Such a body must not be written verbatim: it gets a fresh
// boundary, see prepareBoundaries. The answers for everything it was parsed
// with are found at once and kept.
func (p *Part) strayDelimiter() bool {
	if t := p.orig.tree; !t.checked {
		t.root.emit(&collisionSink{}, true)
		t.checked = true
	}
	return p.orig.stray
}

// emit writes a body as parsed to s, delimiter lines marked; with mark, the
// multiparts that collide are recorded in their stray.
func (o *origState) emit(s *collisionSink, mark bool) {
	if !o.multipart {
		s.Write(o.raw)
		return
	}
	hit := new(bool)
	if mark {
		hit = &o.stray
	}
	d := readDelimiters(o.ctype, o.boundary)
	*hit = o.frameCollides(d)
	s.open(d, o.boundary, hit)
	pos := 0
	for i, k := range o.kids {
		at := o.kidAt[i]
		s.Write(o.raw[pos:at[0]])
		s.delimiter()
		s.Write(o.raw[at[0]:at[1]])
		k.emit(s, mark)
		pos = at[1] + len(k.raw)
	}
	if o.closeAt >= 0 {
		s.Write(o.raw[pos:o.closeAt])
		s.delimiter()
		pos = o.closeAt
	}
	s.Write(o.raw[pos:])
	s.close()
}

// hasStrayDelimiter reports a multipart in p's subtree, as parsed, with a
// boundary collision.
func (p *Part) hasStrayDelimiter() bool {
	if !p.orig.multipart {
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
	mt, params := p.mediaType()
	return mt, maps.Clone(params)
}

// mediaType is MediaType; the parameters must not be changed.
func (p *Part) mediaType() (string, map[string]string) {
	m := &p.cache.media
	if ct := p.Header.Get("Content-Type"); !m.done || m.ct != ct || m.def != p.defaultType {
		m.done, m.ct, m.def = true, ct, p.defaultType
		m.mt, m.params = p.readMediaType(ct)
	}
	return m.mt, m.params
}

func (p *Part) readMediaType(ct string) (string, map[string]string) {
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
			mt = "application/octet-stream"
			if t, ok := salvagedTextType(ct); ok {
				ct = t
				mt, _, _ = strings.Cut(strings.ToLower(t), ";")
			}
		}
		params = looseParams(ct)
	}
	return mt, params
}

func (p *Part) IsMultipart() bool {
	mt, _ := p.mediaType()
	return strings.HasPrefix(mt, "multipart/")
}

// Parse reads a complete RFC 5322 message.
//
// Every Part.Body, Part.Preamble and Part.Epilogue is a sub-slice of raw (capacity-capped,
// so appending to one never overwrites its neighbours) rather than a copy
// made at each nesting level: a deeply nested message costs O(len(raw))
// memory, not O(depth*len(raw)). Callers must not modify raw afterwards.
func Parse(raw []byte) (*Part, error) {
	return parse(raw, newLimits(len(raw)))
}

func parse(raw []byte, l *limits) (*Part, error) {
	ps := &parser{limits: l}
	h, n, err := ps.readHeader(raw)
	if err != nil {
		return nil, fmt.Errorf("mimeproc: read header: %w", err)
	}
	return ps.parseRoot(h, raw[:n:n], raw[n:], "")
}

// ParseEntity parses one entity from an already separated header and body
// (e.g. Part.Raw under a different header interpretation).
func ParseEntity(h textproto.Header, body []byte) (*Part, error) {
	ps := &parser{limits: newLimits(len(body))}
	return ps.parseRoot(h, nil, body, "")
}

// Reparse parses p's entity body (Raw) again under header h, in p's
// context: a part of a multipart/digest stays message/rfc822 without a
// Content-Type.
func (p *Part) Reparse(h textproto.Header) (*Part, error) {
	l := p.limits()
	if l == nil {
		l = newLimits(len(p.Raw))
	}
	ps := &parser{limits: l}
	return ps.parseRoot(h, nil, p.Raw, p.defaultType)
}

// parser carries a reusable bufio.Reader for header parsing.
type parser struct {
	rd bytes.Reader
	br *bufio.Reader
	// digests is the number of multipart/digest entities being parsed.
	digests int
	tree    *parsedTree
	limits  *limits
}

// parseRoot is parseEntity for the outermost entity.
func (ps *parser) parseRoot(h textproto.Header, rawHeader, body []byte, defaultType string) (*Part, error) {
	ps.tree = &parsedTree{limits: ps.limits}
	count := 1 // the root entity itself
	p, err := ps.parseEntity(h, rawHeader, body, 0, &count, defaultType)
	if err != nil {
		return nil, err
	}
	ps.tree.root = p.orig
	return p, nil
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
	mt, params := p.mediaType()
	childType := ""
	if mt == "multipart/digest" {
		childType = "message/rfc822"
		ps.digests++
		defer func() { ps.digests-- }()
	}
	if !strings.HasPrefix(mt, "multipart/") {
		p.Body = body[:len(body):len(body)]
		ps.snapshot(p, rawHeader, "", splitResult{})
		return p, nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, fmt.Errorf("mimeproc: %s without boundary", mt)
	}
	var sp splitResult
	split := func(boundary string) (err error) {
		p.Children, p.Preamble, p.Epilogue, p.closeTail, p.nl, p.Boundary = nil, nil, nil, nil, "", boundary
		sp, err = ps.splitMultipart(body, boundary, func(ch textproto.Header, chRaw, pb []byte) error {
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
		if sp.closeAt >= 0 {
			p.closeTail = body[sp.tail:sp.epi:sp.epi]
		}
		if sp.nl != "\r\n" {
			p.nl = sp.nl
		}
		if sp.epi < len(body) {
			p.Epilogue = body[sp.epi:len(body):len(body)]
		}
		return nil
	}
	err := split(boundary)
	if err == nil && sp.closeAt < 0 || err != nil && !errors.Is(err, ErrTooManyParts) && !errors.Is(err, ErrTooDeep) {
		// A repeated boundary parameter (boundary="A"; boundary="Z"): the
		// last value is used above, but clients that keep the first one
		// read the body split on that. Fall back to it rather than fail
		// the whole message (or take it for one without its end). The part is
		// reported as conflicting (see conflictingContentHeaders).
		if fb := firstParam(h.Get("Content-Type"), "boundary"); fb != "" && fb != boundary {
			last := err
			if err = split(fb); last == nil && (err != nil || sp.closeAt < 0) {
				err = split(boundary)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if len(p.Children) == 0 {
		return nil, fmt.Errorf("mimeproc: %s has no parts", mt)
	}
	ps.snapshot(p, rawHeader, boundary, sp)
	return p, nil
}

// splitResult is where splitMultipart found the parts of a multipart body:
// the end of the preamble (the start of the first delimiter line), the
// start of what follows "--boundary--" on the close delimiter line, and
// the start of the epilogue (after the close delimiter line); for each part,
// where its delimiter line and its body start; and where the close delimiter
// line starts, -1 without one (the last part ends with the body then).
type splitResult struct {
	preEnd, tail, epi int
	nl                string
	kidAt             [][2]int
	closeAt           int
}

// splitMultipart walks the body parts of a multipart entity and calls fn with
// each part's header, its header block as in the input and its body (both
// sub-slices of body), and returns where the preamble ends and the close
// delimiter line and epilogue are (see splitResult). It follows
// the delimiter rules of go-message's textproto.MultipartReader (derived from
// mime/multipart) so parse results are unchanged; it only avoids the copy that
// reading every part through an io.Reader would make at each nesting level,
// and it takes the end of the body for the end of the last part when the close
// delimiter is missing (RFC 2046 5.1.2: the outer delimiter ends the inner
// multipart too).
func (ps *parser) splitMultipart(body []byte, boundary string, fn func(textproto.Header, []byte, []byte) error) (splitResult, error) {
	dashBoundary := []byte("--" + boundary)
	nl := []byte("\r\n")
	partsRead := 0
	expectNewPart := false
	pos := 0
	var sp splitResult
	closeAt := func(lineStart, epi int) splitResult {
		sp.tail, sp.epi, sp.nl, sp.closeAt = lineStart+len(dashBoundary)+2, epi, string(nl), lineStart
		return sp
	}
	unclosed := func() splitResult {
		sp.epi, sp.nl, sp.closeAt = len(body), string(nl), -1
		return sp
	}
	for {
		// NextPart: read lines until a delimiter line.
		if pos >= len(body) {
			if partsRead > 0 {
				return unclosed(), nil
			}
			return sp, fmt.Errorf("mimeproc: multipart: NextPart: %w", io.EOF)
		}
		var line []byte
		if end := bytes.IndexByte(body[pos:], '\n'); end >= 0 {
			line = body[pos : pos+end+1]
		} else {
			// Last line without a newline: a close delimiter, or that of a
			// part cut off before it started.
			if isFinalBoundary(body[pos:], dashBoundary, nl) {
				return closeAt(pos, len(body)), nil
			}
			if bytes.HasPrefix(body[pos:], dashBoundary) && len(skipLWSP(body[pos+len(dashBoundary):])) == 0 {
				if partsRead == 0 {
					sp.preEnd = pos
				}
				end := len(body)
				sp.kidAt = append(sp.kidAt, [2]int{pos, end})
				if err := fn(textproto.Header{}, body[end:end:end], body[end:]); err != nil {
					return sp, err
				}
				return unclosed(), nil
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
			be, next := findBodyEnd(body, bs, dashBoundary, nl)
			sp.kidAt = append(sp.kidAt, [2]int{lineStart, bs})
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
// delimiter line that follows it; both the end of body when none does.
func findBodyEnd(body []byte, bs int, dashBoundary, nl []byte) (end, next int) {
	if bytes.HasPrefix(body[bs:], dashBoundary) && matchAfter(body[bs:], len(dashBoundary)) {
		return bs, bs // empty body directly followed by the delimiter
	}
	nlDash := make([]byte, 0, len(nl)+len(dashBoundary))
	nlDash = append(append(nlDash, nl...), dashBoundary...)
	from := bs
	for {
		i := bytes.Index(body[from:], nlDash)
		if i < 0 {
			return len(body), len(body)
		}
		at := from + i
		if matchAfter(body[at:], len(nlDash)) {
			return at, at + len(nl)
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

// prepareBoundaries sets which parts are unmodified since they were parsed
// (hdrClean, bodyClean: such a subtree is written from its input bytes;
// bodyUnmodified has checked it for collisions) and gives every other
// multipart whose boundary is missing or collides with a line (see
// strayDelimiter) a fresh one. The check streams what is to be written through
// a collisionSink once, whatever the depth, and allocates little regardless of
// the message size.
func (p *Part) prepareBoundaries() {
	p.markClean()
	if p.bodyClean || !p.IsMultipart() {
		return
	}
	p.write(&collisionSink{})
	p.renewBoundaries()
}

// markClean sets hdrClean and bodyClean bottom-up, and gives a multipart
// without a boundary one.
func (p *Part) markClean() {
	for _, c := range p.Children {
		c.markClean()
	}
	p.bodyClean, p.collides = p.bodyUnmodified(), false
	if !p.bodyClean && p.IsMultipart() {
		if _, params := p.mediaType(); params["boundary"] == "" {
			p.newBoundary()
		}
	}
	p.hdrClean = p.headerUnmodified()
}

// renewBoundaries gives the multiparts that collide a fresh boundary, which
// no line in them starts with.
func (p *Part) renewBoundaries() {
	if p.bodyClean || !p.IsMultipart() {
		return
	}
	if p.collides {
		p.newBoundary()
		p.hdrClean = false
	}
	for _, c := range p.Children {
		c.renewBoundaries()
	}
}

func (p *Part) newBoundary() {
	mt, params := p.MediaType()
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
	sink, _ := w.(*collisionSink)
	if p.bodyClean {
		if sink != nil {
			p.orig.emit(sink, false)
			return nil
		}
		_, err := w.Write(p.Raw)
		return err
	}
	_, params := p.mediaType()
	boundary := params["boundary"]
	if boundary == "" {
		return errors.New("mimeproc: multipart without boundary")
	}
	delimiter := func() {}
	if sink != nil {
		d := readDelimiters(p.rawValue("Content-Type"), boundary)
		p.collides = p.frameCollides(d)
		sink.open(d, boundary, &p.collides)
		defer sink.close()
		delimiter = sink.delimiter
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
		delimiter()
		w.WriteString("--" + boundary + nl)
		if err := c.write(w); err != nil {
			return err
		}
	}
	if len(p.Children) > 0 {
		w.WriteString(nl)
	}
	delimiter()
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

// collisionSink finds the multiparts written to it that have a boundary
// collision (see frameCollides): every line is matched once, against the
// needles of all multiparts around it together (needleSet).
type collisionSink struct {
	parts []openPart
	set   needleSet
	line  []byte // the start of the current line, while it may match
	skip  bool   // done with this line
	real  int    // the current line is a delimiter line of parts[real-1]
}

type openPart struct {
	own int   // the length of its own dashBoundary
	hit *bool // it collides
}

// open is called where the body of a multipart starts, close where it ends.
func (s *collisionSink) open(d delimiters, boundary string, hit *bool) {
	s.parts = append(s.parts, openPart{len(dashBoundary(boundary)), hit})
	s.set.open(d.needles)
}

func (s *collisionSink) close() {
	if !s.skip {
		s.endLine()
	}
	s.set.close()
	s.parts = s.parts[:len(s.parts)-1]
}

// delimiter is called where a delimiter line of the innermost open multipart
// starts.
func (s *collisionSink) delimiter() { s.real = len(s.parts) }

// endLine matches the line start gathered and skips the rest of the line.
func (s *collisionSink) endLine() {
	real, longest := s.real-1, 0
	if real >= 0 {
		longest = s.parts[real].own // parsers match the longest open boundary
	}
	s.set.match(s.line, func(i, n int) bool {
		if i == real || n < longest {
			return true
		}
		*s.parts[i].hit = true
		return false // one is enough, however many lines there are
	})
	s.line, s.skip, s.real = s.line[:0], true, 0
}

func (s *collisionSink) Write(b []byte) (int, error) {
	n := len(b)
	for len(b) > 0 {
		if s.skip {
			i := bytes.IndexAny(b, "\r\n")
			if i < 0 {
				return n, nil
			}
			b = b[i+1:]
			s.skip = false
			continue
		}
		c := b[0]
		b = b[1:]
		if c == '\n' || c == '\r' {
			if len(s.line) >= 2 {
				s.endLine()
			}
			s.line, s.skip, s.real = s.line[:0], false, 0
			continue
		}
		s.line = append(s.line, c)
		if l := len(s.line); l <= 2 && c != '-' {
			s.line, s.skip = s.line[:0], true
		} else if l == maxBoundaryLen+2 {
			s.endLine()
		}
	}
	return n, nil
}

func (s *collisionSink) WriteString(b string) (int, error) {
	return s.Write([]byte(b))
}

// needleSet holds the needles (see delimiters) of the multiparts open around a
// line, to match its start against all of them at once: the cost of a line
// does not depend on how many there are. A trie; node 0 is the empty string.
type needleSet struct {
	nodes []needleNode
	marks []needleMark // for each open multipart
}

type needleNode struct {
	kids   []needleKid
	owners []int // the multiparts (by depth, ascending) this is a needle of
}

type needleKid struct {
	c  byte
	to int
}

type needleMark struct {
	nodes   int   // how many there were before
	touched []int // which got a child or an owner
}

// open adds the needles of a multipart in the ones open.
func (s *needleSet) open(needles [][]byte) {
	if len(s.nodes) == 0 {
		s.nodes = make([]needleNode, 1)
	}
	m := needleMark{nodes: len(s.nodes)}
	for _, needle := range needles {
		n := 0
		for _, c := range needle {
			to := s.nodes[n].next(c)
			if to == 0 {
				to = len(s.nodes)
				s.nodes[n].kids = append(s.nodes[n].kids, needleKid{c, to})
				m.touched = append(m.touched, n)
				s.nodes = append(s.nodes, needleNode{})
			}
			n = to
		}
		s.nodes[n].owners = append(s.nodes[n].owners, len(s.marks))
		m.touched = append(m.touched, n)
	}
	s.marks = append(s.marks, m)
}

// close removes those of the innermost one.
func (s *needleSet) close() {
	depth := len(s.marks) - 1
	m := s.marks[depth]
	s.marks = s.marks[:depth]
	s.nodes = s.nodes[:m.nodes]
	for _, i := range m.touched {
		if i < m.nodes {
			n := &s.nodes[i]
			n.kids = slices.DeleteFunc(n.kids, func(k needleKid) bool { return k.to >= m.nodes })
			n.owners = slices.DeleteFunc(n.owners, func(o int) bool { return o >= depth })
		}
	}
}

func (n *needleNode) next(c byte) int {
	for _, k := range n.kids {
		if k.c == c {
			return k.to
		}
	}
	return 0
}

// match calls keep with the depth of each multipart that has a needle line
// starts with and that needle's length; false: that needle is no longer
// looked for.
func (s *needleSet) match(line []byte, keep func(depth, n int) bool) {
	if len(s.nodes) == 0 {
		return
	}
	at := 0
	for i := 0; ; i++ {
		n := &s.nodes[at]
		if len(n.owners) > 0 {
			n.owners = slices.DeleteFunc(n.owners, func(o int) bool { return !keep(o, i) })
		}
		if i == len(line) {
			return
		}
		if at = n.next(line[i]); at == 0 {
			return
		}
	}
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
