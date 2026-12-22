package dlp

import (
	"bufio"
	"cmp"
	"container/heap"
	"math"
	"slices"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ledongthuc/pdf"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/unicode"
)

// A PDF says where text is drawn, not what separates it: most producers
// write a table as one text object that moves between cells. The text of a
// PDF is therefore read by position (pdfSep), as poppler and browsers do.
//
// Positions can mislead the other way: a value drawn digit by digit in the
// boxes of a form, or in a font whose widths are missing or wrong, falls
// apart. A second reading (pdfText.join) joins what looks like the pieces of
// one value (see joins). It is scanned under the same location, where equal
// values count once, and only when it differs from the first.

// pdfSep is what the positions of two consecutive strings put between them.
type pdfSep int

const (
	pdfNone pdfSep = iota // the same word
	pdfSpace
	pdfCell // another column
	pdfWrap // the next line of the same table cell
	pdfLine
)

// Distances, in units of the font size (em), that make a separator. A word
// space is 0.2-0.35 em (LaTeX writes it as a movement, not a character),
// kerning stays below 0.15 em. The least column gap of a LaTeX table is
// 1.2 em.
const (
	pdfSpaceGap = 0.17
	pdfCellGap  = 0.9
	pdfLineGap  = 0.5
	// pdfNearGap bounds the gap over which the groups of one number
	// ("900101" "-" "1234567") are joined: columns are further apart.
	pdfNearGap = 3
	// pdfTightGap is less than most word spaces and column gaps.
	pdfTightGap = 0.3
	// Lines of a wrapped cell are at most pdfWrapGap apart, and the cell
	// after it starts at most pdfRowHeight above its last line.
	pdfWrapGap   = 2
	pdfRowHeight = 12
)

// cellJoin stands between six and seven digits of a PDF that were joined
// across the gap between two cells: a resident number typed into two boxes,
// or a date (YYMMDD) beside an amount. Only kr_rrn reads across it, and only
// where a label or a column header says so (see checkRRN).
const cellJoin = "\x1e"

// numberBytes are the characters of a written number, maxNumberLen the
// length of the longest (a card number with separators).
const (
	numberBytes  = "0123456789-"
	maxNumberLen = 19
)

// pdfJoint describes the boundary between two pieces of text.
type pdfJoint struct {
	sep pdfSep
	gap float64 // em, along the line
	// unsure: glyph widths needed to place the end of the first piece are
	// unknown, so the pieces may touch.
	unsure bool
}

// maxPDFPiece bounds the text held to decide about a joint. Longer pieces
// are never joined.
const maxPDFPiece = 4 << 10

// maxPDFRun bounds the joined pieces looked at together. pdfTestFactor and
// pdfTestFloor bound the text tested for whole values (holdsPDFValue) to a
// multiple of the text of the document.
const (
	maxPDFRun     = 256
	pdfTestFactor = 4
	pdfTestFloor  = 64 << 10
)

// pdfText collects the text of one PDF: pos is the reading by position,
// join the one with split values joined. Both feed one sink.
type pdfText struct {
	x         *extractor
	loc       string
	out       func(string, int, int, bool)
	pos, join *textWriter
	joined    bool // join holds something pos does not

	// spaced: the document writes the spaces between words as characters.
	// Then a movement without one is no word space but a column gap,
	// however small (tables without padding). guessed are the word spaces
	// in pos.buf and join.buf written before that was known.
	spaced  bool
	guessed [2][]int

	open  bool // cur is being written
	long  bool // cur outgrew maxPDFPiece and was passed on
	joint pdfJoint
	cur   []byte
	prev  pdfPiece
	lastB byte // last byte of pos
	tests int  // bytes left to test with holdsPDFValue
}

// pdfPiece is the previous piece, and the run of joined pieces it ends.
type pdfPiece struct {
	text   string
	runes  int
	space  bool // white space follows text
	run    string
	pieces int
	maxGap float64 // the widest gap inside run
}

// newPDFText opens the text of loc. The readings hold the same text, so
// only the first is charged to the inflate budget.
func (x *extractor) newPDFText(loc string) *pdfText {
	t := &pdfText{x: x, loc: loc, pos: x.newText(loc, true), join: x.newText(loc, false), tests: pdfTestFloor}
	t.pos.out = func(text string, lo, hi int, _ bool) {
		t.guessed[0] = nil
		t.sink(text, lo, hi, false)
	}
	t.join.out = func(text string, lo, hi int, _ bool) {
		t.guessed[1] = nil
		if t.joined {
			t.sink(text, lo, hi, false)
		}
	}
	return t
}

func (t *pdfText) sink(text string, lo, hi int, last bool) {
	if t.out == nil {
		t.out = t.x.sink(t.loc)
	}
	t.out(text, lo, hi, last)
}

// close hands what is left of both readings to the sink.
func (t *pdfText) close() {
	t.endPiece()
	if t.out == nil && !t.joined && strings.TrimSpace(string(t.pos.buf)) == "" {
		return
	}
	t.sink(string(t.pos.buf), t.pos.lo, len(t.pos.buf), !t.joined)
	if t.joined {
		t.sink(string(t.join.buf), t.join.lo, len(t.join.buf), true)
	}
	t.pos.buf, t.join.buf = nil, nil
}

// maxPDFGuessed bounds the word spaces remembered in pdfText.guessed.
const maxPDFGuessed = 1 << 12

// guess remembers that the separator just written to reading i is a guess.
func (t *pdfText) guess(i int, w *textWriter, sep string) {
	if sep == " " && !t.spaced && len(w.buf) > 0 && len(t.guessed[i]) < maxPDFGuessed {
		t.guessed[i] = append(t.guessed[i], len(w.buf)-1)
	}
}

// setSpaced makes the word spaces written so far column gaps.
func (t *pdfText) setSpaced() {
	t.spaced = true
	if t.open && t.joint.sep == pdfSpace {
		t.joint.sep = pdfCell
	}
	for i, w := range []*textWriter{t.pos, t.join} {
		for _, at := range t.guessed[i] {
			w.buf[at] = cellSep[0]
		}
		t.guessed[i] = nil
	}
}

// show appends text that follows the previous one across j; false once the
// budget or ctx stopped the text.
func (t *pdfText) show(text string, j pdfJoint) bool {
	if j.sep == pdfSpace && t.open && !t.long && atHyphen(string(t.cur[max(0, len(t.cur)-2):]), text) {
		j.sep = pdfNone
	}
	if j.sep != pdfNone || !t.open {
		if !t.endPiece() {
			return false
		}
		sep := j.sep.String()
		if sep == " " && (t.lastB == ' ' || text[0] == ' ') {
			sep = ""
		}
		if !t.pos.write(sep) {
			return false
		}
		t.guess(0, t.pos, sep)
		t.open, t.joint = true, j
	}
	t.lastB = text[len(text)-1]
	if !t.pos.write(text) {
		return false
	}
	if t.long {
		return t.join.write(text)
	}
	t.cur = append(t.cur, text...)
	if len(t.cur) > maxPDFPiece {
		t.long = true
		ok := t.join.write(t.joint.sep.String()) && t.join.write(string(t.cur))
		t.cur, t.prev = t.cur[:0], pdfPiece{}
		return ok
	}
	return true
}

// endPiece decides whether the current piece continues the previous one and
// writes it to the joined reading.
func (t *pdfText) endPiece() bool {
	open, long := t.open, t.long
	t.open, t.long = false, false
	if !open || long {
		return true
	}
	text := string(t.cur)
	t.cur = t.cur[:0]
	sep := t.joint.sep.String()
	next := pdfPiece{text: strings.TrimSpace(text), pieces: 1, space: strings.HasSuffix(text, " ")}
	next.runes = utf8.RuneCountInString(next.text)
	next.run = next.text
	t.tests += pdfTestFactor * len(text)
	with, glued := t.prev.joins(next, t.joint, t.holdsValue)
	if glued {
		t.joined = true
		sep = with
		if t.prev.space {
			with = " " + with
		}
		if run := t.prev.run + with + next.text; len(run) <= maxPDFRun {
			next.run = run
		}
		next.pieces = t.prev.pieces + 1
		next.maxGap = max(t.prev.maxGap, math.Abs(t.joint.gap))
	}
	t.prev = next
	if !t.join.write(sep) {
		return false
	}
	if !glued {
		t.guess(1, t.join, sep)
	}
	return t.join.write(text)
}

// breakText ends the line where the document says nothing about positions
// (the edges of pages and forms).
func (t *pdfText) breakText() bool {
	ok := t.endPiece()
	t.prev = pdfPiece{}
	return ok
}

func (s pdfSep) String() string {
	switch s {
	case pdfSpace:
		return " "
	case pdfCell:
		return cellSep
	case pdfWrap:
		return "\v"
	case pdfLine:
		return "\n"
	}
	return ""
}

// joins reports whether next may continue the value p ends with although j
// separates them, and what to write between them. Pieces that hold a whole
// value stay apart: joined to their neighbours they would count twice, as
// two values.
func (p pdfPiece) joins(next pdfPiece, j pdfJoint, holdsValue func(string) bool) (string, bool) {
	if p.text == "" || next.text == "" || j.sep == pdfNone {
		return "", false
	}
	l, f := p.text[len(p.text)-1], next.text[0]
	gap := math.Abs(j.gap)
	sep := j.sep
	switch {
	case sep == pdfWrap:
		sep = pdfLine
	case sep == pdfCell && gap <= pdfCellGap:
		sep = pdfSpace
	}
	hyphen := atHyphen(p.text, next.text)
	digits := isDigitByte(l) && isDigitByte(f)
	with, ok := "", false
	switch {
	case p.runes == 1 && next.runes == 1:
		// Glyph by glyph: the boxes of a form, wide tracking.
		ok = true
	case j.unsure:
		ok = true
	case hyphen && (sep != pdfCell || gap <= pdfNearGap):
		// Wrapped at the hyphen, or its groups placed apart.
		if sep == pdfSpace {
			return "", true // "4111-1111-1111" is no whole value here
		}
		ok = true
	case digits && sep != pdfLine && gap <= pdfNearGap:
		// The first reading writes a space between the groups of a number,
		// which the detectors accept; as another spelling it would count
		// again.
		groups := numberGroups(p.text, next.text)
		ok = groups && j.sep != pdfSpace || !groups &&
			gap <= pdfCellGap && (gap < pdfTightGap || p.runes <= 2 || next.runes <= 2) &&
			len(p.run)-len(strings.TrimRight(p.run, numberBytes))+
				len(next.text)-len(strings.TrimLeft(next.text, numberBytes)) <= maxNumberLen
	case j.sep == pdfWrap && digits && numberGroups(p.text, next.text):
		// A card number wrapped at a space.
		if ok = true; !p.space {
			with = " "
		}
	case sep == pdfLine:
		ok = isWrappedToken(p.text, f)
	case j.sep == pdfCell && (l == ':' || l == '=' || strings.HasSuffix(p.text, "：")):
		with, ok = " ", true // a label and its value
	}
	if !ok {
		return "", false
	}
	if p.pieces > 2 && gap > 1.8*p.maxGap+0.1 {
		return "", false // clearly wider than inside the run: another field
	}
	if j.sep != pdfSpace && digitRun(p.run, true) == 6 && digitRun(next.text, false) == 7 {
		with = cellJoin
	}
	return with, !(p.runes > 1 && holdsValue(p.run)) && !(next.runes > 1 && holdsValue(next.text))
}

// atHyphen reports that a and b meet at the hyphen of a number.
func atHyphen(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	l, f := a[len(a)-1], b[0]
	return l == '-' && isDigitByte(f) && (len(a) == 1 || isDigitByte(a[len(a)-2])) ||
		f == '-' && isDigitByte(l) && (len(b) == 1 || isDigitByte(b[1]))
}

// digitRun counts the digits s starts with, or ends with (back).
func digitRun(s string, back bool) int {
	n := 0
	for n < len(s) && (back && isDigitByte(s[len(s)-1-n]) || !back && isDigitByte(s[n])) {
		n++
	}
	return n
}

// numberGroups reports digits split where identity numbers, mobile and card
// numbers are written in groups.
func numberGroups(a, b string) bool {
	switch la, lb := digitRun(a, true), digitRun(b, false); {
	case la == 6 && lb == 7, la == 4 && lb == 4, la == 4 && lb == 6, la == 6 && (lb == 4 || lb == 5):
		return true
	case la == 3 && (lb == 3 || lb == 4):
		return strings.HasPrefix(a[len(a)-3:], "01")
	}
	return false
}

// isWrappedToken reports a line ending in a long word that is no ordinary
// one (keys, tokens, addresses) and may go on with f on the next.
func isWrappedToken(s string, f byte) bool {
	if !isAlnumByte(f) && strings.IndexByte("_-./+=@", f) < 0 {
		return false
	}
	w := s[strings.LastIndexByte(s, ' ')+1:]
	if len(w) < 12 || !isASCII(w) {
		return false
	}
	return strings.ContainsAny(w, "0123456789@_")
}

// holdsValue is holdsPDFValue within the budget t.tests; false beyond it.
func (t *pdfText) holdsValue(s string) bool {
	if t.tests < len(s) {
		return false
	}
	t.tests -= len(s)
	return holdsPDFValue(s)
}

// pdfValueDetectors are the detectors a piece is tested with.
var pdfValueDetectors = sync.OnceValue(Builtin)

// holdsPDFValue reports whether s holds a value some detector would report,
// whatever surrounds it.
func holdsPDFValue(s string) bool {
	lower := asciiLower(s)
	nums := digitCount([]byte(s))
	for _, d := range pdfValueDetectors() {
		switch {
		case d.Digits && nums < 9:
			continue
		case len(d.Hints) > 0 || len(d.HintsFold) > 0:
			has := func(h string) bool { return strings.Contains(s, h) }
			fold := func(h string) bool { return strings.Contains(lower, h) }
			if !slices.ContainsFunc(d.Hints, has) && !slices.ContainsFunc(d.HintsFold, fold) {
				continue
			}
		}
		found := false
		if d.Find != nil {
			d.Find(s, func(a, b int, _ bool) {
				found = found || d.Validate == nil || d.Validate(s[a:b])
			})
		} else {
			for _, m := range d.Re.FindAllStringSubmatch(s, -1) {
				v := m[0]
				if len(m) > 1 && m[1] != "" {
					v = m[1]
				}
				found = found || d.Validate == nil || d.Validate(v)
			}
		}
		if found {
			return true
		}
	}
	return false
}

// pdfHyphens writes the dashes and spaces of s as ASCII ones. A soft hyphen
// is a visible one here: fonts share the glyph and its code (0xAD).
func pdfHyphens(s string) string {
	if isASCII(s) {
		return s
	}
	return strings.ReplaceAll(plainSeparators(s), "\u00ad", "-")
}

// ---- positions ----

// pdfMatrix is a PDF transformation matrix [a b c d e f].
type pdfMatrix [6]float64

var pdfIdentity = pdfMatrix{1, 0, 0, 1, 0, 0}

// mul is m followed by n.
func (m pdfMatrix) mul(n pdfMatrix) pdfMatrix {
	return pdfMatrix{
		m[0]*n[0] + m[1]*n[2], m[0]*n[1] + m[1]*n[3],
		m[2]*n[0] + m[3]*n[2], m[2]*n[1] + m[3]*n[3],
		m[4]*n[0] + m[5]*n[2] + n[4], m[4]*n[1] + m[5]*n[3] + n[5],
	}
}

// shifted is m with its origin moved by (x, y) in its own space.
func (m pdfMatrix) shifted(x, y float64) pdfMatrix {
	return pdfMatrix{1, 0, 0, 1, x, y}.mul(m)
}

// pdfGState is the part of the graphics state that places text.
type pdfGState struct {
	ctm              pdfMatrix
	font             *pdfFont
	size             float64
	charSp, wordSp   float64
	scale            float64 // horizontal scaling (Tz)
	leading          float64
	textMat, lineMat pdfMatrix
}

// maxPDFGStates bounds the saved graphics states of one content stream.
const maxPDFGStates = 512

// pdfPlace follows the text position of one content stream.
type pdfPlace struct {
	pdfGState
	saved   []pdfGState
	skipped int  // q beyond maxPDFGStates
	brk     bool // a text object or line began since the last string

	// The end of the last string shown.
	shown     bool
	x, y      float64
	dx, dy    float64 // writing direction
	along     float64 // em along it, and across
	across    float64
	flipped   bool    // lines go up in this space, not down
	single    bool    // it was one character
	slack     float64 // width of its glyphs without a known width
	spaced    bool    // see pdfText.spaced
	endsSpace bool
	// The table cell being written: where its first line starts, and
	// whether it follows another cell.
	cellX, cellY float64
	inRow        bool
}

func newPDFPlace() *pdfPlace {
	return &pdfPlace{pdfGState: pdfGState{ctm: pdfIdentity, scale: 1,
		textMat: pdfIdentity, lineMat: pdfIdentity}}
}

// op applies an operator that only changes the state. Operators with the
// wrong operands are ignored.
func (p *pdfPlace) op(op string, args []pdf.Value) {
	num := func(i int) float64 { return args[i].Float64() }
	switch op {
	case "q":
		if len(p.saved) >= maxPDFGStates {
			p.skipped++
			return
		}
		p.saved = append(p.saved, p.pdfGState)
		return
	case "Q":
		if p.skipped > 0 {
			p.skipped--
		} else if n := len(p.saved); n > 0 {
			// The text matrices are not part of the graphics state.
			tm, lm := p.textMat, p.lineMat
			p.pdfGState, p.saved = p.saved[n-1], p.saved[:n-1]
			p.textMat, p.lineMat = tm, lm
		}
		return
	case "BT":
		p.textMat, p.lineMat = pdfIdentity, pdfIdentity
		p.brk = true
		return
	case "T*":
		p.nextLine()
		return
	}
	want := map[string]int{"cm": 6, "Tm": 6, "Td": 2, "TD": 2, "TL": 1, "Tc": 1, "Tw": 1, "Tz": 1}[op]
	if want == 0 || len(args) != want {
		return
	}
	switch op {
	case "cm":
		p.ctm = pdfMatrix{num(0), num(1), num(2), num(3), num(4), num(5)}.mul(p.ctm)
	case "Tm":
		p.lineMat = pdfMatrix{num(0), num(1), num(2), num(3), num(4), num(5)}
		p.textMat = p.lineMat
	case "TD":
		p.leading = -num(1)
		fallthrough
	case "Td":
		p.lineMat = p.lineMat.shifted(num(0), num(1))
		p.textMat = p.lineMat
	case "TL":
		p.leading = num(0)
	case "Tc":
		p.charSp = num(0)
	case "Tw":
		p.wordSp = num(0)
	case "Tz":
		p.scale = num(0) / 100
	}
}

func (p *pdfPlace) nextLine() {
	p.lineMat = p.lineMat.shifted(0, -p.leading)
	p.textMat = p.lineMat
	p.brk = true
}

// move advances the text position along the line by d (text space).
func (p *pdfPlace) move(d float64) {
	if p.font != nil && p.font.vertical {
		p.textMat = p.textMat.shifted(0, d)
	} else {
		p.textMat = p.textMat.shifted(d*p.scale, 0)
	}
}

// kern applies a number of a TJ array.
func (p *pdfPlace) kern(n float64) { p.move(-n / 1000 * p.size) }

// joint compares where the next string (of the given number of characters)
// starts with where the last one ended.
func (p *pdfPlace) joint(runes int) pdfJoint {
	brk := p.brk
	p.brk = false
	m := p.textMat.mul(p.ctm)
	j := pdfJoint{sep: pdfLine}
	if p.shown {
		j = p.compare(m, brk, runes)
	}
	switch j.sep {
	case pdfCell, pdfLine:
		p.cellX, p.cellY = m[4], m[5]
		p.inRow = j.sep == pdfCell
	}
	return j
}

func (p *pdfPlace) compare(m pdfMatrix, brk bool, runes int) pdfJoint {
	line := pdfJoint{sep: pdfLine, gap: math.Inf(1)}
	dx, dy, along, across := p.axes(m)
	if !(dx*p.dx+dy*p.dy > 0.9) { // also NaN
		return line
	}
	along, across = min(along, p.along), min(across, p.across)
	x, y := m[4]-p.x, m[5]-p.y
	gap := (x*p.dx + y*p.dy) / along
	up := (y*p.dx - x*p.dy) / across
	if p.flipped {
		up = -up
	}
	j := pdfJoint{gap: gap}
	switch {
	case math.IsNaN(gap) || math.IsNaN(up):
		return line
	case math.Abs(up) > pdfLineGap:
		start := ((m[4]-p.cellX)*p.dx + (m[5]-p.cellY)*p.dy) / along
		switch {
		case up > 0 && up <= pdfRowHeight && gap > pdfSpaceGap:
			line.sep = pdfCell // back up to the row, past a wrapped cell
		case p.inRow && up < 0 && up >= -pdfWrapGap && math.Abs(start) < pdfLineGap:
			line.sep = pdfWrap
		}
		return line
	case gap > pdfCellGap || gap < -pdfCellGap:
		j.sep = pdfCell
	case gap <= pdfSpaceGap:
		// Zero to a little: the same word, or a new one after a space
		// character.
		p.spaced = p.spaced || p.endsSpace && !brk
	case p.spaced && !p.endsSpace:
		j.sep = pdfCell
	default:
		j.sep = pdfSpace
	}
	if slack := p.slack / along; slack > 0 && gap-slack < pdfSpaceGap && gap+slack > -pdfCellGap {
		j.unsure = true
	}
	if brk && j.sep != pdfCell && !(j.sep == pdfNone && p.single && runes == 1) {
		j.sep = pdfCell // text objects are kept apart even when they touch
	}
	return j
}

// axes is the writing direction of matrix m and the font size along and
// across it, in the space positions are compared in.
func (p *pdfPlace) axes(m pdfMatrix) (dx, dy, along, across float64) {
	em := p.size
	if p.font != nil {
		em *= p.font.em
	}
	ax, ay, h := m[0], m[1], p.scale*em
	bx, by, v := m[2], m[3], em
	if p.font != nil && p.font.vertical {
		ax, ay, h, bx, by, v = -bx, -by, em, ax, ay, p.scale*em
	}
	n := math.Hypot(ax, ay)
	if h < 0 {
		ax, ay = -ax, -ay
	}
	const least = 1e-9 // text of size 0
	return ax / n, ay / n, max(n*math.Abs(h), least), max(math.Hypot(bx, by)*math.Abs(v), least)
}

// advance moves past the glyphs of raw and remembers where they end.
func (p *pdfPlace) advance(raw, text string, runes int) {
	var glyphs, spaces, unknown float64 // widths, in units of the font size
	n := 0
	f := p.font
	if f == nil {
		f = &pdfNoFont
	}
	for i := 0; i < len(raw); n++ {
		code, size := f.next(raw[i:])
		i += size
		w, known := f.width(code)
		glyphs += w
		if !known {
			unknown += w
		}
		if size == 1 && code == ' ' {
			spaces++
		}
	}
	d := glyphs*p.size + float64(n)*p.charSp + spaces*p.wordSp
	if f.vertical {
		d = -float64(n)*p.size + float64(n)*p.charSp + spaces*p.wordSp
		unknown = 0
	}
	p.move(d)
	if runes == 0 {
		return
	}
	m := p.textMat.mul(p.ctm)
	p.dx, p.dy, p.along, p.across = p.axes(m)
	p.x, p.y = m[4], m[5]
	p.flipped = m[0]*m[3]-m[1]*m[2] < 0
	p.shown, p.single = true, runes == 1
	p.spaced = p.spaced || strings.Contains(strings.TrimSpace(text), " ")
	p.endsSpace = text[len(text)-1] == ' '
	p.slack = 0
	if unknown > 0 {
		p.slack = unknown / f.em * p.along
	}
}

// ---- glyph widths ----

// pdfFont is a font with its encoding and glyph widths.
type pdfFont struct {
	f        *pdf.Font
	cost     int          // steps the parser's encoder takes per byte; 0: a few
	bytes    *[256]string // what it makes of each byte, where that is all there is to it
	loaded   bool
	uni      *pdfCMap          // /ToUnicode, when decode uses it
	named    *[256]bool        // the codes uni decides; nil: all
	legacy   encoding.Encoding // a predefined CMap
	em       float64           // nominal glyph height for a font size of 1
	vertical bool
	codes    int           // bytes per character code; 0: 1 for ASCII, else 2
	simple   [256]float32  // -1: unknown
	cid      []pdfCIDWidth // sorted by first
	cidOther float32       // -1: unknown
}

// pdfCIDWidth is an entry of a /W array: the widths of the codes from first
// on, or one width for first to last.
type pdfCIDWidth struct {
	first, last int
	each        []float32
	all         float32
}

// maxPDFWidths bounds the elements of a /W array that are read.
const maxPDFWidths = 1 << 17

// pdfNoFont is used for text shown without a known font.
var pdfNoFont = func() pdfFont {
	f := pdfFont{loaded: true, em: 1, codes: 1}
	for i := range f.simple {
		f.simple[i] = -1
	}
	return f
}()

// next returns the first character code of s and its length in bytes.
func (f *pdfFont) next(s string) (code, size int) {
	if f.codes == 1 || len(s) == 1 || f.codes == 0 && s[0] < utf8.RuneSelf {
		return int(s[0]), 1
	}
	return int(s[0])<<8 | int(s[1]), 2
}

// width is the advance of a code for a font size of 1, estimated when the
// font does not say (known false).
func (f *pdfFont) width(code int) (w float64, known bool) {
	v := float32(-1)
	guess := 0.5
	if f.codes == 1 {
		v = f.simple[code]
	} else {
		if code >= utf8.RuneSelf {
			guess = 1
		}
		v = f.cidOther
		i, ok := slices.BinarySearchFunc(f.cid, code, func(e pdfCIDWidth, c int) int { return cmp.Compare(e.first, c) })
		if !ok {
			i--
		}
		if i >= 0 && code <= f.cid[i].last {
			if v = f.cid[i].all; f.cid[i].each != nil {
				v = f.cid[i].each[code-f.cid[i].first]
			}
		}
	}
	// A width of 0 is no width for text that is read.
	if !(v > 0.01 && v < 100) {
		return guess * f.em, false
	}
	return float64(v), true
}

// load reads the widths, when the font is first selected.
func (f *pdfFont) load() {
	if f.loaded {
		return
	}
	v := f.f.V
	*f = pdfFont{f: f.f, loaded: true, em: 1, codes: 1, simple: pdfNoFont.simple}
	if v.Key("Subtype").Name() == "Type0" {
		f.loadCID(v)
		f.loadEncoding(v)
		return
	}
	f.loadEncoding(v)
	unit := 0.001
	type3 := v.Key("Subtype").Name() == "Type3"
	if type3 {
		if m := v.Key("FontMatrix"); m.Len() == 6 {
			unit = math.Abs(m.Index(0).Float64())
		}
	}
	first, ws := f.f.FirstChar(), v.Key("Widths")
	sum, n := 0.0, 0
	for i := 0; i < ws.Len() && i < 256; i++ {
		if c := first + i; c >= 0 && c < 256 {
			w := ws.Index(i).Float64() * unit
			f.simple[c] = float32(w)
			if w > 0 {
				sum += w
				n++
			}
		}
	}
	switch {
	case type3 && n > 0:
		// Its size is in units of its own: take glyphs to be half as wide
		// as high.
		f.em = 2 * sum / float64(n)
	case ws.Len() == 0:
		if t := standardWidths(f.f.BaseFont()); t != nil {
			copy(f.simple[' ':], t)
		}
	}
}

func (f *pdfFont) loadCID(v pdf.Value) {
	enc := v.Key("Encoding")
	name := enc.Name()
	f.vertical = strings.HasSuffix(name, "-V")
	if enc.Kind() == pdf.Stream {
		f.vertical = enc.Key("WMode").Int64() == 1
	}
	f.codes, f.cidOther = 2, -1
	if enc.Kind() == pdf.Name && !strings.HasPrefix(name, "Identity") {
		// Predefined CMaps: widths are by CID, and the CMap is not at hand.
		if !strings.Contains(name, "UCS2") && !strings.Contains(name, "UTF16") {
			f.codes = 0
		}
		return
	}
	d := v.Key("DescendantFonts").Index(0)
	f.cidOther = 1
	if dw := d.Key("DW"); !dw.IsNull() {
		f.cidOther = float32(dw.Float64() / 1000)
	}
	w := d.Key("W")
	read := 0
	for i := 0; i+1 < w.Len() && read < maxPDFWidths; {
		first, second := int(w.Index(i).Int64()), w.Index(i+1)
		if second.Kind() == pdf.Array {
			n := min(second.Len(), maxPDFWidths-read)
			each := make([]float32, n)
			for k := range each {
				each[k] = float32(second.Index(k).Float64() / 1000)
			}
			f.cid = append(f.cid, pdfCIDWidth{first: first, last: first + n - 1, each: each})
			read += n + 2
			i += 2
			continue
		}
		if i+2 >= w.Len() {
			break
		}
		f.cid = append(f.cid, pdfCIDWidth{first: first, last: int(second.Int64()),
			all: float32(w.Index(i+2).Float64() / 1000)})
		read += 3
		i += 3
	}
	slices.SortStableFunc(f.cid, func(a, b pdfCIDWidth) int { return cmp.Compare(a.first, b.first) })
}

// stdWidths are the widths of the characters 0x20-0x7E of the standard fonts
// (Adobe font metrics, WinAnsiEncoding), three hexadecimal digits each: a
// PDF may use these fonts without giving their widths.
var stdWidths = map[string]string{
	"Helvetica":      "11611616322c22c37929b0bf14d14d18524811614d11611622c22c22c22c22c22c22c22c22c22c11611624824824822c3f729b29b2d22d229b26330a2d21161f429b22c3412d230a29b30a2d229b2632d229b3b029b29b2631161161161d522c14d22c22c1f422c22c11622c22c0de0de1f40de34122c22c22c22c14d1f411622c1f42d21f41f41f414e10414e248",
	"Helvetica-Bold": "11614d1da22c22c3792d20ee14d14d18524811614d11611622c22c22c22c22c22c22c22c22c22c14d14d2482482482633cf2d22d22d22d229b26330a2d211622c2d22633412d230a29b30a2d229b2632d229b3b029b29b26314d11614d24822c14d22c26322c26322c14d26326311611622c11637926326326326318522c14d26322c30a22c22c1f4185118185248",
	"Times":          "0fa14d1981f41f434130a0b414d14d1f42340fa14d0fa1161f41f41f41f41f41f41f41f41f41f41161162342342341bc3992d229b29b2d226322c2d22d214d1852d22633792d22d222c2d229b22c2632d22d23b02d22d226314d11614d1d51f414d1bc1f41bc1f41bc14d1f41f41161161f411630a1f41f41f41f414d1851161f41f42d21f41f41bc1e00c81e021d",
	"Times-Bold":     "0fa14d22b1f41f43e834111614d14d1f423a0fa14d0fa1161f41f41f41f41f41f41f41f41f41f414d14d23a23a23a1f43a22d229b2d22d229b26330a30a1851f430a29b3b02d230a26330a2d222c29b2d22d23e82d22d229b14d11614d2451f414d1f422c1bc22c1bc14d1f422c11614d22c11634122c1f422c22c1bc18514d22c1f42d21f41f41bc18a0dc18a208",
}

// standardWidths returns the widths of the characters from ' ' on of a
// standard font (or one of its usual names), nil for others.
func standardWidths(base string) []float32 {
	n := strings.ToLower(base)
	if strings.Contains(n, "courier") {
		out := make([]float32, '~'-' '+1)
		for i := range out {
			out[i] = 0.6
		}
		return out
	}
	key := ""
	switch {
	case strings.HasPrefix(n, "helvetica"), strings.HasPrefix(n, "arial") && !strings.Contains(n, "narrow"):
		key = "Helvetica"
	case strings.HasPrefix(n, "times"):
		key = "Times"
	default:
		return nil
	}
	if strings.Contains(n, "bold") {
		key += "-Bold"
	}
	hex := stdWidths[key]
	out := make([]float32, 0, len(hex)/3)
	for i := 0; i+3 <= len(hex); i += 3 {
		w := 0
		for _, c := range []byte(hex[i : i+3]) {
			w = w<<4 | strings.IndexByte("0123456789abcdef", c)
		}
		out = append(out, float32(w)/1000)
	}
	return out
}

// ---- character codes ----

// pdfDecodeStep is the number of codes decoded between two checks.
const pdfDecodeStep = 1 << 10

// decode maps the character codes of raw to text. The parser's encoders are
// used where they apply; they do not read the /ToUnicode map of a font
// whose encoding only holds made-up glyph names (Ghostscript's Type 3
// fonts), miscount its ranges past the low byte, and leave the Korean
// predefined CMaps undecoded. more is asked on the way whether to go on, with
// the length of the text so far.
func (f *pdfFont) decode(raw string, more func(n int) bool) string {
	if f.legacy != nil {
		if s, err := f.legacy.NewDecoder().String(raw); err == nil {
			return s
		}
		return raw
	}
	if f.uni == nil && f.bytes == nil {
		return f.f.Encoder().Decode(raw)
	}
	var sb strings.Builder
	for i := 1; len(raw) > 0; i++ {
		if i%pdfDecodeStep == 0 && !more(sb.Len()) {
			break
		}
		if f.uni == nil {
			sb.WriteString(f.byByte(raw[0]))
			raw = raw[1:]
			continue
		}
		n := f.uni.codeLen(raw)
		if f.codes == 1 {
			n = 1
		}
		s, ok := f.uni.lookup(raw[:n])
		switch {
		case f.named != nil && !f.named[raw[0]]:
			sb.WriteString(f.byByte(raw[0]))
		case ok:
			sb.WriteString(s)
		case n == 1 && raw[0] >= ' ' && raw[0] < 0x7f:
			sb.WriteByte(raw[0])
		default:
			sb.WriteRune(utf8.RuneError)
		}
		raw = raw[n:]
	}
	return sb.String()
}

// byByte is what the parser's encoder makes of the byte c. For a font with
// /Differences it goes through all of them.
func (f *pdfFont) byByte(c byte) string {
	if f.bytes == nil {
		return f.f.Encoder().Decode(string([]byte{c}))
	}
	if f.bytes[c] == "" {
		f.bytes[c] = f.f.Encoder().Decode(string([]byte{c}))
	}
	return f.bytes[c]
}

// loadEncoding decides how decode reads the font's codes.
func (f *pdfFont) loadEncoding(v pdf.Value) {
	enc := v.Key("Encoding")
	tu := v.Key("ToUnicode")
	if enc.Kind() == pdf.Dict {
		f.bytes = &[256]string{}
	}
	var m *pdfCMap
	defer func() {
		// The parser reads the map itself for these encodings, and looks
		// through all of it for every code.
		if f.uni == nil && f.legacy == nil && tu.Kind() == pdf.Stream && (enc.IsNull() || enc.Name() == "Identity-H") {
			if m == nil {
				m = readPDFCMap(tu)
			}
			f.cost = 1 + m.entries + m.declared
		}
	}()
	if f.codes == 1 {
		if tu.Kind() != pdf.Stream || enc.Kind() == pdf.Name {
			return
		}
		if enc.Kind() == pdf.Dict {
			// The codes named "g12" and the like: the name says nothing.
			d, code := enc.Key("Differences"), 0
			for i := 0; i < d.Len() && i < 1024; i++ {
				switch e := d.Index(i); e.Kind() {
				case pdf.Integer:
					code = int(e.Int64())
				case pdf.Name:
					if name := e.Name(); code >= 0 && code < 256 && strings.ContainsAny(name, "0123456789") &&
						!strings.HasPrefix(name, "uni") {
						if f.named == nil {
							f.named = &[256]bool{}
						}
						f.named[code] = true
					}
					code++
				}
			}
			if f.named == nil {
				return
			}
		}
		m = readPDFCMap(tu)
		f.uni = m.mapping()
		return
	}
	if tu.Kind() == pdf.Stream {
		m = readPDFCMap(tu)
		f.uni = m.mapping()
	}
	if f.uni != nil || enc.Kind() != pdf.Name {
		return
	}
	switch name := enc.Name(); {
	case strings.Contains(name, "UCS2"), strings.Contains(name, "UTF16"):
		f.legacy = unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM)
	case strings.HasPrefix(name, "KSC"):
		f.legacy = korean.EUCKR
	}
}

// pdfCMap is a /ToUnicode map.
type pdfCMap struct {
	spaces [4]pdfSpans // code space ranges, by the length of their codes
	chars  map[string]string
	ranges []pdfCMapRange
	spans  [4]pdfSpans // ranges, by the length of their first code
	memo   map[string]string

	spaceN   int
	entries  int  // code space ranges, characters and ranges read
	declared int  // and as many as the map says there are
	over     bool // it holds more than the limits
}

// Bounds on what is kept of a /ToUnicode map. A map has a few code space
// ranges, and there are 65536 codes of two bytes.
const (
	maxPDFSpaces = 1 << 10
	maxPDFRanges = 1 << 17
)

// pdfSpans finds the first (in the order they were added) of many ranges of
// strings that holds one, by binary search.
type pdfSpans struct {
	lo, hi []string
	id     []int
	from   []pdfSpan // sorted; built by the first find
}

// pdfSpan starts at a string (or right after it): id is the first of the
// ranges that hold what follows, up to the next span, or -1.
type pdfSpan struct {
	at    string
	after bool
	id    int
}

func (s *pdfSpans) add(lo, hi string, id int) {
	if lo <= hi {
		s.lo, s.hi, s.id = append(s.lo, lo), append(s.hi, hi), append(s.id, id)
	}
}

func (p pdfSpan) compare(q pdfSpan) int {
	if c := strings.Compare(p.at, q.at); c != 0 || p.after == q.after {
		return c
	}
	if p.after {
		return 1
	}
	return -1
}

func (s *pdfSpans) build() {
	type edge struct {
		pdfSpan
		i     int
		start bool
	}
	edges := make([]edge, 0, 2*len(s.lo))
	for i := range s.lo {
		edges = append(edges, edge{pdfSpan{at: s.lo[i]}, i, true}, edge{pdfSpan{at: s.hi[i], after: true}, i, false})
	}
	slices.SortFunc(edges, func(a, b edge) int { return a.compare(b.pdfSpan) })
	// The open ranges, the first added on top; closed ones are removed when
	// they get there.
	var open intHeap
	closed := make([]bool, len(s.lo))
	for k, e := range edges {
		if e.start {
			heap.Push(&open, e.i)
		} else {
			closed[e.i] = true
		}
		if k+1 < len(edges) && edges[k+1].compare(e.pdfSpan) == 0 {
			continue
		}
		for len(open) > 0 && closed[open[0]] {
			heap.Pop(&open)
		}
		sp := pdfSpan{at: e.at, after: e.after, id: -1}
		if len(open) > 0 {
			sp.id = s.id[open[0]]
		}
		s.from = append(s.from, sp)
	}
	s.lo, s.hi, s.id = nil, nil, nil
}

// find returns the id of the first range that holds v, or -1.
func (s *pdfSpans) find(v string) int {
	if len(s.lo) > 0 {
		s.build()
	}
	i, ok := slices.BinarySearchFunc(s.from, pdfSpan{at: v}, pdfSpan.compare)
	if !ok {
		i--
	}
	if i < 0 {
		return -1
	}
	return s.from[i].id
}

type intHeap []int

func (h intHeap) Len() int           { return len(h) }
func (h intHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h intHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *intHeap) Push(v any)        { *h = append(*h, v.(int)) }
func (h *intHeap) Pop() any {
	o := *h
	v := o[len(o)-1]
	*h = o[:len(o)-1]
	return v
}

// mapping is m, or nil when it maps nothing.
func (m *pdfCMap) mapping() *pdfCMap {
	if len(m.chars) == 0 && len(m.ranges) == 0 {
		return nil
	}
	return m
}

type pdfCMapRange struct {
	lo, hi string
	dst    pdfCMapArg // for lo, or an array with one for each
}

// maxPDFCMapMemo bounds the codes remembered per map.
const maxPDFCMapMemo = 1 << 16

// readPDFCMap reads a /ToUnicode map (see mapping). Only the
// strings between the begin... and end... operators matter; everything else
// in the PostScript program is skipped.
func readPDFCMap(v pdf.Value) *pdfCMap {
	rc := v.Reader()
	defer rc.Close()
	r := bufio.NewReader(rc)
	m := &pdfCMap{chars: map[string]string{}, memo: map[string]string{}}
	var args []pdfCMapArg
	var list *pdfCMapArg // the open array
	number := 0          // the last one read
	add := func(s string) {
		if list != nil {
			list.each = append(list.each, s)
		} else {
			args = append(args, pdfCMapArg{s: s})
		}
	}
	for {
		c, err := r.ReadByte()
		if err != nil {
			break
		}
		switch {
		case c == '<':
			s, ok := readPDFHex(r)
			if ok {
				add(s)
			}
		case c == '[':
			list = &pdfCMapArg{array: true}
		case c == ']':
			if list != nil {
				args = append(args, *list)
				list = nil
			}
		case c == '%':
			for err == nil && c != '\n' && c != '\r' {
				c, err = r.ReadByte()
			}
		case isDigitByte(c):
			for number = 0; err == nil && isDigitByte(c); c, err = r.ReadByte() {
				number = min(number*10+int(c-'0'), 1<<40)
			}
			if err == nil {
				_ = r.UnreadByte()
			}
		case isASCIILetter(c):
			word := []byte{c}
			for {
				if c, err = r.ReadByte(); err != nil || !isAlnumByte(c) {
					break
				}
				if len(word) < 32 {
					word = append(word, c)
				}
			}
			if err == nil {
				_ = r.UnreadByte()
			}
			if m.define(string(word), args) || strings.HasPrefix(string(word), "begin") {
				if word[0] == 'b' {
					m.declared = min(m.declared+number, 1<<40)
				}
				args, list, number = args[:0], nil, 0
			}
		}
	}
	return m
}

type pdfCMapArg struct {
	s     string
	array bool
	each  []string
}

// readPDFHex reads a hexadecimal string after its '<'; false for "<<".
func readPDFHex(r *bufio.Reader) (string, bool) {
	var out []byte
	n := 0
	for {
		c, err := r.ReadByte()
		if err != nil || c == '<' {
			return "", false
		}
		if c == '>' {
			return string(out), n > 0
		}
		d := strings.IndexByte("0123456789abcdef", c|0x20)
		if d < 0 || c < '0' {
			continue
		}
		if n%2 == 0 {
			out = append(out, byte(d<<4))
		} else {
			out[n/2] |= byte(d)
		}
		n++
	}
}

// define applies the operator op to its operands; false for others.
func (m *pdfCMap) define(op string, args []pdfCMapArg) bool {
	switch op {
	case "endcodespacerange":
		for ; len(args) >= 2; args = args[2:] {
			lo, hi := args[0].s, args[1].s
			m.entries++
			if len(lo) == 0 || len(lo) > len(m.spaces) || len(lo) != len(hi) {
				continue
			}
			if m.spaceN++; m.spaceN > maxPDFSpaces {
				m.over = true
				break
			}
			m.spaces[len(lo)-1].add(lo, hi, 0)
		}
	case "endbfchar":
		for ; len(args) >= 2; args = args[2:] {
			m.entries++
			if _, dup := m.chars[args[0].s]; !dup {
				m.chars[args[0].s] = args[1].s
			}
		}
	case "endbfrange":
		for ; len(args) >= 3; args = args[3:] {
			m.entries++
			r := pdfCMapRange{lo: args[0].s, hi: args[1].s, dst: args[2]}
			if len(m.ranges) >= maxPDFRanges {
				m.over = true
				break
			}
			if n := len(r.lo); n > 0 && n <= len(m.spans) {
				m.spans[n-1].add(r.lo, r.hi, len(m.ranges))
			}
			m.ranges = append(m.ranges, r)
		}
	default:
		return false
	}
	return true
}

// codeLen is the length of the code raw starts with.
func (m *pdfCMap) codeLen(raw string) int {
	for n := 1; n <= 4 && n <= len(raw); n++ {
		if m.spaces[n-1].find(raw[:n]) >= 0 {
			return n
		}
	}
	return 1
}

func (m *pdfCMap) lookup(code string) (string, bool) {
	if s, ok := m.memo[code]; ok {
		return s, s != ""
	}
	s := ""
	if c, ok := m.chars[code]; ok {
		s = pdfUTF16(c, 0)
	} else {
		if i := m.spans[len(code)-1].find(code); i >= 0 {
			r, d := m.ranges[i], 0
			for i := range len(code) {
				d = d<<8 + int(code[i]) - int(r.lo[i])
			}
			if !r.dst.array {
				s = pdfUTF16(r.dst.s, d)
			} else if d >= 0 && d < len(r.dst.each) {
				s = pdfUTF16(r.dst.each[d], 0)
			}
		}
	}
	if len(m.memo) < maxPDFCMapMemo {
		m.memo[code] = s
	}
	return s, s != ""
}

// pdfUTF16 decodes the UTF-16BE string s with add added to its last unit.
func pdfUTF16(s string, add int) string {
	if len(s) == 1 {
		return string(rune(int(s[0]) + add))
	}
	u := make([]uint16, len(s)/2)
	for i := range u {
		u[i] = uint16(s[2*i])<<8 | uint16(s[2*i+1])
	}
	if len(u) > 0 {
		u[len(u)-1] += uint16(add)
	}
	return string(utf16.Decode(u))
}
