package dlp

import (
	"archive/zip"
	"bytes"
	"io"
	"path"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/transform"
)

// Entries of archives and documents are read whole only when they have to
// be: the memory for that is taken from the budget all scans share. Long
// text files and the XML parts of documents are decompressed twice instead,
// first to look at them (size, encoding, embedded files) and then piece by
// piece through the detectors.

// streamMin is the size up to which entries are simply read whole. (Tests
// lower it.)
var streamMin = 1 << 20

const (
	// textCopies are the copies of a text its readings take (see text).
	textCopies = 4
	// maxNonASCII is the longest run of non-ASCII bytes in text that is not
	// UTF-8 read piece by piece: pieces end after an ASCII character.
	maxNonASCII = 64 << 10
	streamPiece = 256 << 10
)

type opener func() (io.ReadCloser, error)

// readAll reads r to its end, or one byte past the inflate budget. The
// memory of b (held) is taken as it grows. charged: the data was charged to
// the budget already. ok is false when the budget or ctx stopped it
// (recorded); nothing is held then.
func (x *extractor) readAll(loc string, r io.Reader, charged bool) (b []byte, held int64, ok bool, err error) {
	if !charged {
		if x.exhausted(loc) {
			return nil, 0, false, nil
		}
		r = io.LimitReader(r, x.budget+1)
	}
	r = ctxReader{x.ctx, r}
	for {
		if len(b) == cap(b) {
			n := cap(b) * 4
			if n >= 1<<20 {
				n = cap(b) * 3 / 2
			}
			n = max(n, 4<<10)
			if !x.hold(loc, int64(n)) {
				x.drop(held)
				return nil, 0, false, nil
			}
			b = append(make([]byte, 0, n), b...)
			x.drop(held)
			held = int64(n)
		}
		n, rerr := r.Read(b[len(b):cap(b)])
		b = b[:len(b)+n]
		if rerr != nil {
			if rerr != io.EOF {
				err = rerr
			}
			break
		}
	}
	if x.cancelled(loc) || !charged && !x.charge(loc, int64(len(b))) {
		x.drop(held)
		return nil, 0, false, err
	}
	return b, held, true, err
}

// whole hands all the data of open to use, with the error that ended it. The
// memory is given back after that. stop is set when the budget or ctx ended
// the extraction.
func (x *extractor) whole(loc string, open opener, use func(b []byte, err error)) (stop bool) {
	return x.wholeOf(loc, open, false, use)
}

func (x *extractor) wholeOf(loc string, open opener, charged bool, use func(b []byte, err error)) (stop bool) {
	if x.exhausted(loc) && !charged {
		return true
	}
	rc, err := open()
	if err != nil {
		use(nil, err)
		return false
	}
	b, held, ok, err := x.readAll(loc, rc, charged)
	rc.Close()
	if !ok {
		return true
	}
	defer func() { x.drop(held) }()
	use(b, err)
	return false
}

// member reads an entry called name, found at loc: a long plain text piece by
// piece, of a long file in no readable format use gets the start, and all of
// anything else like whole does.
func (x *extractor) member(loc, name string, open opener, use func(b []byte, err error)) (stop bool) {
	if x.exhausted(loc) {
		return true
	}
	rc, err := open()
	if err != nil {
		use(nil, err)
		return false
	}
	if x.head == nil {
		x.head = make([]byte, 64<<10)
	}
	n, err := io.ReadFull(rc, x.head)
	head := x.head[:n] // copied before an entry of this one is read
	ext := strings.ToLower(path.Ext(name))
	if err == nil && unreadableHead(ext, head) {
		// In no format that is read: only its size counts.
		size, err := io.Copy(io.Discard, io.LimitReader(ctxReader{x.ctx, rc}, x.budget+1))
		rc.Close()
		if x.cancelled(loc) || !x.charge(loc, int64(n)+size) {
			return true
		}
		use(head, err)
		return false
	}
	if err != nil || !plainTextHead(ext, head) {
		// Short, or not text.
		b, held, ok, err := x.readAll(loc, io.MultiReader(bytes.NewReader(head), rc), false)
		rc.Close()
		if !ok {
			return true
		}
		defer func() { x.drop(held) }()
		use(b, err)
		return false
	}
	b, held, ok, err := x.readAll(loc, io.LimitReader(io.MultiReader(bytes.NewReader(head), rc), int64(streamMin)+1), true)
	if !ok {
		rc.Close()
		return true
	}
	if err != nil || len(b) <= streamMin {
		rc.Close()
		defer func() { x.drop(held) }()
		if !x.charge(loc, int64(len(b))) {
			return true
		}
		use(b, err)
		return false
	}
	var sv textSurvey
	r := io.LimitReader(ctxReader{x.ctx, io.MultiReader(bytes.NewReader(b), rc)}, x.budget+1)
	err = sv.read(r)
	rc.Close()
	b = nil
	x.drop(held)
	if x.cancelled(loc) || !x.charge(loc, sv.size) {
		return true
	}
	if err == nil && sv.streams() {
		x.streamText(loc, ext, open, &sv)
		return x.stopped
	}
	return x.wholeOf(loc, open, true, use)
}

// entry is member for entries that are not used when they cannot be read to
// the end.
func (x *extractor) entry(loc, name string, open opener, use func(b []byte, err error)) (stop bool, err error) {
	stop = x.member(loc, name, open, func(b []byte, rerr error) {
		if err = rerr; err == nil {
			use(b, nil)
		}
	})
	return stop, err
}

// unreadableHead reports that classify finds no readable format in a file
// starting with head, whatever follows.
func unreadableHead(ext string, head []byte) bool {
	return !isContainer(head) && !imageMagic(head) && !isHEIF(head) && !looksLikeMessage(ext, head) && !isTextLike(ext, head)
}

// plainTextHead reports that a file starting with head is read as plain text
// and nothing else (see classify).
func plainTextHead(ext string, head []byte) bool {
	return !isContainer(head) && !imageMagic(head) && !isHEIF(head) && !isHTMLName(ext) && ext != ".eml" && ext != ".tar" &&
		!looksLikeMessage(ext, head) && isTextLike(ext, head)
}

// longText reads a long text piece by piece; false if data is to be read
// whole.
func (x *extractor) longText(loc, ext string, data []byte) bool {
	if len(data) <= streamMin {
		return false
	}
	var sv textSurvey
	if sv.read(ctxReader{x.ctx, bytes.NewReader(data)}) != nil || !sv.streams() {
		return x.cancelled(loc)
	}
	x.streamText(loc, ext, func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }, &sv)
	return true
}

// textSurvey is what reading a text piece by piece depends on.
type textSurvey struct {
	size    int64
	invalid bool // not UTF-8
	whole   bool // holds NULs, a byte-order mark of UTF-16 or an embedded file

	carry []byte // the last bytes, in front of the next piece
	run   int    // non-ASCII bytes in a row
	long  bool   // too many of them
	bom   bool
}

// surveyCarry is longer than what encodedLine looks at.
const surveyCarry = 64

// streams reports a text that streamText reads as text does.
func (s *textSurvey) streams() bool {
	return !s.whole && !(s.invalid && (s.long || s.bom))
}

func (s *textSurvey) read(r io.Reader) error {
	buf := make([]byte, surveyCarry+streamPiece)
	for {
		n0 := copy(buf, s.carry)
		n, err := io.ReadFull(r, buf[n0:])
		b := buf[n0 : n0+n]
		if s.size == 0 {
			s.bom = bytes.HasPrefix(b, []byte("\xef\xbb\xbf"))
			s.whole = bytes.HasPrefix(b, []byte("\xff\xfe")) || bytes.HasPrefix(b, []byte("\xfe\xff"))
		}
		s.whole = s.whole || bytes.IndexByte(b, 0) >= 0 || encodedLine(buf[:n0+n], s.size == int64(n0))
		s.utf8(buf[:n0+n], err != nil)
		for i := 0; i < len(b); i++ {
			if b[i] < utf8.RuneSelf {
				s.run = 0
			} else if s.run++; s.run > maxNonASCII {
				s.long = true
			}
		}
		s.size += int64(n)
		s.carry = append(s.carry[:0], buf[max(0, n0+n-surveyCarry):n0+n]...)
		switch err {
		case nil:
		case io.EOF, io.ErrUnexpectedEOF:
			// (The flate reader's own io.ErrUnexpectedEOF looks the same: what
			// is whole is decided by the reader that uses the data.)
			if _, more := r.Read(make([]byte, 1)); more != nil && more != io.EOF {
				return more
			}
			return nil
		default:
			return err
		}
	}
}

// utf8 looks at b, whose first bytes (carry) were looked at before.
func (s *textSurvey) utf8(b []byte, last bool) {
	if s.invalid {
		return
	}
	// From the first character that starts in it.
	for i := 0; i < len(b) && i < utf8.UTFMax && len(s.carry) > 0 && !utf8.RuneStart(b[0]); i++ {
		b = b[1:]
	}
	if !last {
		// A character may go on in the next piece.
		for i := 1; i <= utf8.UTFMax && i <= len(b); i++ {
			if utf8.RuneStart(b[len(b)-i]) {
				if !utf8.FullRune(b[len(b)-i:]) {
					b = b[:len(b)-i]
				}
				break
			}
		}
	}
	s.invalid = !utf8.Valid(b)
}

// encodedLine reports a line of b that may start a file embedded in the text
// (mimeproc.EncodedFiles). start: b starts the text.
func encodedLine(b []byte, start bool) bool {
	for _, m := range []string{"begin", "=ybegin ", "(This file must be converted with BinHex"} {
		for at := 0; ; {
			i := bytes.Index(b[at:], []byte(m))
			if i < 0 {
				break
			}
			i += at
			at = i + len(m)
			if i == 0 && !start || i > 0 && b[i-1] != '\n' && b[i-1] != '\r' {
				continue
			}
			if m != "begin" {
				return true
			}
			// "begin", white space and the first digit of a mode.
			rest := bytes.TrimLeft(b[at:], " \t")
			if len(rest) < len(b)-at && (len(rest) == 0 || rest[0] >= '0' && rest[0] <= '7') {
				return true
			}
		}
	}
	return false
}

// streamText scans the text of open like text does: every reading of it (see
// textReadings), one after the other.
func (x *extractor) streamText(loc, ext string, open opener, sv *textSurvey) {
	w := x.newText(loc, false)
	defer w.close()
	write := func(b []byte) bool {
		t := plainSeparators(stripCellSep(string(b)))
		if ext == ".tsv" {
			t = tsvCells.Replace(t)
		}
		return w.write(t)
	}
	plain := func(r io.Reader) io.Reader { return r }
	readings := []func(io.Reader) io.Reader{plain}
	if sv.invalid {
		readings = append(readings, func(r io.Reader) io.Reader { return transform.NewReader(r, korean.EUCKR.NewDecoder()) }, plain)
	}
	for i, reading := range readings {
		if i > 0 && !write([]byte("\n")) {
			return
		}
		lossy := i == 2
		rc, err := open()
		if err != nil {
			x.limit(loc, "압축 해제 실패 (일부 미검사)")
			return
		}
		err = pieces(reading(ctxReader{x.ctx, rc}), func(b []byte) bool {
			if lossy {
				b = bytes.ToValidUTF8(b, []byte("\uFFFD"))
			}
			return write(b)
		})
		rc.Close()
		if err != nil && !x.cancelled(loc) {
			x.limit(loc, "압축 해제 실패 (일부 미검사)")
		}
		if err != nil || w.dead {
			return
		}
	}
}

// pieces hands r to use piece by piece, cut after an ASCII character (or, in
// a long run without any, before a character of UTF-8) until use returns
// false.
func pieces(r io.Reader, use func([]byte) bool) error {
	buf := make([]byte, 0, streamPiece)
	for {
		n, err := io.ReadFull(r, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		cut := len(buf)
		if err == nil {
			for cut > 0 && buf[cut-1] >= utf8.RuneSelf {
				cut--
			}
			if cut == 0 {
				for cut = len(buf) - 1; cut > len(buf)-utf8.UTFMax && !utf8.RuneStart(buf[cut]); {
					cut--
				}
			}
		}
		if cut > 0 && !use(buf[:cut]) {
			return nil
		}
		buf = append(buf[:0], buf[cut:]...)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// xmlPart hands an XML part of an office package to use: its size, and
// whether it is a worksheet. copies of the part is the memory use needs, and
// what it returns the memory it keeps, which is held until x.drop(held).
// charge is unset for a part that was charged to the budget before.
func (x *extractor) xmlPart(loc string, f *zip.File, charge bool, copies int, use func(r io.Reader, size int, sheet bool) int64) (held int64, stop bool) {
	if charge && x.exhausted(loc) {
		return 0, true
	}
	var sv xmlSurvey
	rc, err := f.Open()
	if err == nil {
		err = sv.read(io.LimitReader(ctxReader{x.ctx, rc}, max(x.budget, 0)+1))
		rc.Close()
	}
	if x.cancelled(loc) || charge && !x.charge(loc, int64(sv.size)) {
		return 0, true
	}
	if err != nil {
		if charge {
			x.problem(loc, "압축 해제 실패")
		}
		return 0, false
	}
	if sv.size == 0 {
		return 0, false
	}
	// The decoder keeps one token, and copies it.
	need := int64(3*sv.longest + copies*sv.size)
	if !x.hold(loc, need) {
		return 0, true
	}
	if rc, err = f.Open(); err != nil {
		x.drop(need)
		x.problem(loc, "압축 해제 실패")
		return 0, false
	}
	held = use(ctxReader{x.ctx, rc}, sv.size, sv.sheet)
	rc.Close()
	x.drop(need)
	if !x.hold(loc, held) {
		return 0, true
	}
	return held, false
}

// xmlSurvey is what is to be known of an XML part before it is read.
type xmlSurvey struct {
	size    int
	sheet   bool // "sheetData" occurs
	longest int  // bytes of the longest token, at least

	state byte // the construct read: '-' a comment, '[' CDATA, '?' an instruction
	open  int  // bytes since '<'
	token int
	last  [2]byte
}

func (s *xmlSurvey) read(r io.Reader) error {
	const word = "sheetData"
	buf := make([]byte, len(word)+streamPiece/4)
	carry := 0
	for {
		n, err := r.Read(buf[carry:])
		b := buf[:carry+n]
		s.sheet = s.sheet || bytes.Contains(b, []byte(word))
		s.scan(b[carry:])
		s.size += n
		carry = copy(buf, b[max(0, len(b)-len(word)+1):])
		if err != nil {
			if err == io.EOF {
				s.longest = max(s.longest, s.token)
				return nil
			}
			return err
		}
	}
}

const cdata = "<![CDATA["

func (s *xmlSurvey) scan(b []byte) {
	for _, c := range b {
		s.token++
		s.open++
		end := false
		switch s.state {
		case '-':
			end = c == '>' && s.last == [2]byte{'-', '-'}
		case '[':
			end = c == '>' && s.last == [2]byte{']', ']'}
		case '?':
			end = c == '>' && s.last[1] == '?'
		case '!': // which construct "<!" starts
			switch {
			case s.open <= len(cdata) && c == cdata[s.open-1]:
				if s.open == len(cdata) {
					s.state = '['
				}
			case s.open == 3 && c == '-':
			case s.open == 4 && c == '-' && s.last[1] == '-':
				s.state = '-'
			default:
				s.state = 'x' // a directive (not in documents): to the end
			}
		case 'x':
		default:
			switch {
			case c == '<':
				s.longest = max(s.longest, s.token)
				s.token, s.open = 1, 1
			case s.open == 2 && s.last[1] == '<' && (c == '!' || c == '?'):
				s.state = c
			}
		}
		if end {
			s.state = 0
		}
		s.last = [2]byte{s.last[1], c}
	}
}
