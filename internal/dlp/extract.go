package dlp

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ledongthuc/pdf"
	"github.com/richardlehane/mscfb"

	"github.com/yiyuhki/p2/internal/mimeproc"
)

// Text is extracted content with a human-readable location, e.g.
// "첨부 고객명단.zip > 2026/list.xlsx".
type Text struct {
	Location string
	Content  string
}

// Limits bound the work done on hostile input (zip bombs, huge files).
type Limits struct {
	MaxDepth   int // nested archives / documents / attached messages
	MaxEntries int // entries examined inside one archive or office package
	// MaxInflate bounds the decompressed bytes (and, for PDFs, the
	// extracted text) of one top-level attachment.
	MaxInflate int64
	// MaxMessageInflate bounds the same over every attachment of a message
	// (0: DefaultMaxMessageInflate), so many attachments cannot multiply
	// MaxInflate.
	MaxMessageInflate int64
	// MaxImageInflate bounds the bytes decompressed to decode the images of
	// the PDFs of one attachment for OCR (0: DefaultMaxImageInflate). It is separate from
	// MaxInflate: running out only leaves the remaining images unread
	// (reported, not escalated) and never takes from the text budget.
	MaxImageInflate int64
	MaxTextPerFile  int // extracted text is scanned in chunks of this size
}

// DefaultMaxMessageInflate is the default Limits.MaxMessageInflate.
const DefaultMaxMessageInflate = 512 << 20

// DefaultMaxImageInflate is the default Limits.MaxImageInflate.
const DefaultMaxImageInflate = 256 << 20

func DefaultLimits() Limits {
	return Limits{MaxDepth: 5, MaxEntries: 10000, MaxInflate: 200 << 20,
		MaxMessageInflate: DefaultMaxMessageInflate, MaxImageInflate: DefaultMaxImageInflate,
		MaxTextPerFile: 1 << 20}
}

// inflateRatio scales an attachment's inflate budget with its compressed
// size: ordinary data (logs, documents) compresses far below it, so a large
// attachment is read in full; see attachmentBudget.
const inflateRatio = 40

// attachmentBudget is the inflate budget of one attachment of size bytes
// when left bytes remain of the message's: at least MaxInflate, more for
// large attachments (inflateRatio times their size), never more than left.
// Running out of it with content unread escalates, so padding cannot hide
// what follows it: to get past the budget, padding must exceed the
// message's cap (MaxMessageInflate), which escalates as well.
func attachmentBudget(lim Limits, size int, left int64) int64 {
	return min(left, max(lim.MaxInflate, inflateRatio*int64(size)))
}

// pdfImageOpts says how PDF images are decoded for OCR.
type pdfImageOpts struct {
	// ocr decodes images (the OCR stage reads them); without it images are
	// only counted from their dictionaries and reported as uninspected.
	ocr bool
	// max is the number of text-sized images decoded per attachment (the OCR
	// stage reads at most OCROptions.MaxImages per message anyway).
	max int
	// minPixels is the size (width*height) below which an image is an
	// icon or spacer: not counted against max, not reported.
	minPixels int
}

// extractImageOpts are the PDF image options of Extract (no OCR settings:
// images are decoded as for OCR, up to the hard image cap).
var extractImageOpts = pdfImageOpts{ocr: true, max: maxImages}

// maxImages is the hard cap on images kept per attachment.
const maxImages = 200

// bombRatio is the decompressed-to-compressed ratio past which running out
// of the inflate budget is reported as a suspected decompression bomb
// (running out escalates either way).
const bombRatio = 100

// textSink opens a consumer for the text of one location. The consumer is
// called with overlapping chunks of the text in order: a match that starts
// in text[lo:hi] belongs to that chunk (each byte of the text is owned by
// exactly one chunk), and last marks the final chunk.
type textSink func(loc string) func(text string, lo, hi int, last bool)

type extractor struct {
	ctx     context.Context
	lim     Limits
	sink    textSink
	overlap int
	budget  int64
	start   int64 // the initial budget
	img     pdfImageOpts
	// imgLeft is what remains of the PDF image budget (MaxImageInflate)
	// and imgDecoded the text-sized PDF images decoded (see pdfImages).
	imgLeft    int64
	imgDecoded int
	size       int  // bytes of the top-level attachment
	over       bool // the budget ran out (reported once)
	stopped    bool // ctx ended the extraction
	images     []Image
	// onImage takes the images instead (in a parser child).
	onImage func(Image)
	// mem is the memory of the scan, of the process-wide budget.
	mem  *memLease
	head []byte // the start of the entry looked at (see member)
	// problems are parts left unread (formats, parse errors, limits);
	// truncated is set on top of that when a limit left content unread or
	// the context ended the extraction (see Extracted.Truncated).
	problems  []string
	unlisted  int // problems beyond maxProblems
	encrypted []string
	unknown   bool // the top-level file matched no readable format
	truncated bool
}

// Extracted is everything pulled out of one attachment.
type Extracted struct {
	// Texts holds the extracted text, in overlapping chunks for long texts
	// (Extract only: the scanner consumes text as it is produced).
	Texts []Text
	// Images are pictures to OCR (attachments, pictures pasted into
	// documents, scanned PDF pages).
	Images   []Image
	Problems []string
	// Encrypted lists parts that need a password to open (encrypted
	// archives, password-protected documents). They are separated from
	// Problems so the policy can treat them differently.
	Encrypted []string
	// Unknown is set when the attachment itself is in no format the
	// extractor can read (media, executables, unknown binaries): nothing in
	// it was inspected, so the caller reports it as uninspectable.
	Unknown bool
	// Truncated is set when a limit left part of the attachment unread or
	// the context ended the extraction. The limits (nesting, entries per
	// archive or document, the inflate budget, PDF structure bounds) are
	// far above what real mail needs, so reaching one suggests evasion
	// whatever the compression ratio. Problems says where; the caller
	// escalates. Unreadable formats and parse errors are only Problems.
	Truncated bool
	// Inflated is the part of the inflate budget that was used.
	Inflated int64
	// OverBudget is set when the inflate budget ran out.
	OverBudget bool
}

// Extract walks an attachment (recursively for archives and documents).
func Extract(location, filename string, data []byte, lim Limits) Extracted {
	var texts []Text
	sink := func(loc string) func(string, int, int, bool) {
		return func(text string, _, _ int, _ bool) { texts = append(texts, Text{Location: loc, Content: text}) }
	}
	left := lim.MaxMessageInflate
	if left <= 0 {
		left = DefaultMaxMessageInflate
	}
	mem := scanMemory.lease()
	defer mem.close()
	ex := extract(withLease(context.Background(), mem), location, filename, data, lim, attachmentBudget(lim, len(data), left),
		builtinOverlap(), extractImageOpts, sink)
	ex.Texts = texts
	return ex
}

// extract walks an attachment within budget inflated bytes, handing its text
// to sink as it is produced, and stops when ctx ends.
// PDF images are decoded as img says, within their own budget
// (Limits.MaxImageInflate per attachment).
func extract(ctx context.Context, location, filename string, data []byte, lim Limits, budget int64,
	overlap int, img pdfImageOpts, sink textSink) Extracted {
	return extractTyped(ctx, location, filename, "", nil, data, lim, budget, overlap, img, sink)
}

// extractTyped is extract for an attachment declared with media type mt
// and Content-Type parameters params ("" and nil for none): a text file is
// also read in its declared charset, as HTML when declared text/html and
// unwrapped when format=flowed (see textReadings).
func extractTyped(ctx context.Context, location, filename, mt string, params map[string]string, data []byte,
	lim Limits, budget int64, overlap int, img pdfImageOpts, sink textSink) Extracted {
	x := &extractor{ctx: ctx, lim: lim, sink: sink, overlap: max(overlap, minChunkOverlap),
		budget: budget, start: budget, size: len(data), img: img, imgLeft: lim.MaxImageInflate, mem: leaseFrom(ctx)}
	if x.imgLeft <= 0 {
		x.imgLeft = DefaultMaxImageInflate
	}
	x.fileTyped(location, filename, mt, params, data, 0)
	if x.unlisted > 0 {
		x.problems = append(x.problems, fmt.Sprintf("%s: 그 밖의 검사 불가 항목 %d개", location, x.unlisted))
	}
	used := min(max(x.start-x.budget, 0), x.start)
	return Extracted{Images: x.images, Problems: x.problems, Encrypted: x.encrypted,
		Unknown: x.unknown, Truncated: x.truncated, Inflated: used, OverBudget: x.over}
}

// ExtractText returns the text found in an attachment and a list of parts
// that could not be inspected (encrypted archives/documents, parse errors).
func ExtractText(location, filename string, data []byte, lim Limits) ([]Text, []string) {
	e := Extract(location, filename, data, lim)
	return e.Texts, e.Problems
}

// addImage keeps b for the OCR stage; false when ctx ended while it waited
// for memory.
func (x *extractor) addImage(loc string, b []byte) bool {
	if len(x.images) >= maxImages { // hard cap; the scanner applies MaxImages
		return true
	}
	return x.keepImage(Image{Location: loc, Data: b})
}

// keepImage takes memory for the image until the end of the scan.
func (x *extractor) keepImage(im Image) bool {
	if x.onImage != nil {
		x.onImage(im)
		im.Data = nil
	}
	if !x.hold(im.Location, int64(len(im.Data))) {
		return false
	}
	x.images = append(x.images, im)
	return true
}

// hold takes n bytes of the memory all scans share, waiting for them until
// ctx ends (false, recorded). They are given back by drop, or at the end of
// the scan.
func (x *extractor) hold(loc string, n int64) bool {
	return x.mem.acquire(x.ctx, n) || !x.cancelled(loc)
}

func (x *extractor) drop(n int64) { x.mem.release(n) }

// maxLabel bounds the characters of an entry name in a location: names may
// be 64 KB long, in every level of an archive and for each of its entries.
const maxLabel = 200

// under is the location of the entry called name below loc.
func under(loc, name string) string {
	if len(name) > maxLabel {
		n := 0
		for i := range name {
			if n++; n > maxLabel {
				name = name[:i] + "…"
				break
			}
		}
	}
	return loc + " > " + name
}

func isHEIF(b []byte) bool {
	if len(b) < 12 || string(b[4:8]) != "ftyp" {
		return false
	}
	switch string(b[8:12]) {
	case "heic", "heix", "hevc", "heim", "heis", "mif1", "msf1", "avif":
		return true
	}
	return false
}

// minChunkOverlap is the least overlap between consecutive chunks of a
// long text; the scanner raises it to twice the longest detector span (see
// chunkOverlapFor), so a value near a chunk boundary is matched whole, with
// its context, in the chunk that owns its start.
const minChunkOverlap = 16 << 10

// textWriter streams the text of one location to the sink in overlapping
// chunks of at most chunkSize bytes, so a long text is never held whole.
type textWriter struct {
	x      *extractor
	loc    string
	charge bool // charge the text to the inflate budget (see newText)
	buf    []byte
	lo     int // matches starting before buf[lo] belong to the previous chunk
	out    func(string, int, int, bool)
	dead   bool
}

// newText opens the text of loc. charge is set where the text is not
// bounded by bytes already charged to the budget (PDF text: fonts can map
// one code to a long string).
func (x *extractor) newText(loc string, charge bool) *textWriter {
	return &textWriter{x: x, loc: loc, charge: charge}
}

func (x *extractor) chunkSize() int {
	return max(x.lim.MaxTextPerFile, 2*x.overlap)
}

// write appends s; false once the budget or ctx stopped this text.
func (w *textWriter) write(s string) bool {
	if w.dead {
		return false
	}
	if w.charge && !w.x.charge(w.loc, int64(len(s))) {
		w.dead = true
		return false
	}
	size := w.x.chunkSize()
	for len(s) > 0 {
		n := min(len(s), size-len(w.buf))
		w.buf = append(w.buf, s[:n]...)
		s = s[n:]
		if len(w.buf) >= size {
			if w.x.cancelled(w.loc) {
				w.dead = true
				return false
			}
			w.flush()
		}
	}
	return true
}

// flush hands a full buffer to the sink and keeps the overlap. The chunk
// owns matches starting up to half the overlap before its end; the next
// chunk (which starts a whole overlap earlier) owns the rest, so every match
// has at least half the overlap of context on both sides.
func (w *textWriter) flush() {
	if w.out == nil {
		w.out = w.x.sink(w.loc)
	}
	end := len(w.buf)
	hi := end - w.x.overlap/2
	w.out(string(w.buf[:end]), w.lo, hi, false)
	next := end - w.x.overlap
	for next > 0 && !utf8.RuneStart(w.buf[next]) {
		next--
	}
	w.lo = hi - next
	w.buf = append(w.buf[:0], w.buf[next:]...)
}

// close hands the rest of the text to the sink.
func (w *textWriter) close() {
	if w.out == nil {
		if strings.TrimSpace(string(w.buf)) == "" {
			return
		}
		w.out = w.x.sink(w.loc)
	}
	w.out(string(w.buf), w.lo, len(w.buf), true)
	w.buf = nil
}

// add records one complete text.
func (x *extractor) add(loc, s string) {
	w := x.newText(loc, false)
	w.write(s)
	w.close()
}

// maxProblems bounds the problems listed for one attachment; the others are
// counted.
const maxProblems = 1000

func (x *extractor) problem(loc, why string) {
	if len(x.problems) >= maxProblems {
		x.unlisted++
		return
	}
	x.problems = append(x.problems, loc+": "+why)
}

// limit records that part of loc was left unread in a way that suggests
// evasion (see Extracted.Truncated).
func (x *extractor) limit(loc, why string) {
	x.truncated = true
	x.problem(loc, why)
}

// cancelled reports (once) that ctx ended the extraction.
func (x *extractor) cancelled(loc string) bool {
	if x.stopped {
		return true
	}
	if x.ctx.Err() == nil {
		return false
	}
	x.stopped = true
	x.limit(loc, "검사 시간 초과 또는 취소 (일부 미검사)")
	return true
}

// exhausted reports whether the budget or ctx forbids further work.
func (x *extractor) exhausted(loc string) bool {
	if x.cancelled(loc) {
		return true
	}
	if x.budget <= 0 {
		x.overBudget(loc, 1)
		return true
	}
	return false
}

// charge takes n bytes from the inflate budget; false (recorded by
// overBudget) when it ran out.
func (x *extractor) charge(loc string, n int64) bool {
	x.budget -= n
	if x.budget < 0 {
		x.overBudget(loc, 0)
		return false
	}
	return true
}

// overBudget records that the budget ran out at loc with content still
// unread (want more bytes were asked for on top of what was used). The
// limits are far above what ordinary mail needs (200 MiB per attachment or
// 40 times its size, 512 MiB per message; see attachmentBudget), so
// running out is escalated whatever the
// compression ratio: padding an attachment with ordinary-looking content
// must not hide what follows it.
func (x *extractor) overBudget(loc string, want int64) {
	if x.over {
		return
	}
	x.over = true
	used := x.start - x.budget + want
	if used >= bombRatio*int64(max(x.size, 1)) {
		x.limit(loc, "압축 해제 한도 초과 (압축폭탄 의심, 일부 미검사)")
		return
	}
	x.limit(loc, "압축 해제 한도 초과 (일부 미검사)")
}

// tooDeep records (escalated) that loc is nested past MaxDepth. The limit
// is far deeper than real documents nest, so reaching it is a sign of
// evasion.
func (x *extractor) tooDeep(loc string) {
	x.limit(loc, "압축·문서 중첩 한도 초과 (검사 생략)")
}

// tooMany records (escalated) that loc holds more entries than MaxEntries;
// the rest is unread.
func (x *extractor) tooMany(loc, what string) {
	x.limit(loc, what+" 내 파일 수 한도 초과 (일부 미검사)")
}

// ctxReader fails reads once ctx has ended, so long decompression stops at
// the scan deadline.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// read reads a decompressed stream within the inflate budget. ok is false
// when the budget or ctx stopped it (already recorded).
func (x *extractor) read(loc string, r io.Reader) (b []byte, ok bool, err error) {
	if x.exhausted(loc) {
		return nil, false, nil
	}
	b, err = io.ReadAll(io.LimitReader(ctxReader{x.ctx, r}, x.budget+1))
	if x.cancelled(loc) || !x.charge(loc, int64(len(b))) {
		return nil, false, err
	}
	return b, true, err
}

// locked records a part that requires a password to open.
func (x *extractor) locked(loc, why string) {
	if len(x.encrypted) >= maxProblems {
		return
	}
	x.encrypted = append(x.encrypted, loc+": "+why)
}

// file classifies data by its magic bytes (and name) and extracts it. It
// reports false when data is in no format it can read (executables, media,
// unknown binaries); at depth 0 that marks the attachment Unknown.
func (x *extractor) file(loc, name string, data []byte, depth int) (known bool) {
	return x.fileTyped(loc, name, "", nil, data, depth)
}

// fileTyped is file for data declared with media type mt and Content-Type
// parameters params ("" and nil for none; see extractTyped).
func (x *extractor) fileTyped(loc, name, mt string, params map[string]string, data []byte, depth int) (known bool) {
	known = true
	x.guarded(loc, func() { known = x.classify(loc, name, mt, params, data, depth) })
	return known
}

// guarded runs f, which gives untrusted data to a parser, and records a
// panic.
func (x *extractor) guarded(loc string, f func()) {
	defer func() {
		if r := recover(); r != nil {
			x.problem(loc, fmt.Sprintf("분석 중 오류 (%v)", r))
		}
	}()
	f()
}

func (x *extractor) classify(loc, name, mt string, params map[string]string, data []byte, depth int) bool {
	ext := strings.ToLower(path.Ext(name))
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")) || bytes.HasPrefix(data, []byte("PK\x05\x06")):
		x.zip(loc, data, depth)
	case bytes.HasPrefix(data, oleMagic):
		x.ole(loc, data, depth)
	case bytes.HasPrefix(data, []byte("%PDF")):
		x.pdfIsolated(loc, data)
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}):
		x.gzip(loc, name, data, depth)
	case bytes.HasPrefix(data, []byte("BZh")) && len(data) > 4 && data[3] >= '1' && data[3] <= '9':
		x.bzip2(loc, name, data, depth)
	case isTar(data):
		x.tar(loc, data, depth)
	case bytes.HasPrefix(data, []byte("7z\xbc\xaf\x27\x1c")),
		bytes.HasPrefix(data, []byte("Rar!\x1a\x07")),
		bytes.HasPrefix(data, []byte("\xfd7zXZ\x00")),
		bytes.HasPrefix(data, []byte("\x28\xb5\x2f\xfd")):
		x.sevenZip(loc, name, data, depth)
	case isImage(data):
		x.addImage(loc, data)
		if isTextLike(ext, data) {
			// An image header in front of text (or a .txt that starts
			// like one): scan the text as well.
			x.text(loc, name, mt, params, data, depth)
		}
	case isHEIF(data):
		x.keepImage(Image{Location: loc, Data: data, Kind: KindHEIF,
			Reason: "HEIC/AVIF 이미지 (변환 도구 없음, 검사 불가)"})
	case looksLikeMessage(ext, data):
		// A message attached as a plain file (octet-stream, text/plain, an
		// .eml in an archive): scan it as text, as a reader of the raw file
		// sees it, and unpack it as a message so encoded parts are decoded.
		x.add(loc, decodeText(data))
		x.message(loc, data, depth, ext == ".eml")
	case isTextLike(ext, data) || declaredUTF16Text(mt, params, ext, data):
		x.text(loc, name, mt, params, data, depth)
	default:
		// Executables, media, unknown binaries: no text to inspect.
		if depth == 0 {
			x.unknown = true
		}
		return false
	}
	return true
}

var oleMagic = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

// cellSep marks the boundary between two cells of a spreadsheet or table
// (OOXML / ODF / HWPX cells, HTML table cells, TSV columns, separate
// strings of a legacy Office stream). It is a hard boundary: no detector
// joins values across it (see Scanner.feed), so numbers in neighbouring
// cells never combine into one value. The same byte in the input itself is
// removed (stripCellSep): it is invisible, so a reader sees the digits on
// either side as one number.
const cellSep = "\x1f"

// stripCellSep removes cellSep bytes that came with the input.
func stripCellSep(s string) string {
	if strings.IndexByte(s, cellSep[0]) < 0 {
		return s
	}
	return strings.ReplaceAll(s, cellSep, "")
}

// isContainer reports magic bytes of a format file() unpacks (archives,
// documents), whatever the entry is called.
func isContainer(b []byte) bool {
	for _, m := range [][]byte{[]byte("PK\x03\x04"), []byte("PK\x05\x06"), oleMagic, []byte("%PDF"),
		{0x1f, 0x8b}, []byte("BZh"), []byte("7z\xbc\xaf\x27\x1c"), []byte("Rar!\x1a\x07"),
		[]byte("\xfd7zXZ\x00"), []byte("\x28\xb5\x2f\xfd")} {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}
	return isTar(b)
}

// isMedia reports audio, video and vector-picture formats that hold no text
// to inspect (they are only skipped inside an office package's media
// folders; see officeBinary).
func isMedia(b []byte) bool {
	has := func(off int, m string) bool { return len(b) >= off+len(m) && string(b[off:off+len(m)]) == m }
	switch {
	case has(4, "ftyp"), // MP4 / MOV / M4A
		has(0, "RIFF") && (has(8, "WAVE") || has(8, "AVI ")),
		has(0, "ID3"), len(b) > 2 && b[0] == 0xFF && b[1]&0xE0 == 0xE0, // MP3
		has(0, "OggS"), has(0, "fLaC"), has(0, "MThd"),
		has(0, "\x1a\x45\xdf\xa3"),                                                         // Matroska / WebM
		has(0, "\x30\x26\xb2\x75\x8e\x66\xcf\x11"),                                         // ASF / WMV / WMA
		has(0, "\x01\x00\x00\x00") && has(40, " EMF"),                                      // EMF
		has(0, "\xd7\xcd\xc6\x9a"), has(0, "\x01\x00\x09\x00"), has(0, "\x02\x00\x09\x00"), // WMF
		has(0, "II\xbc"),           // JPEG XR (HD Photo, .wdp)
		has(0, "\x00\x00\x01\x00"): // ICO
		return true
	}
	return false
}

var textExt = map[string]bool{
	".txt": true, ".csv": true, ".tsv": true, ".json": true, ".xml": true, ".html": true, ".htm": true,
	".md": true, ".log": true, ".yaml": true, ".yml": true, ".ini": true, ".conf": true, ".cfg": true,
	".env": true, ".properties": true, ".sql": true, ".sh": true, ".ps1": true, ".py": true, ".js": true,
	".ts": true, ".go": true, ".java": true, ".kt": true, ".cs": true, ".php": true, ".rb": true,
	".tf": true, ".tfvars": true, ".pem": true, ".key": true, ".crt": true, ".toml": true, ".rtf": true,
}

func isTextLike(ext string, data []byte) bool {
	if textExt[ext] {
		return true
	}
	// Sniff: mostly printable bytes, no NULs in the first 8 KiB.
	n := min(len(data), 8192)
	if n == 0 || bytes.IndexByte(data[:n], 0) >= 0 {
		return false
	}
	printable := 0
	for _, c := range data[:n] {
		if c >= 0x20 || c == '\n' || c == '\r' || c == '\t' || c >= 0x80 {
			printable++
		}
	}
	return printable*100/n > 95
}

// decodeText handles UTF-8 (with BOM), UTF-16 (BOM) and EUC-KR/CP949, and
// adds the plain readings that ignore BOMs and UTF-16 (NUL bytes dropped;
// see mimeproc.DecodeTextReadings). A cellSep byte in the input is removed
// (see cellSep).
func decodeText(b []byte) string {
	return mimeproc.JoinReadings(textReadings("", nil, b, false))
}

// declaredUTF16Text reports a file declared as UTF-16 text (text/*; charset
// utf-16*) that is text once its NUL bytes are dropped: BOM-less UTF-16
// holds NULs, which isTextLike's sniffing refuses.
func declaredUTF16Text(mt string, params map[string]string, ext string, data []byte) bool {
	if !strings.HasPrefix(mt, "text/") {
		return false
	}
	if cs := strings.ToLower(strings.Trim(strings.TrimSpace(params["charset"]), `"`)); !strings.HasPrefix(cs, "utf-16") &&
		cs != "ucs-2" && cs != "unicode" && cs != "unicodefffe" && cs != "csunicode" && cs != "iso-10646-ucs-2" {
		return false
	}
	head := data[:min(len(data), 16384)]
	return isTextLike(ext, bytes.ReplaceAll(head, []byte{0}, nil))
}

// text extracts a text file: every reading of it (see textReadings; HTML
// when declared text/html or named .html/.htm), tab-separated cells of a
// .tsv as cell boundaries, and the uuencoded / yEnc files it embeds as
// files of their own.
func (x *extractor) text(loc, name, mt string, params map[string]string, data []byte, depth int) {
	ext := strings.ToLower(path.Ext(name))
	html := isHTMLType(mt) || isHTMLName(ext)
	if !html && params["charset"] == "" && !strings.EqualFold(strings.TrimSpace(params["format"]), "flowed") &&
		x.longText(loc, ext, data) {
		return
	}
	// The readings, and what is joined of them, are copies.
	copies := int64(textCopies * len(data))
	if !x.hold(loc, copies) {
		return
	}
	defer func() { x.drop(copies) }()
	rs := textReadings(mt, params, data, html)
	t := mimeproc.JoinReadings(rs)
	if ext == ".tsv" {
		// Tab-separated cells: a cell boundary, not a separator inside
		// one value (see cellSep). Rows end with one too, so an empty first
		// cell does not join a row to the one before.
		t = tsvCells.Replace(t)
	}
	x.add(loc, t)
	if mimeproc.HasBinHex(data) {
		// Shown as an attachment by Thunderbird, not decoded here.
		x.problem(loc, "BinHex로 인코딩된 파일이 포함되어 검사할 수 없음")
	}
	for _, f := range mimeproc.EncodedFiles(data) {
		if f.Kind == mimeproc.EncodedBinHex {
			continue // reported above; its text is part of t
		}
		if x.exhausted(loc) || !x.charge(loc, int64(len(f.Data))) {
			return
		}
		fname := mimeproc.SanitizeFilename(f.Name)
		sub := under(loc, fname)
		if decodedIsText(f.Data) {
			// Too short to be a file, or text: scanned as text, never
			// reported as uninspectable (a prose "begin" line decodes to
			// a few junk bytes).
			x.add(sub, decodeText(f.Data))
			continue
		}
		if depth+1 >= x.lim.MaxDepth {
			x.tooDeep(sub)
			return
		}
		x.file(sub, fname, f.Data, depth+1)
	}
}

// minEncodedFileBytes is the size from which a decoded uuencode / yEnc
// block that is not text is inspected as a file (and may be reported as
// uninspectable); anything shorter, or text, is scanned as text.
const minEncodedFileBytes = 16

// decodedIsText reports a decoded embedded block to scan as text (see
// minEncodedFileBytes).
func decodedIsText(b []byte) bool {
	return len(b) < minEncodedFileBytes || isTextLike("", b)
}

// ---- ZIP: plain archives and OOXML / HWPX / ODF documents ----

// maxZipDirectory bounds the entries of the directory of a zip file, which is
// read whole (a few hundred bytes of memory for 46 bytes that compress to
// nothing). MaxEntries of them are read.
const maxZipDirectory = 100_000

// tsvCells makes the cells of tab-separated text cells.
var tsvCells = strings.NewReplacer("\t", cellSep, "\n", cellSep+"\n")

func (x *extractor) zip(loc string, data []byte, depth int) {
	if bytes.Count(data, []byte("PK\x01\x02")) > max(maxZipDirectory, x.lim.MaxEntries) {
		x.tooMany(loc, "압축파일")
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		x.problem(loc, "손상된 압축파일")
		return
	}
	// Office packages count as a nesting level too: their media folders
	// may hold further packages.
	if depth >= x.lim.MaxDepth {
		x.tooDeep(loc)
		return
	}
	if isOfficeZip(zr) {
		x.officeZip(loc, zr, depth)
		return
	}
	examined := 0
	for _, f := range zr.File {
		if x.cancelled(loc) {
			return
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if examined++; examined > x.lim.MaxEntries {
			x.tooMany(loc, "압축파일")
			return
		}
		sub := under(loc, f.Name)
		if f.Flags&0x1 != 0 {
			x.locked(sub, "암호가 설정된 압축파일")
			continue
		}
		stop, err := x.entry(sub, f.Name, f.Open, func(b []byte, _ error) { x.file(sub, f.Name, b, depth+1) })
		if stop {
			return
		}
		if err != nil {
			x.problem(sub, "압축 해제 실패")
		}
	}
}

func isOfficeZip(zr *zip.Reader) bool {
	for _, f := range zr.File {
		switch f.Name {
		case "[Content_Types].xml", "mimetype", "META-INF/manifest.xml":
			return true
		}
	}
	return false
}

// officeZip extracts text from the XML parts of docx/xlsx/pptx, HWPX and
// ODF documents, streaming the text of each part to the scanner as it is
// read. Every other part is classified like any file (embedded workbooks
// and documents, OLE objects, attached files, pictures for OCR); one that
// cannot be read is reported, so an object embedded in a document is never
// skipped silently. The entry limit counts the entries actually read, so a
// large deck with many slides, notes and pictures is read whole; the
// inflate budget bounds the bytes.
func (x *extractor) officeZip(loc string, zr *zip.Reader, depth int) {
	w := x.newText(loc, false)
	defer w.close()
	// The string table of a workbook is needed to read its sheets, which
	// usually come first.
	shared := &stringTable{}
	for _, f := range zr.File {
		if n := strings.ToLower(f.Name); strings.HasSuffix(n, "/sharedstrings.xml") {
			held, stop := x.xmlPart(under(loc, f.Name), f, true, 2, func(r io.Reader, _ int, _ bool) int64 {
				shared = sharedStrings(r, func() bool { return x.cancelled(loc) })
				return shared.size()
			})
			defer x.drop(held)
			if stop {
				return
			}
			break
		}
	}
	examined := 0
	table := true // the first string table was charged above
	for _, f := range zr.File {
		if x.cancelled(loc) {
			return
		}
		if f.FileInfo().IsDir() {
			continue
		}
		n := strings.ToLower(f.Name)
		kind := officePartKind(n)
		if kind == officeSkip {
			continue
		}
		if examined++; examined > x.lim.MaxEntries {
			x.tooMany(loc, "문서")
			return
		}
		sub := under(loc, f.Name)
		if kind == officeXML {
			charge := !table || !strings.HasSuffix(n, "/sharedstrings.xml")
			table = table && charge
			_, stop := x.xmlPart(sub, f, charge, 0, func(r io.Reader, size int, sheet bool) int64 {
				out := x.xmlOut(loc, w, size)
				if sheet {
					xmlTextShared(out, r, shared)
				} else {
					xmlText(out, r)
				}
				w.write("\n")
				return 0
			})
			if stop {
				return
			}
			continue
		}
		stop, err := x.entry(sub, f.Name, f.Open, func(b []byte, _ error) {
			if len(b) > 0 {
				x.officeBinary(sub, f.Name, n, b, depth, kind == officeQuiet)
			}
		})
		if stop {
			return
		}
		if err != nil {
			x.problem(sub, "압축 해제 실패")
		}
	}
}

const (
	officeSkip   = iota // package metadata
	officeXML           // an XML part: its text is extracted
	officeBinary        // anything else: classified like a file
	officeQuiet         // a known non-content part (printer settings, fonts, thumbnails)
)

// officePartKind classifies a (lower-cased) entry name of an office package.
func officePartKind(n string) int {
	base := path.Base(n)
	switch {
	case strings.Contains(n, "_rels/") || strings.HasSuffix(n, ".rels") ||
		strings.HasPrefix(n, "[content_types]") || n == "mimetype" || strings.HasPrefix(n, "meta-inf/"):
		return officeSkip
	case strings.HasSuffix(n, ".xml"):
		if strings.Contains(n, "theme") || strings.Contains(n, "styles") || strings.Contains(n, "settings") ||
			strings.Contains(n, "fonttable") || strings.Contains(n, "manifest") {
			return officeSkip
		}
		return officeXML
	case strings.HasPrefix(base, "printersettings"),
		strings.Contains(n, "/fonts/") || strings.HasPrefix(n, "fonts/"),
		strings.HasPrefix(n, "docprops/thumbnail"), strings.HasPrefix(n, "thumbnails/"),
		strings.HasPrefix(n, "preview/prvimage"), n == "layout-cache",
		strings.HasPrefix(n, "objectreplacements/"), strings.HasPrefix(base, "binaryindex"):
		return officeQuiet
	}
	switch path.Ext(n) {
	case ".odttf", ".fntdata", ".ttf", ".otf", ".woff", ".woff2", ".eot":
		return officeQuiet
	}
	return officeBinary
}

// officeBinary handles a non-XML part of an office package. Pictures go to
// OCR; audio, video and vector pictures in a media folder hold nothing to
// read; known non-content parts (quiet) are only read when they turn out to
// be a document, an archive or text after all. Anything else goes through
// file(), and is reported when it is in no readable format.
func (x *extractor) officeBinary(loc, name, n string, b []byte, depth int, quiet bool) {
	switch {
	case quiet && !isContainer(b) && !isTextLike(path.Ext(n), b):
		return
	case isImage(b) || (isMediaPath(n) && isMedia(b)):
		if !quiet {
			x.file(loc, name, b, depth+1)
		}
		return
	}
	if !x.file(loc, name, b, depth+1) {
		x.problem(loc, "검사할 수 없는 내장 개체")
	}
}

// isMediaPath matches picture folders of OOXML, HWPX and ODF packages.
func isMediaPath(n string) bool {
	return strings.Contains(n, "/media/") || strings.HasPrefix(n, "bindata/") ||
		strings.HasPrefix(n, "pictures/")
}

// Element local names that end a line / cell in OOXML, HWPX and ODF.
// Numeric containers are cells too: a chart cache's points and values
// (<c:numCache>/<c:strCache> of <c:pt><c:v>4503</c:v></c:pt>...) and an
// ODF cell (also a covered one), so adjacent numbers never run together
// into one (a card number, say).
var xmlBreak = map[string]string{
	"p": "\n", "si": cellSep + "\n", "row": "\n", "table-row": "\n", "tr": "\n", "br": "\n", "h": "\n",
	"line-break": "\n", "lineBreak": "\n", "cr": "\n",
	"c": cellSep, "tc": cellSep, "tab": "\t", "table-cell": cellSep, "covered-table-cell": cellSep,
	"pt": cellSep, "v": cellSep,
	"f": cellSep, // a formula, before the value computed from it
}

// xmlOut receives the text of an XML part as it is read, so that the text of
// a part is never held whole. write is false once the extraction must stop;
// stop is asked every few tags; grow asks for n bytes that a sheet's text
// holds beyond its XML.
type xmlOut struct {
	write func(string) bool
	stop  func() bool
	grow  func(n int) bool
	keep  func(n int) bool // takes memory for n bytes; n < 0 gives it back
}

// xmlOut writes to w within the budget. A sheet of n bytes of XML may grow by
// its shared strings, put in place of their index, and the empty cells of
// gaps. Ordinary sheets grow by less than their XML; what goes past that is
// charged to the inflate budget.
func (x *extractor) xmlOut(loc string, w *textWriter, n int) xmlOut {
	free := max(n, sheetGrowthFloor)
	left := max(0, sheetGrowthRatio*n-free)
	hit := false
	return xmlOut{write: w.write, stop: func() bool { return x.cancelled(loc) }, grow: func(n int) bool {
		if hit {
			return false
		}
		paid := n - min(n, free)
		if paid > left {
			hit = true
			x.limit(loc, "시트 문자열 확장 한도 초과 (일부 미검사)")
			return false
		}
		free -= n - paid
		left -= paid
		if paid > 0 && !x.charge(loc, int64(paid)) {
			hit = true
			return false
		}
		return true
	}, keep: func(n int) bool {
		if n < 0 {
			x.drop(int64(-n))
			return true
		}
		return x.hold(loc, int64(n))
	}}
}

const (
	// sheetGrowthRatio is the growth allowed per byte of XML. A cell that
	// Excel or LibreOffice writes takes 28 bytes or more and adds at most
	// maxSharedCell.
	sheetGrowthRatio = 3
	// sheetGrowthFloor is what small sheets may always grow by.
	sheetGrowthFloor = 1 << 20
	// xmlStopEvery is the tokens read between two checks of xmlOut.stop.
	xmlStopEvery = 1 << 12
)

func xmlText(out xmlOut, r io.Reader) {
	xmlTextShared(out, r, nil)
}

// maxSharedCell is the longest shared string (bytes) repeated in the cells
// that refer to it; longer ones are scanned once, in the string table. It
// bounds how far a sheet can grow.
const maxSharedCell = 64

// maxPadCells bounds the empty cells added for one gap in a row.
const maxPadCells = 64

// maxIndexLen is the longest index of a shared string kept (as written).
const maxIndexLen = 64

// stringTable is the string table of a workbook, in one buffer: a part of
// nothing but <si/> must not grow into millions of allocations.
type stringTable struct {
	data []byte
	ends []uint32 // the end of each string in data
}

// size is the memory the table takes.
func (t *stringTable) size() int64 { return int64(cap(t.data) + 4*cap(t.ends)) }

func (t *stringTable) get(i int) (string, bool) {
	if i < 0 || i >= len(t.ends) {
		return "", false
	}
	start := uint32(0)
	if i > 0 {
		start = t.ends[i-1]
	}
	return string(t.data[start:t.ends[i]]), true
}

// sharedStrings reads the string table of a workbook ("" for a string
// over maxSharedCell) until stop. Line breaks in a cell do not end its row.
func sharedStrings(r io.Reader, stop func() bool) *stringTable {
	out := &stringTable{}
	inCell := strings.NewReplacer("\n", "\v", "\r", "\v", "\t", "\v", cellSep, "")
	d := xml.NewDecoder(r)
	d.Strict = false
	var cur strings.Builder
	in := false
	for n := 1; ; n++ {
		tok, err := d.RawToken()
		if err != nil || n%xmlStopEvery == 0 && stop() {
			return out
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "si" {
				in = true
				cur.Reset()
			}
		case xml.CharData:
			if in && cur.Len() <= maxSharedCell {
				cur.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local == "si" {
				in = false
				if cur.Len() > 0 && cur.Len() <= maxSharedCell {
					out.data = append(out.data, inCell.Replace(plainSeparators(cur.String()))...)
				}
				out.ends = append(out.ends, uint32(len(out.data)))
			}
		}
	}
}

// cellColumn is the 0-based column of a cell reference ("C5" is 2), or -1.
func cellColumn(ref string) int {
	n := 0
	for i := 0; i < len(ref) && i < 3 && ref[i] >= 'A' && ref[i] <= 'Z'; i++ {
		n = n*26 + int(ref[i]-'A') + 1
	}
	return n - 1
}

// xmlTextShared is xmlText; with a string table (not nil) the XML is a
// worksheet, whose rows are written as they are displayed: one cellSep after
// each cell, gaps included, shared strings in place of their index, and
// formulas after the sheet, apart from the values computed from them.
func xmlTextShared(out xmlOut, r io.Reader, shared *stringTable) {
	var formulas, value strings.Builder
	kept := 0 // of formulas, taken with out.keep
	col, inCell, inValue, inFormula, isShared, hasValue := 0, false, false, false, false, false
	if shared != nil {
		defer func() {
			if inValue {
				out.write(value.String())
			}
			out.write("\n")
			out.write(formulas.String())
			formulas.Reset()
			if kept > 0 {
				out.keep(-kept)
			}
		}()
	}
	alive := true
	write := func(s string) { alive = alive && out.write(s) }
	d := xml.NewDecoder(r)
	d.Strict = false
	for n := 1; alive; n++ {
		// Raw: no stack of open elements, which unclosed ones would grow, and
		// a stray end tag does not stop the reading.
		tok, err := d.RawToken()
		if err != nil || n%xmlStopEvery == 0 && out.stop() {
			return
		}
		switch t := tok.(type) {
		case xml.CharData:
			text := plainSeparators(stripCellSep(string(t)))
			switch {
			case inFormula:
				// The builder grows by doubling, and copies.
				if formulas.WriteString(text); 3*formulas.Len() > kept {
					n := max(2*kept, 3*formulas.Len(), 1<<20)
					alive = alive && out.keep(n-kept)
					kept = n
				}
			case inValue && value.Len()+len(text) <= maxIndexLen:
				value.WriteString(text)
			case inValue: // longer than any index: not one
				inValue = false
				write(value.String())
				write(text)
			default:
				write(text)
			}
		case xml.EndElement:
			if inCell {
				switch t.Name.Local {
				case "f":
					inFormula = false
					formulas.WriteString("\n")
					continue
				case "v":
					if !inValue {
						continue // the end of the cell separates it
					}
					inValue = false
					v, ok := "", false
					if i, err := strconv.Atoi(strings.TrimSpace(value.String())); err == nil {
						v, ok = shared.get(i)
					}
					switch {
					case !ok:
						write(value.String()) // not an index: scanned as written
					case out.grow(len(v)):
						write(v)
					}
					continue
				case "c":
					inCell = false
					col++
				}
			}
			if s, ok := xmlBreak[t.Name.Local]; ok {
				write(s)
			}
		case xml.StartElement:
			switch t.Name.Local {
			case "br", "tab", "s": // <text:s/> is ODF's run of spaces
				write(" ")
			case "noBreakHyphen":
				write("-")
			}
			if shared == nil {
				continue
			}
			switch t.Name.Local {
			case "row":
				col = 0
			case "c":
				inCell, isShared, hasValue = true, false, false
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "t":
						isShared = a.Value == "s"
					case "r":
						if at := cellColumn(a.Value); at > col && at-col <= maxPadCells && out.grow(at-col) {
							write(strings.Repeat(cellSep, at-col))
							col = at
						}
					}
				}
			case "v":
				switch {
				case !inCell || !isShared:
				case hasValue: // a cell has one value; more are read as written
					write("\v")
				default:
					inValue, hasValue = true, true
					value.Reset()
				}
			case "f":
				inFormula = inCell
			}
		}
	}
}

// ---- OLE compound files: HWP 5, legacy Office, encrypted OOXML ----

// oleRead hands the streams of a compound file to use. It runs in a child
// (oleStreams): the library keeps several times the size of the directory,
// and follows it recursively.
func (x *extractor) oleRead(loc string, data []byte, use func(key string, b []byte)) error {
	doc, err := mscfb.New(bytes.NewReader(data))
	if err != nil {
		return errors.New("손상된 문서")
	}
	for f, err := doc.Next(); err == nil; f, err = doc.Next() {
		if f.Size <= 0 {
			continue
		}
		if f.Size > 100<<20 {
			x.limit(loc, "문서 스트림이 너무 큼 (일부 미검사)")
			continue
		}
		// Charged to the budget: a sector chain can repeat sectors, so the
		// streams are not bounded by the file size.
		b, ok, err := x.read(loc, io.LimitReader(f, f.Size))
		if !ok {
			return nil
		}
		if err != nil {
			continue
		}
		key := ""
		for _, dir := range f.Path[:min(len(f.Path), 16)] {
			key += dir + "/"
		}
		use(strings.ReplaceAll(key+f.Name, "\x00", ""), b)
	}
	return nil
}

func (x *extractor) ole(loc string, data []byte, depth int) {
	list, held, ok := x.oleStreams(loc, data)
	if !ok {
		return
	}
	defer func() { x.drop(held) }()
	streams := map[string][]byte{}
	var order []string
	for _, s := range list {
		streams[s.key] = s.data
		order = append(order, s.key)
	}
	if _, ok := streams["EncryptedPackage"]; ok {
		x.locked(loc, "암호가 설정된 문서")
		return
	}
	if fh, ok := streams["FileHeader"]; ok && bytes.HasPrefix(fh, []byte("HWP Document File")) {
		x.hwp(loc, fh, streams, order, depth)
		return
	}
	// Legacy .doc/.xls/.ppt and embedded OLE objects: files embedded in a
	// stream (an OLE package's Ole10Native, an OOXML "Package" stream, any
	// stream holding a document or archive) are extracted like any file;
	// UTF-16 and ASCII runs are pulled out of every other stream.
	w := x.newText(loc, false)
	defer w.close()
	for _, k := range order {
		if x.cancelled(loc) {
			return
		}
		b := streams[k]
		if strings.HasSuffix(k, "Ole10Native") {
			if name, inner, ok := ole10Native(b); ok {
				x.embedded(under(loc, name), name, inner, depth)
				continue
			}
		}
		if isContainer(b) {
			x.embedded(loc+" > "+k, k, b, depth)
			continue
		}
		copies := int64(2 * len(b))
		if !x.hold(loc, copies) {
			return
		}
		w.write(printableRuns(b) + "\n")
		x.drop(copies)
	}
}

// embedded extracts a file embedded in a document, reporting one in no
// readable format.
func (x *extractor) embedded(loc, name string, b []byte, depth int) {
	if depth+1 > x.lim.MaxDepth {
		x.tooDeep(loc)
		return
	}
	if len(b) > 0 && !x.file(loc, name, b, depth+1) {
		x.problem(loc, "검사할 수 없는 내장 개체")
	}
}

// ole10Native unwraps the file of an OLE package object (the
// \x01Ole10Native stream): size, flags, label, original path, a reserved
// word pair, the temporary path and the file data, each length-prefixed or
// NUL-terminated.
func ole10Native(b []byte) (name string, data []byte, ok bool) {
	if len(b) < 6 {
		return "", nil, false
	}
	p := b[6:] // total size, flags
	cstr := func() (string, bool) {
		i := bytes.IndexByte(p, 0)
		if i < 0 {
			return "", false
		}
		v := string(p[:i])
		p = p[i+1:]
		return v, true
	}
	label, ok1 := cstr()
	orig, ok2 := cstr()
	if !ok1 || !ok2 || len(p) < 8 {
		return "", nil, false
	}
	p = p[4:]
	n := binary.LittleEndian.Uint32(p)
	p = p[4:]
	if uint64(n) > uint64(len(p)) {
		return "", nil, false
	}
	p = p[n:]
	if len(p) < 4 {
		return "", nil, false
	}
	size := binary.LittleEndian.Uint32(p)
	p = p[4:]
	if uint64(size) > uint64(len(p)) {
		return "", nil, false
	}
	name = path.Base(strings.ReplaceAll(orig, "\\", "/"))
	if name == "." || name == "/" || name == "" {
		name = label
	}
	return name, p[:size], true
}

// hwp decodes HWP 5.x body text (BodyText/SectionN, raw-deflate records).
func (x *extractor) hwp(loc string, fh []byte, streams map[string][]byte, order []string, depth int) {
	if len(fh) < 40 {
		x.problem(loc, "손상된 HWP 문서")
		return
	}
	props := binary.LittleEndian.Uint32(fh[36:40])
	compressed, encrypted, distribution := props&1 != 0, props&2 != 0, props&4 != 0
	if encrypted {
		x.locked(loc, "암호가 설정된 HWP 문서")
		return
	}
	if distribution {
		// 배포용 문서: the real body lives encrypted in ViewText/; BodyText
		// only holds a stub, so scanning it would give a false "clean".
		x.problem(loc, "배포용(보호) HWP 문서 (검사 불가)")
		return
	}
	w := x.newText(loc, false)
	for _, k := range order {
		if !strings.HasPrefix(k, "BodyText/Section") {
			continue
		}
		body := func(b []byte, err error) {
			if err != nil && len(b) == 0 {
				x.problem(loc, "HWP 본문 해제 실패")
				return
			}
			copies := int64(3 * len(b))
			if !x.hold(loc, copies) {
				return
			}
			var sb strings.Builder
			hwpRecords(&sb, b)
			w.write(sb.String())
			x.drop(copies)
		}
		if !compressed {
			body(streams[k], nil)
		} else if x.whole(loc, inflater(streams[k]), body) {
			break
		}
	}
	w.close()

	// Embedded pictures (BinData/BINxxxx.png|jpg|bmp...), deflated when the
	// document is compressed.
	for _, k := range order {
		if !strings.HasPrefix(k, "BinData/") {
			continue
		}
		b := streams[k]
		if !compressed {
			x.hwpBinary(loc, k, b, depth)
		} else if x.whole(loc, inflater(b), func(d []byte, err error) {
			if err == nil || len(d) > 0 {
				b = d
			}
			x.hwpBinary(loc, k, b, depth)
		}) {
			break
		}
	}
}

func inflater(b []byte) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return flate.NewReader(bytes.NewReader(b)), nil }
}

// hwpBinary reads one picture or object (BinData/...) of an HWP document.
func (x *extractor) hwpBinary(loc, k string, b []byte, depth int) {
	switch {
	case isImage(b):
		x.addImage(loc+" > "+k, b)
	case len(b) > 4 && bytes.HasPrefix(b[4:], oleMagic):
		// An embedded OLE object (BINxxxx.OLE): a length, then the
		// compound file.
		x.embedded(loc+" > "+k, k, b[4:], depth)
	case isContainer(b):
		x.embedded(loc+" > "+k, k, b, depth)
	case isTextLike("", b):
		x.add(loc+" > "+k, decodeText(b))
	}
}

const hwpTagParaText = 0x10 + 51

func hwpRecords(sb *strings.Builder, b []byte) {
	for len(b) >= 4 {
		h := binary.LittleEndian.Uint32(b)
		tag, size := h&0x3FF, int(h>>20)
		b = b[4:]
		if size == 0xFFF {
			if len(b) < 4 {
				return
			}
			size = int(binary.LittleEndian.Uint32(b))
			b = b[4:]
		}
		if size > len(b) {
			return
		}
		if tag == hwpTagParaText {
			hwpParaText(sb, b[:size])
			sb.WriteByte('\n')
		}
		b = b[size:]
	}
}

// hwpParaText decodes UTF-16LE paragraph text, skipping inline/extended
// control characters (each occupies 8 WCHARs).
func hwpParaText(sb *strings.Builder, b []byte) {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); {
		c := binary.LittleEndian.Uint16(b[i:])
		if c < 32 {
			switch c {
			case 0, 10, 13, 24, 25, 26, 27, 28, 29, 30, 31: // char controls: 1 WCHAR
				if c == 10 || c == 13 {
					u = append(u, '\n')
				}
				i += 2
			default: // inline / extended controls: 8 WCHARs
				u = append(u, ' ')
				i += 16
			}
			continue
		}
		u = append(u, c)
		i += 2
	}
	sb.WriteString(string(utf16.Decode(u)))
}

// printableRuns mimics `strings` for UTF-16LE and single-byte text.
func printableRuns(b []byte) string {
	var sb strings.Builder
	// UTF-16LE runs (Word/Excel store most text this way).
	var run []uint16
	flush := func() {
		if len(run) >= 4 {
			sb.WriteString(string(utf16.Decode(run)))
			sb.WriteString(cellSep) // separate strings / records
		}
		run = run[:0]
	}
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if (c >= 0x20 && c < 0x7F) || (c >= 0xAC00 && c <= 0xD7A3) || (c >= 0x3130 && c <= 0x318F) {
			run = append(run, c)
		} else {
			flush()
		}
	}
	flush()
	// ASCII runs.
	start := -1
	for i, c := range b {
		if c >= 0x20 && c < 0x7F {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= 6 {
			sb.Write(b[start:i])
			sb.WriteString(cellSep)
		}
		start = -1
	}
	if start >= 0 && len(b)-start >= 6 {
		sb.Write(b[start:])
	}
	return sb.String()
}

// ---- PDF ----

// addPDFRender queues the whole PDF for poppler (once per location).
func (x *extractor) addPDFRender(loc string, data []byte, reason string, needText bool) {
	for i := range x.images {
		// (Another file of an archive may have the same name.)
		if im := &x.images[i]; im.Kind == KindPDF && im.Location == loc && (im.Data == nil || &im.Data[0] == &data[0]) {
			x.images[i].NeedText = x.images[i].NeedText || needText
			return
		}
	}
	x.keepImage(Image{Location: loc, Data: data, Kind: KindPDF, Reason: reason, NeedText: needText})
}

// pdf extracts the text layer. When the built-in parser cannot open the file
// (owner/user password, unusual structure), the whole PDF is handed to the
// OCR stage for poppler (pdftotext + page rendering); it returns false then.
//
// The parser follows references without guarding against cycles (a /Prev
// chain of cross-reference sections, an object stream that /Extends
// itself, a page tree whose /Kids or /Parent point back), so it reads the
// file through a pdfGuard that stops it at the scan deadline and after a
// bounded amount of reading, and the page tree is walked here with a
// visited set (see pdfText).
func (x *extractor) pdf(loc string, data []byte) bool {
	fallback := func(reason string) bool {
		x.addPDFRender(loc, data, reason, true)
		return false
	}
	g := newPDFGuard(x.ctx, data)
	r, err := pdf.NewReader(g, int64(len(data)))
	if g.tripped {
		x.pdfGuardTripped(loc)
		return true
	}
	if err != nil {
		if err == pdf.ErrInvalidPassword || bytes.Contains(data, []byte("/Encrypt")) {
			return fallback("암호가 설정된 PDF")
		}
		return fallback("PDF 해석 실패")
	}
	w := x.newPDFText(loc)
	defer w.close()
	switch err := x.pdfText(loc, r, w); {
	case err == errPDFStop:
		return true // the budget, ctx or a structure limit stopped it (recorded)
	case err != nil:
		return fallback("PDF 텍스트 추출 실패")
	}
	return true
}

// pdfGuard is the io.ReaderAt the PDF parser reads through. Every object
// lookup reads the file again, so a parser loop on cyclic input shows up
// as reading without end: past the read allowance or the scan deadline the
// guard panics (pdfGuardStop), which unwinds the parser.
type pdfGuard struct {
	ctx     context.Context
	r       *bytes.Reader
	left    int64
	tripped bool
}

// pdfReadFactor and pdfReadFloor size a pdfGuard's allowance: far more
// than reading every object of the file many times over. Each read is
// charged at least pdfReadMin bytes (the parser's buffer size), so a loop
// over a tiny section of the file runs out as surely as one over a large
// one.
const (
	pdfReadFactor = 64
	pdfReadFloor  = 512 << 20
	pdfReadMin    = 4 << 10
)

func newPDFGuard(ctx context.Context, data []byte) *pdfGuard {
	return &pdfGuard{ctx: ctx, r: bytes.NewReader(data), left: max(pdfReadFactor*int64(len(data)), pdfReadFloor)}
}

func (g *pdfGuard) ReadAt(p []byte, off int64) (int, error) {
	if g.tripped || g.left <= 0 || g.ctx.Err() != nil {
		g.tripped = true
		panic(pdfGuardStop{})
	}
	g.left -= int64(max(len(p), pdfReadMin))
	return g.r.ReadAt(p, off)
}

// pdfGuardStop is the guard's panic value. It is a runtime.Error so the
// parser's own recovery from malformed operands re-panics it instead of
// carrying on.
type pdfGuardStop struct{}

func (pdfGuardStop) Error() string { return "pdf: read allowance exhausted" }
func (pdfGuardStop) RuntimeError() {}

// pdfGuardTripped records why the guard stopped the parser.
func (x *extractor) pdfGuardTripped(loc string) {
	if x.cancelled(loc) {
		return
	}
	x.limit(loc, "PDF 구조 반복 해석 한도 초과 (순환 참조 의심, 일부 미검사)")
}

// errPDFStop aborts PDF text extraction when the budget, ctx or a
// structure limit ran out (already recorded).
var errPDFStop = errors.New("pdf: stopped")

// Bounds on the PDF structures walked by pdfText.
const (
	maxPDFTreeDepth = 64      // page tree levels, /Parent steps
	maxPDFNodes     = 1 << 17 // page tree nodes
	maxPDFFormDepth = 12      // Form XObjects drawn inside each other
	maxPDFSteps     = 1 << 32 // see pdfFont.cost
)

// pdfRef identifies a PDF object: the reference a value was read through,
// or for a direct value the object that holds it.
type pdfRef struct {
	id  uint32
	gen uint16
}

// pdfRefOf reads the reference the parser keeps (unexported) in a Value.
// Values read through a reference carry it; direct values carry the
// enclosing object's.
func pdfRefOf(v pdf.Value) pdfRef {
	f := reflect.ValueOf(v).FieldByName("ptr")
	if !f.IsValid() || f.Kind() != reflect.Struct || f.NumField() < 2 ||
		!f.Field(0).CanUint() || !f.Field(1).CanUint() {
		return pdfRef{}
	}
	return pdfRef{uint32(f.Field(0).Uint()), uint16(f.Field(1).Uint())}
}

// pdfFontKey identifies a font: by its reference, or (a direct font
// dictionary) by the object holding it and its resource name.
type pdfFontKey struct {
	ref  pdfRef
	name string
}

// pdfWalk is the state of one PDF's text extraction.
type pdfWalk struct {
	x       *extractor
	loc     string
	w       *pdfText
	fonts   map[pdfFontKey]*pdfFont // parsed once per font object, whatever it is called
	forms   map[[2]pdfRef]bool      // Form XObjects (with their resources) already read
	steps   int                     // left for the parser's decoding of character maps
	nodes   int
	cycle   bool // a /Kids or /Parent reference pointed back
	tooDeep bool // a nesting limit was reported
}

func (pw *pdfWalk) stop() { panic(errPDFStop) }

// limit reports a structure limit once and stops when stop is set.
func (pw *pdfWalk) limit(why string, stop bool) {
	if !pw.tooDeep {
		pw.tooDeep = true
		pw.x.limit(pw.loc, why)
	}
	if stop {
		pw.stop()
	}
}

// pdfText streams the text of every page to w. The page tree is walked
// here (not with the parser's Page/NumPage, which loop on cyclic /Kids)
// with a set of visited objects and depth and node limits; inherited
// resources follow /Parent with a visited set. Fonts are cached by object,
// so pages that use one resource name for different fonts decode each
// with its own. Form XObjects drawn with Do are read too (once per form
// and resources, within a nesting limit). Inflated content streams and
// font ToUnicode maps are measured against the inflate budget before they
// are interpreted, the text is charged as it is produced, and ctx is
// checked throughout: one small PDF cannot expand into gigabytes of text.
func (x *extractor) pdfText(loc string, r *pdf.Reader, w *pdfText) (err error) {
	defer func() {
		if p := recover(); p != nil {
			switch e := p.(type) {
			case pdfGuardStop:
				x.pdfGuardTripped(loc)
				err = errPDFStop
			case error:
				if e == errPDFStop {
					err = errPDFStop
					return
				}
				err = fmt.Errorf("pdf: %v", p)
			default:
				err = fmt.Errorf("pdf: %v", p)
			}
		}
	}()
	pw := &pdfWalk{x: x, loc: loc, w: w, steps: maxPDFSteps, fonts: map[pdfFontKey]*pdfFont{}, forms: map[[2]pdfRef]bool{}}
	root := r.Trailer().Key("Root").Key("Pages")
	pw.pages(root, 0, map[pdfRef]bool{pdfRefOf(root): true})
	if pw.cycle {
		x.problem(loc, "PDF 페이지 트리 순환 참조 (반복 부분 무시)")
	}
	return nil
}

// pages walks the page tree below node in document order.
func (pw *pdfWalk) pages(node pdf.Value, depth int, visited map[pdfRef]bool) {
	if pw.x.cancelled(pw.loc) {
		pw.stop()
	}
	if pw.nodes++; pw.nodes > maxPDFNodes {
		pw.limit("PDF 페이지 수 한도 초과 (일부 미검사)", true)
	}
	if node.Kind() != pdf.Dict {
		return
	}
	kids := node.Key("Kids")
	if typ := node.Key("Type").Name(); typ == "Page" || (typ != "Pages" && kids.Kind() != pdf.Array) {
		pw.page(node)
		return
	}
	self := pdfRefOf(node)
	for i := 0; i < kids.Len(); i++ {
		kid := kids.Index(i)
		if kid.Kind() != pdf.Dict {
			continue
		}
		// A kid read through a reference is visited once (a reference
		// back up the tree is a cycle). A direct kid carries its parent's
		// reference and cannot form a cycle on its own; the depth and
		// node limits bound it (and a kid that refers to its own node).
		if ref := pdfRefOf(kid); ref != self {
			if visited[ref] {
				pw.cycle = true
				continue
			}
			visited[ref] = true
		}
		if depth+1 > maxPDFTreeDepth {
			pw.limit("PDF 페이지 트리 중첩 한도 초과 (일부 미검사)", false)
			continue
		}
		pw.pages(kid, depth+1, visited)
	}
}

// inherited looks key up on the page and its ancestors (/Parent), visiting
// each object once.
func (pw *pdfWalk) inherited(page pdf.Value, key string) pdf.Value {
	seen := map[pdfRef]bool{}
	v := page
	for i := 0; i < maxPDFTreeDepth && v.Kind() == pdf.Dict; i++ {
		if r := v.Key(key); !r.IsNull() {
			return r
		}
		ref := pdfRefOf(v)
		if seen[ref] {
			pw.cycle = true
			return pdf.Value{}
		}
		seen[ref] = true
		v = v.Key("Parent")
	}
	if v.Kind() == pdf.Dict {
		pw.cycle = true // longer than any real tree
	}
	return pdf.Value{}
}

func (pw *pdfWalk) page(p pdf.Value) {
	pw.content(p.Key("Contents"), pw.inherited(p, "Resources"), 0)
}

// fontsOf returns the fonts of a resource dictionary by resource name.
func (pw *pdfWalk) fontsOf(res pdf.Value) map[string]*pdfFont {
	fd := res.Key("Font")
	out := map[string]*pdfFont{}
	holder := pdfRefOf(fd)
	for _, name := range fd.Keys() {
		fv := fd.Key(name)
		if fv.Kind() != pdf.Dict {
			continue
		}
		key := pdfFontKey{ref: pdfRefOf(fv)}
		if key.ref == holder {
			key.name = name // a direct font dictionary
		}
		f, ok := pw.fonts[key]
		if !ok {
			if !pw.x.pdfMeasure(pw.loc, fv.Key("ToUnicode")) {
				pw.stop()
			}
			f = &pdfFont{f: &pdf.Font{V: fv}}
			pw.fonts[key] = f
		}
		out[name] = f
	}
	return out
}

// content interprets a content stream (or array of streams) with the given
// resources, writing the text shown with the separators its positions imply
// (see pdfText and pdfPlace).
func (pw *pdfWalk) content(strm, res pdf.Value, depth int) {
	if strm.Kind() != pdf.Stream && strm.Kind() != pdf.Array {
		return
	}
	x, loc := pw.x, pw.loc
	fonts := pw.fontsOf(res)
	if !x.pdfMeasure(loc, strm) {
		pw.stop()
	}
	at := newPDFPlace()
	at.spaced = pw.w.spaced
	brk := func() {
		at.shown = false
		if !pw.w.breakText() {
			pw.stop()
		}
	}
	brk()
	defer func() { pw.w.breakText() }()
	show := func(raw string) {
		t := raw
		if at.font != nil {
			if pw.steps -= at.font.cost * len(raw); pw.steps < 0 {
				pw.limit("PDF 글꼴 문자표 해석 한도 초과 (일부 미검사)", true)
			}
			t = at.font.decode(raw, func(n int) bool { return int64(n) <= x.budget && !x.cancelled(loc) })
		}
		if !utf8.ValidString(t) {
			t = strings.ToValidUTF8(t, "\uFFFD")
		}
		t = pdfHyphens(stripCellSep(t))
		runes := utf8.RuneCountInString(t)
		if runes > 0 {
			j := at.joint(runes)
			if at.spaced && !pw.w.spaced {
				pw.w.setSpaced()
			}
			if !pw.w.show(t, j) {
				pw.stop()
			}
		}
		at.advance(raw, t, runes)
	}
	ops := 0
	pdf.Interpret(strm, func(stk *pdf.Stack, op string) {
		if ops++; ops%4096 == 0 && x.cancelled(loc) {
			pw.stop()
		}
		n := stk.Len()
		args := make([]pdf.Value, n)
		for i := n - 1; i >= 0; i-- {
			args[i] = stk.Pop()
		}
		switch op {
		case "Tf":
			if len(args) != 2 {
				panic("bad Tf")
			}
			at.font, at.size = nil, args[1].Float64()
			if f, ok := fonts[args[0].Name()]; ok {
				f.load()
				if f.uni != nil && f.uni.over {
					pw.limit("PDF 글꼴 문자표 크기 한도 초과 (일부 미검사)", false)
				}
				at.font = f
			}
		case "\"":
			if len(args) != 3 {
				panic("bad \" operator")
			}
			at.wordSp, at.charSp = args[0].Float64(), args[1].Float64()
			at.nextLine()
			show(args[2].RawString())
		case "'", "Tj":
			if len(args) != 1 {
				panic("bad " + op + " operator")
			}
			if op == "'" {
				at.nextLine()
			}
			show(args[0].RawString())
		case "TJ":
			if len(args) != 1 {
				panic("bad TJ operator")
			}
			v := args[0]
			for i := 0; i < v.Len(); i++ {
				switch e := v.Index(i); e.Kind() {
				case pdf.String:
					show(e.RawString())
				case pdf.Integer, pdf.Real:
					at.kern(e.Float64())
				}
			}
		case "Do":
			if len(args) == 1 {
				brk()
				pw.form(res, args[0].Name(), depth)
				at.spaced = pw.w.spaced
			}
		default:
			at.op(op, args)
		}
	})
}

// form reads the text of the Form XObject drawn by "/name Do": once per
// form and resources (which also ends a form that draws itself), within
// maxPDFFormDepth.
func (pw *pdfWalk) form(res pdf.Value, name string, depth int) {
	xo := res.Key("XObject").Key(name)
	if xo.Kind() != pdf.Stream || xo.Key("Subtype").Name() != "Form" {
		return
	}
	if depth+1 > maxPDFFormDepth {
		pw.limit("PDF 양식 개체 중첩 한도 초과 (일부 미검사)", false)
		return
	}
	fres := xo.Key("Resources")
	if fres.Kind() != pdf.Dict {
		fres = res
	}
	key := [2]pdfRef{pdfRefOf(xo), pdfRefOf(fres)}
	if pw.forms[key] {
		return
	}
	pw.forms[key] = true
	pw.content(xo, fres, depth+1)
}

// pdfMeasure charges the decompressed size of a content stream (or array
// of streams) to the budget without keeping it; false when it ran out.
func (x *extractor) pdfMeasure(loc string, v pdf.Value) bool {
	if v.Kind() == pdf.Array {
		// One level only: the elements of a content array are streams
		// (an array that contains itself would recurse without end).
		for i := 0; i < v.Len(); i++ {
			if e := v.Index(i); e.Kind() == pdf.Stream && !x.pdfMeasure(loc, e) {
				return false
			}
		}
		return true
	}
	if v.Kind() != pdf.Stream {
		return true
	}
	if x.exhausted(loc) {
		return false
	}
	rc := v.Reader()
	defer rc.Close()
	n, _ := io.Copy(io.Discard, io.LimitReader(ctxReader{x.ctx, rc}, x.budget+1))
	return !x.cancelled(loc) && x.charge(loc, n)
}
