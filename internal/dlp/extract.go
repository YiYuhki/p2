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
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ledongthuc/pdf"
	"github.com/richardlehane/mscfb"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/transform"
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
	MaxTextPerFile    int // extracted text is scanned in chunks of this size
}

// DefaultMaxMessageInflate is the default Limits.MaxMessageInflate.
const DefaultMaxMessageInflate = 512 << 20

func DefaultLimits() Limits {
	return Limits{MaxDepth: 5, MaxEntries: 10000, MaxInflate: 200 << 20,
		MaxMessageInflate: DefaultMaxMessageInflate, MaxTextPerFile: 10 << 20}
}

// bombRatio is the decompressed-to-compressed ratio past which running out
// of the inflate budget is treated as a decompression bomb (escalated)
// rather than as an ordinary size limit (uninspectable).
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
	size    int   // bytes of the top-level attachment
	over    bool  // the budget ran out (reported once)
	stopped bool  // ctx ended the extraction
	images  []Image
	// problems are parts left unread for ordinary reasons (formats, size
	// and shape limits); truncated is set on top of that for signs of
	// evasion (a bomb-like inflate ratio, cancellation).
	problems  []string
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
	// Truncated is set when part of the attachment was left unread in a
	// way that suggests evasion: the inflate budget ran out at a bomb-like
	// ratio, or the context ended the extraction. Problems says where; the
	// caller escalates. Ordinary limits (entry count, nesting, a budget
	// exhausted by ordinary content) are only Problems.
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
	ex := extract(context.Background(), location, filename, data, lim, lim.MaxInflate, builtinOverlap, sink)
	ex.Texts = texts
	return ex
}

// extract walks an attachment within budget inflated bytes, handing its text
// to sink as it is produced, and stops when ctx ends.
func extract(ctx context.Context, location, filename string, data []byte, lim Limits, budget int64,
	overlap int, sink textSink) Extracted {
	x := &extractor{ctx: ctx, lim: lim, sink: sink, overlap: max(overlap, minChunkOverlap),
		budget: budget, start: budget, size: len(data)}
	x.file(location, filename, data, 0)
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

func (x *extractor) addImage(loc string, b []byte) {
	if len(x.images) < 200 { // hard cap; the scanner applies MaxImages
		x.images = append(x.images, Image{Location: loc, Data: b})
	}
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

func (x *extractor) problem(loc, why string) {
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

// overBudget records that the budget ran out at loc (want more bytes were
// asked for on top of what was used). At a bomb-like ratio to the size of
// the attachment it escalates; otherwise it is an ordinary size limit.
func (x *extractor) overBudget(loc string, want int64) {
	if x.over {
		return
	}
	x.over = true
	used := x.start - x.budget + want
	if used >= bombRatio*int64(max(x.size, 1)) {
		x.limit(loc, "압축 해제 한도 초과 (압축폭탄 의심)")
		return
	}
	x.problem(loc, "압축 해제 한도 초과 (일부 미검사)")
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
	x.encrypted = append(x.encrypted, loc+": "+why)
}

func (x *extractor) file(loc, name string, data []byte, depth int) {
	defer func() {
		if r := recover(); r != nil { // third-party parsers on hostile input
			x.problem(loc, fmt.Sprintf("분석 중 오류 (%v)", r))
		}
	}()
	ext := strings.ToLower(path.Ext(name))
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")) || bytes.HasPrefix(data, []byte("PK\x05\x06")):
		x.zip(loc, data, depth)
	case bytes.HasPrefix(data, []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}):
		x.ole(loc, data)
	case bytes.HasPrefix(data, []byte("%PDF")):
		x.pdf(loc, data)
		x.pdfImages(loc, data)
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
			x.add(loc, decodeText(data))
		}
	case isHEIF(data):
		x.images = append(x.images, Image{Location: loc, Data: data, Kind: KindHEIF,
			Reason: "HEIC/AVIF 이미지 (변환 도구 없음, 검사 불가)"})
	case isTextLike(ext, data):
		x.add(loc, decodeText(data))
	case ext == ".eml" || bytes.HasPrefix(data, []byte("From:")) || bytes.HasPrefix(data, []byte("Received:")):
		x.add(loc, decodeText(data))
	default:
		// Executables, media, unknown binaries: no text to inspect.
		if depth == 0 {
			x.unknown = true
		}
	}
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

// decodeText handles UTF-8 (with BOM), UTF-16 (BOM) and EUC-KR/CP949.
func decodeText(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return string(b[3:])
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return utf16le(b[2:])
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		u := make([]uint16, len(b[2:])/2)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(b[2+2*i:])
		}
		return string(utf16.Decode(u))
	}
	if utf8.Valid(b) {
		return string(b)
	}
	if s, _, err := transform.Bytes(korean.EUCKR.NewDecoder(), b); err == nil {
		return string(s)
	}
	return strings.ToValidUTF8(string(b), " ")
}

func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// ---- ZIP: plain archives and OOXML / HWPX / ODF documents ----

// readZip reads one zip entry within the budget. stop is set when the
// budget or ctx ended the walk; b is nil (and the problem recorded) when
// only this entry could not be read.
func (x *extractor) readZip(loc string, f *zip.File) (b []byte, stop bool) {
	if x.exhausted(loc) {
		return nil, true
	}
	rc, err := f.Open()
	if err != nil {
		x.problem(loc, "압축 해제 실패")
		return nil, false
	}
	defer rc.Close()
	b, ok, err := x.read(loc, rc)
	if !ok {
		return nil, true
	}
	if err != nil {
		x.problem(loc, "압축 해제 실패")
		return nil, false
	}
	return b, false
}

func (x *extractor) zip(loc string, data []byte, depth int) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		x.problem(loc, "손상된 압축파일")
		return
	}
	// Office packages count as a nesting level too: their media folders
	// may hold further packages.
	if depth >= x.lim.MaxDepth {
		x.problem(loc, "압축·문서 중첩 한도 초과 (검사 생략)")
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
			x.problem(loc, "압축파일 내 파일 수 한도 초과 (일부 미검사)")
			return
		}
		sub := loc + " > " + f.Name
		if f.Flags&0x1 != 0 {
			x.locked(sub, "암호가 설정된 압축파일")
			continue
		}
		b, stop := x.readZip(sub, f)
		if stop {
			return
		}
		if b != nil {
			x.file(sub, f.Name, b, depth+1)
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
// ODF documents. The text of each part is streamed to the scanner as it is
// read. The entry limit counts the entries actually read (XML parts and
// media alike), so a large deck with many slides, notes and pictures is
// read whole; the inflate budget bounds the bytes.
func (x *extractor) officeZip(loc string, zr *zip.Reader, depth int) {
	w := x.newText(loc, false)
	defer w.close()
	examined := 0
	for _, f := range zr.File {
		if x.cancelled(loc) {
			return
		}
		n := strings.ToLower(f.Name)
		media := isMediaPath(n) && !f.FileInfo().IsDir()
		if !media && (!strings.HasSuffix(n, ".xml") || strings.Contains(n, "_rels/") ||
			strings.Contains(n, "theme") || strings.Contains(n, "styles") ||
			strings.HasPrefix(n, "[content_types]") || strings.Contains(n, "settings") ||
			strings.Contains(n, "fonttable") || strings.Contains(n, "manifest")) {
			continue
		}
		if examined++; examined > x.lim.MaxEntries {
			x.problem(loc, "문서 내 파일 수 한도 초과 (일부 미검사)")
			return
		}
		sub := loc + " > " + f.Name
		b, stop := x.readZip(sub, f)
		if stop {
			return
		}
		if b == nil {
			continue
		}
		if media {
			// Pictures go to OCR; anything else in a media folder (a text
			// file, an archive) is classified like any other file.
			x.file(sub, f.Name, b, depth+1)
			continue
		}
		var sb strings.Builder
		xmlText(&sb, b)
		sb.WriteByte('\n')
		w.write(sb.String())
	}
}

// isMediaPath matches picture folders of OOXML, HWPX and ODF packages.
func isMediaPath(n string) bool {
	return strings.Contains(n, "/media/") || strings.HasPrefix(n, "bindata/") ||
		strings.HasPrefix(n, "pictures/")
}

// Element local names that end a line / cell in OOXML, HWPX and ODF.
var xmlBreak = map[string]string{
	"p": "\n", "si": "\n", "row": "\n", "tr": "\n", "br": "\n", "h": "\n",
	"c": "\t", "tc": "\t", "tab": "\t", "table-cell": "\t",
}

func xmlText(sb *strings.Builder, b []byte) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	for {
		tok, err := d.Token()
		if err != nil {
			return
		}
		switch t := tok.(type) {
		case xml.CharData:
			sb.Write(t)
		case xml.EndElement:
			if s, ok := xmlBreak[t.Name.Local]; ok {
				sb.WriteString(s)
			}
		case xml.StartElement:
			if t.Name.Local == "br" || t.Name.Local == "tab" {
				sb.WriteString(" ")
			}
		}
	}
}

// ---- OLE compound files: HWP 5, legacy Office, encrypted OOXML ----

func (x *extractor) ole(loc string, data []byte) {
	doc, err := mscfb.New(bytes.NewReader(data))
	if err != nil {
		x.problem(loc, "손상된 문서")
		return
	}
	streams := map[string][]byte{}
	var order []string
	for f, err := doc.Next(); err == nil; f, err = doc.Next() {
		if f.Size <= 0 {
			continue
		}
		if f.Size > 100<<20 {
			x.problem(loc, "문서 스트림이 너무 큼 (일부 미검사)")
			continue
		}
		// Charged to the budget: a sector chain can repeat sectors, so the
		// streams are not bounded by the file size.
		b, ok, err := x.read(loc, io.LimitReader(f, f.Size))
		if !ok {
			return
		}
		if err != nil {
			continue
		}
		key := strings.Join(append(append([]string{}, f.Path...), f.Name), "/")
		streams[key] = b
		order = append(order, key)
	}
	if _, ok := streams["EncryptedPackage"]; ok {
		x.locked(loc, "암호가 설정된 문서")
		return
	}
	if fh, ok := streams["FileHeader"]; ok && bytes.HasPrefix(fh, []byte("HWP Document File")) {
		x.hwp(loc, fh, streams, order)
		return
	}
	// Legacy .doc/.xls/.ppt: pull UTF-16 and ASCII runs out of every stream.
	w := x.newText(loc, false)
	defer w.close()
	for _, k := range order {
		if x.cancelled(loc) {
			return
		}
		w.write(printableRuns(streams[k]) + "\n")
	}
}

// hwp decodes HWP 5.x body text (BodyText/SectionN, raw-deflate records).
func (x *extractor) hwp(loc string, fh []byte, streams map[string][]byte, order []string) {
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
		b := streams[k]
		if compressed {
			r := flate.NewReader(bytes.NewReader(b))
			d, ok, err := x.read(loc, r)
			r.Close()
			if !ok {
				break
			}
			if err != nil && len(d) == 0 {
				x.problem(loc, "HWP 본문 해제 실패")
				continue
			}
			b = d
		}
		var sb strings.Builder
		hwpRecords(&sb, b)
		w.write(sb.String())
	}
	w.close()

	// Embedded pictures (BinData/BINxxxx.png|jpg|bmp...), deflated when the
	// document is compressed.
	for _, k := range order {
		if !strings.HasPrefix(k, "BinData/") {
			continue
		}
		b := streams[k]
		if compressed {
			r := flate.NewReader(bytes.NewReader(b))
			d, ok, err := x.read(loc, r)
			r.Close()
			if !ok {
				break
			}
			if err == nil || len(d) > 0 {
				b = d
			}
		}
		if isImage(b) {
			x.addImage(loc+" > "+k, b)
		} else if isTextLike("", b) {
			x.add(loc+" > "+k, decodeText(b))
		}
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
			sb.WriteByte(' ')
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
			sb.WriteByte(' ')
		}
		start = -1
	}
	return sb.String()
}

// ---- PDF ----

// addPDFRender queues the whole PDF for poppler (once per location).
func (x *extractor) addPDFRender(loc string, data []byte, reason string, needText bool) {
	for i := range x.images {
		if x.images[i].Kind == KindPDF && x.images[i].Location == loc {
			x.images[i].NeedText = x.images[i].NeedText || needText
			return
		}
	}
	x.images = append(x.images, Image{Location: loc, Data: data, Kind: KindPDF, Reason: reason, NeedText: needText})
}

// pdf extracts the text layer. When the built-in parser cannot open the file
// (owner/user password, unusual structure), the whole PDF is handed to the
// OCR stage for poppler (pdftotext + page rendering); it returns false then.
func (x *extractor) pdf(loc string, data []byte) bool {
	fallback := func(reason string) bool {
		x.addPDFRender(loc, data, reason, true)
		return false
	}
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		if err == pdf.ErrInvalidPassword || bytes.Contains(data, []byte("/Encrypt")) {
			return fallback("암호가 설정된 PDF")
		}
		return fallback("PDF 해석 실패")
	}
	w := x.newText(loc, true)
	defer w.close()
	switch err := x.pdfText(loc, r, w); {
	case err == errPDFStop:
		return true // the budget or ctx stopped it (recorded)
	case err != nil:
		return fallback("PDF 텍스트 추출 실패")
	}
	return true
}

// errPDFStop aborts PDF text extraction when the budget or ctx ran out.
var errPDFStop = errors.New("pdf: stopped")

// pdfText streams the text of every page to w. It follows the parser's own
// Page.GetPlainText, but the inflated content streams (and font ToUnicode
// maps) are measured against the inflate budget before they are
// interpreted, the text is charged as it is produced, and ctx is checked
// while interpreting: one small PDF cannot expand into gigabytes of text.
func (x *extractor) pdfText(loc string, r *pdf.Reader, w *textWriter) (err error) {
	defer func() {
		if p := recover(); p != nil {
			if e, ok := p.(error); ok && e == errPDFStop {
				err = errPDFStop
				return
			}
			err = fmt.Errorf("pdf: %v", p)
		}
	}()
	stop := func() {
		panic(errPDFStop)
	}
	fonts := map[string]*pdf.Font{}
	for i := 1; i <= r.NumPage(); i++ {
		if x.cancelled(loc) {
			stop()
		}
		p := r.Page(i)
		if p.V.IsNull() {
			break // past the last page (Count may lie)
		}
		strm := p.V.Key("Contents")
		if strm.Kind() == pdf.Null {
			continue
		}
		for _, name := range p.Fonts() {
			if _, ok := fonts[name]; !ok {
				f := p.Font(name)
				if !x.pdfMeasure(loc, f.V.Key("ToUnicode")) {
					stop()
				}
				fonts[name] = &f
			}
		}
		if !x.pdfMeasure(loc, strm) {
			stop()
		}
		var enc pdf.TextEncoding = pdfNop{}
		show := func(s string) {
			if !w.write(s) {
				stop()
			}
		}
		showEnc := func(raw string) {
			t := enc.Decode(raw)
			if !utf8.ValidString(t) {
				t = strings.ToValidUTF8(t, "\uFFFD")
			}
			show(t)
		}
		ops := 0
		pdf.Interpret(strm, func(stk *pdf.Stack, op string) {
			if ops++; ops%4096 == 0 && x.cancelled(loc) {
				stop()
			}
			n := stk.Len()
			args := make([]pdf.Value, n)
			for i := n - 1; i >= 0; i-- {
				args[i] = stk.Pop()
			}
			switch op {
			case "BT":
				show("\n")
			case "T*":
				show("\n")
			case "Tf":
				if len(args) != 2 {
					panic("bad Tf")
				}
				if f, ok := fonts[args[0].Name()]; ok {
					enc = f.Encoder()
				} else {
					enc = pdfNop{}
				}
			case "\"":
				if len(args) != 3 {
					panic("bad \" operator")
				}
				showEnc(args[2].RawString())
			case "'", "Tj":
				if len(args) != 1 {
					panic("bad " + op + " operator")
				}
				showEnc(args[0].RawString())
			case "TJ":
				if len(args) != 1 {
					panic("bad TJ operator")
				}
				v := args[0]
				for i := 0; i < v.Len(); i++ {
					if e := v.Index(i); e.Kind() == pdf.String {
						showEnc(e.RawString())
					}
				}
			}
		})
	}
	return nil
}

// pdfMeasure charges the decompressed size of a content stream (or array
// of streams) to the budget without keeping it; false when it ran out.
func (x *extractor) pdfMeasure(loc string, v pdf.Value) bool {
	if v.Kind() == pdf.Array {
		for i := 0; i < v.Len(); i++ {
			if !x.pdfMeasure(loc, v.Index(i)) {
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

// pdfNop passes raw string bytes through (fonts without an encoding).
type pdfNop struct{}

func (pdfNop) Decode(raw string) string { return raw }
