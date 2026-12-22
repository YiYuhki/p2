package mimeproc

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"net/url"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/transform"
)

// DecodeBody removes the Content-Transfer-Encoding of a leaf.
//
// Decoding is deliberately lenient (like most mail clients): a gateway that
// is stricter than the client can be bypassed with malformed encodings.
func (p *Part) DecodeBody() []byte {
	switch transferEncoding(p) {
	case "base64":
		return decodeBase64Lenient(p.Body)
	case "quoted-printable":
		return decodeQPLenient(p.Body)
	case "x-uuencode", "x-uue", "uuencode", "x-uu":
		// The first non-empty uuencoded file (its name is in Filename;
		// the other files are quarantined as UUTransferExtraFiles); a body
		// with no "begin" line is left as it is.
		if f, ok := firstUU(p.Body); ok {
			return f.Data
		}
		return p.Body
	default:
		return p.Body
	}
}

// transferEncoding is the mechanism of p's Content-Transfer-Encoding as
// clients read it: the first token, lower-cased, cut at ';', ',', '(' or
// white space ("base64; x", "base64 (c)" and "base64," are base64).
func transferEncoding(p *Part) string {
	v := strings.TrimSpace(p.Header.Get("Content-Transfer-Encoding"))
	if i := strings.IndexAny(v, ";,( \t\r\n"); i >= 0 {
		v = v[:i]
	}
	return strings.ToLower(v)
}

// decodeQPLenient decodes quoted-printable as Thunderbird does, never
// stopping at an error (mime/quotedprintable's Reader stops at the first
// one, e.g. a raw form feed or ESC, which would cut the rest of the text
// off). On valid input it is mime/quotedprintable's Reader: per line (up
// to an LF), unencoded trailing spaces, tabs and CRs are removed; a line
// that then ends in "=" ends in a soft line break, any other line keeps
// its CRLF or LF; "=" and two hex digits (either case) is that byte.
// Beyond that, "=" followed by optional spaces or tabs and a bare CR is a
// soft line break too, and every other byte, an invalid "=" sequence
// included, is passed through as it is.
func decodeQPLenient(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for len(in) > 0 {
		line, rest, hasLF := bytes.Cut(in, []byte{'\n'})
		in = rest
		hasCR := hasLF && len(line) > 0 && line[len(line)-1] == '\r'
		line = bytes.TrimRight(line, " \t\r")
		soft := len(line) > 0 && line[len(line)-1] == '='
		if soft {
			line = line[:len(line)-1]
		}
		for i := 0; i < len(line); i++ {
			c := line[i]
			if c != '=' {
				out = append(out, c)
				continue
			}
			if i+2 < len(line) && isHex(line[i+1]) && isHex(line[i+2]) {
				out = append(out, unhex(line[i+1])<<4|unhex(line[i+2]))
				i += 2
				continue
			}
			j := i + 1
			for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			if j < len(line) && line[j] == '\r' { // "=" before a bare CR: a soft break
				i = j
				continue
			}
			out = append(out, c) // invalid: literal "="
		}
		switch {
		case soft || !hasLF:
		case hasCR:
			out = append(out, '\r', '\n')
		default:
			out = append(out, '\n')
		}
	}
	return out
}

func decodeBase64Lenient(in []byte) []byte {
	clean := make([]byte, 0, len(in))
	for _, c := range in {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
			clean = append(clean, c)
		case c == '=':
			// padding: ignore, decoded with RawStdEncoding below
		}
	}
	if len(clean)%4 == 1 {
		clean = clean[:len(clean)-1]
	}
	out := make([]byte, base64.RawStdEncoding.DecodedLen(len(clean)))
	n, _ := base64.RawStdEncoding.Decode(out, clean)
	return out[:n]
}

// ToUTF8 converts text in the named charset to UTF-8.
//
// A declared charset whose reading would hide the text is refused like an
// unknown one (an error: callers then read the bytes charset-independently,
// see CharsetFree): WHATWG "replacement" labels (ISO-2022-KR/CN,
// HZ-GB-2312, which decode any data to one U+FFFD; viewers such as
// spreadsheets show the bytes as ASCII), UTF-16 declared on valid UTF-8
// (ASCII) data with no BOM and no NULs, and a decode that is mostly U+FFFD.
// A UTF-8/UTF-16 BOM wins over a declared charset (bodies and files, as
// viewers sniff them; header values are decoded without BOM precedence,
// see headerToUTF8).
func ToUTF8(charset string, b []byte) ([]byte, error) {
	return toUTF8(charset, b, true)
}

func toUTF8(charset string, b []byte, bomWins bool) ([]byte, error) {
	cs := strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(charset), `"`)))
	switch cs {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		return b, nil
	}
	if bomWins && (hasUTF16BOM(b) || bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF})) {
		return []byte(CharsetFree(b)), nil // a BOM wins
	}
	enc, err := lookupCharset(cs)
	if err != nil || enc == encoding.Replacement {
		return nil, fmt.Errorf("unsupported charset %q", charset)
	}
	if n, _ := htmlindex.Name(enc); (n == "utf-16le" || n == "utf-16be") && !hasUTF16BOM(b) &&
		utf8.Valid(b) && bytes.IndexByte(b, 0) < 0 {
		return nil, fmt.Errorf("charset %q does not fit UTF-8 data", charset)
	}
	out, _, err := transform.Bytes(enc.NewDecoder(), b)
	if err != nil {
		return nil, err
	}
	if mostlyReplacement(out) {
		return nil, fmt.Errorf("charset %q does not fit the data", charset)
	}
	return out, nil
}

// CharsetReading is b read in its declared charset the way a mail client
// (a WHATWG decoder) reads it, never rejecting the result: invalid
// sequences become U+FFFD however many there are, and a UTF-8/UTF-16 BOM
// wins (WHATWG BOM sniffing). Unlike ToUTF8 nothing about the data makes
// it refuse a known charset, so a reading that is mostly U+FFFD, or UTF-16
// declared on ASCII, is returned too: what such a text shows (a begin line,
// say) is what the recipient's client shows. nil when there is no charset
// reading distinct from the bytes (no charset, UTF-8 and ASCII labels) or
// none at all (unknown labels, WHATWG "replacement" labels). Linear in
// len(b).
func CharsetReading(charset string, b []byte) []byte {
	cs := strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(charset), `"`)))
	switch cs {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		return nil
	}
	enc, err := lookupCharset(cs)
	if err != nil || enc == encoding.Replacement {
		return nil
	}
	if hasUTF16BOM(b) || bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		return []byte(CharsetFree(b))
	}
	out, _, err := transform.Bytes(enc.NewDecoder(), b)
	if err != nil {
		return nil
	}
	return out
}

// charsetAliases maps vendor code-page labels that mail clients send but
// the WHATWG index (htmlindex) does not know to the encoding they name
// there (the Rust port maps the same labels).
var charsetAliases = map[string]string{
	"cp949": "euc-kr", "ms949": "euc-kr", "x-windows-949": "euc-kr", "uhc": "euc-kr",
	"cp932":  "shift_jis",
	"cp936":  "gbk",
	"euc-cn": "gbk",
	"cp950":  "big5",
	"cp874":  "windows-874",
}

// lookupCharset is the encoding of a lower-cased, trimmed charset label:
// htmlindex's, else that of a vendor alias (charsetAliases).
func lookupCharset(cs string) (encoding.Encoding, error) {
	enc, err := htmlindex.Get(cs)
	if err != nil {
		if alias, ok := charsetAliases[cs]; ok {
			return htmlindex.Get(alias)
		}
	}
	return enc, err
}

func hasUTF16BOM(b []byte) bool {
	return bytes.HasPrefix(b, []byte{0xFF, 0xFE}) || bytes.HasPrefix(b, []byte{0xFE, 0xFF})
}

// mostlyReplacement reports whether more than a tenth of the characters of
// b are U+FFFD: a declared charset that does not fit the data.
func mostlyReplacement(b []byte) bool {
	n, bad := 0, 0
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		n++
		if r == utf8.RuneError {
			bad++
		}
	}
	return bad*10 > n
}

// CharsetFree reads text bytes whatever charset was declared for them, as
// many viewers (spreadsheets, editors) do: a UTF-8/UTF-16 BOM, else valid
// UTF-8, else EUC-KR (CP949), else UTF-8 with invalid bytes as spaces.
func CharsetFree(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return string(b[3:])
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return decodeUTF16(b[2:], false)
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		return decodeUTF16(b[2:], true)
	}
	if utf8.Valid(b) {
		return string(b)
	}
	if s, _, err := transform.Bytes(korean.EUCKR.NewDecoder(), b); err == nil {
		return string(s)
	}
	return strings.ToValidUTF8(string(b), " ")
}

func decodeUTF16(b []byte, be bool) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		if be {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
		}
	}
	return string(utf16.Decode(u))
}

// headerToUTF8 decodes a header value (an encoded word, an RFC 2231
// parameter) in its declared charset, as mail clients do: a leading
// FF FE / FE FF / EF BB BF is text in that charset ("ÿþevil.exe" in
// windows-1252), not a BOM. An unknown or unfitting charset reads the
// bytes as charsetFreeNoBOM does.
func headerToUTF8(charset string, b []byte) []byte {
	out, err := toUTF8(charset, b, false)
	if err != nil {
		return []byte(charsetFreeNoBOM(b))
	}
	return out
}

// charsetFreeNoBOM is CharsetFree without BOM sniffing: valid UTF-8, else
// EUC-KR (CP949), else UTF-8 with invalid bytes as spaces.
func charsetFreeNoBOM(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	if s, _, err := transform.Bytes(korean.EUCKR.NewDecoder(), b); err == nil {
		return string(s)
	}
	return strings.ToValidUTF8(string(b), " ")
}

// stripNUL returns b without NUL bytes (b itself when it has none).
func stripNUL(b []byte) []byte {
	if bytes.IndexByte(b, 0) < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c != 0 {
			out = append(out, c)
		}
	}
	return out
}

// plainReadings are the readings of b that ignore BOMs, declared charsets
// and UTF-16 guessing (what a viewer that shows the bytes as they are, or
// drops NULs, displays): the NUL-stripped bytes as UTF-8 with invalid
// sequences as U+FFFD, and, when those bytes are not valid UTF-8, their
// CP949 reading as well. Linear in len(b).
func plainReadings(b []byte) []string {
	s := stripNUL(b)
	if utf8.Valid(s) {
		return []string{string(s)}
	}
	out := []string{strings.ToValidUTF8(string(s), "\uFFFD")}
	if d, _, err := transform.Bytes(korean.EUCKR.NewDecoder(), s); err == nil {
		out = appendReading(out, string(d))
	}
	return out
}

// PlainText joins the plain readings of b (see plainReadings).
func PlainText(b []byte) string {
	return JoinReadings(plainReadings(b))
}

// appendReading adds r to rs unless a reading already holds it.
func appendReading(rs []string, r string) []string {
	for _, o := range rs {
		if strings.Contains(o, r) {
			return rs
		}
	}
	return append(rs, r)
}

// JoinReadings joins readings of the same bytes with AddReading.
func JoinReadings(rs []string) string {
	if len(rs) == 0 {
		return ""
	}
	out := rs[0]
	for _, r := range rs[1:] {
		out = AddReading(out, r)
	}
	return out
}

// DecodeTextReadings returns the distinct readings inspection must scan
// for a text body or file: its declared charset (ToUTF8) when known and
// fitting, the charset-independent reading (CharsetFree) and the plain
// readings (plainReadings), so neither a declared charset nor a BOM can
// hide content a recipient's viewer shows.
func DecodeTextReadings(charset string, b []byte) []string {
	var rs []string
	if out, err := ToUTF8(charset, b); err == nil {
		rs = append(rs, string(out))
	}
	rs = appendReading(rs, CharsetFree(b))
	if bytes.IndexByte(b, 0) < 0 && !hasUTF16BOM(b) && !bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) && utf8.Valid(b) {
		return rs // the plain reading is the CharsetFree one
	}
	for _, r := range plainReadings(b) {
		rs = appendReading(rs, r)
	}
	return rs
}

// DecodeText joins DecodeTextReadings (see AddReading).
func DecodeText(charset string, b []byte) string {
	return JoinReadings(DecodeTextReadings(charset, b))
}

// AddReading appends other (another reading of the same bytes) to text on
// a new line unless text already holds it. Both readings stay in one
// location, where a value is counted once however many readings hold it.
func AddReading(text, other string) string {
	if strings.Contains(text, other) {
		return text
	}
	return text + "\n" + other
}

// wordDecoder decodes encoded words in their declared charsets, with no
// BOM precedence (see headerToUTF8); unknown or unfitting charsets read
// charset-independently (an error would leave the whole header undecoded).
var wordDecoder = &mime.WordDecoder{
	CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		b, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		return bytes.NewReader(headerToUTF8(charset, b)), nil
	},
}

// plainWordDecoder reads every encoded word as its NUL-stripped bytes in
// lossy UTF-8, and plainCP949WordDecoder as their CP949 reading when they
// are not valid UTF-8 (see plainReadings).
var plainWordDecoder, plainCP949WordDecoder = &mime.WordDecoder{
	CharsetReader: func(_ string, input io.Reader) (io.Reader, error) {
		b, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		return strings.NewReader(plainReadings(b)[0]), nil
	},
}, &mime.WordDecoder{
	CharsetReader: func(_ string, input io.Reader) (io.Reader, error) {
		b, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		rs := plainReadings(b)
		return strings.NewReader(rs[len(rs)-1]), nil
	},
}

// inspectWordDecoders are the encoded-word readings besides wordDecoder's
// that inspection and file-type checks consider.
var inspectWordDecoders = []*mime.WordDecoder{charsetFreeWordDecoder, plainWordDecoder, plainCP949WordDecoder}

// charsetFreeWordDecoder reads every encoded word with CharsetFree.
var charsetFreeWordDecoder = &mime.WordDecoder{
	CharsetReader: func(_ string, input io.Reader) (io.Reader, error) {
		b, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		return strings.NewReader(CharsetFree(b)), nil
	},
}

// DecodeHeader decodes RFC 2047 encoded-words and repairs raw 8-bit values.
// Raw non-UTF-8 bytes are assumed to be EUC-KR (CP949), the most common
// legacy charset in Korean mail.
func DecodeHeader(v string) string {
	return decodeHeader(v, wordDecoder)
}

// DecodeHeaderAll is DecodeHeader for inspection: it adds the readings of
// the encoded words that ignore their declared charsets (CharsetFree and
// the plain readings, see plainReadings) when they differ (see AddReading).
func DecodeHeaderAll(v string) string {
	d := DecodeHeader(v)
	if !strings.Contains(v, "=?") {
		return d
	}
	for _, wd := range inspectWordDecoders {
		d = AddReading(d, decodeHeader(v, wd))
	}
	return d
}

func decodeHeader(v string, wd *mime.WordDecoder) string {
	if !utf8.ValidString(v) {
		if dec, _, err := transform.String(korean.EUCKR.NewDecoder(), v); err == nil {
			v = dec
		} else {
			v = strings.ToValidUTF8(v, "�")
		}
	}
	if d, err := wd.DecodeHeader(v); err == nil {
		return d
	}
	return v
}

// Filename returns the sanitised filename of a part, or "" if none: the
// Content-Disposition filename, else the Content-Type name, else (for a
// uuencoded transfer encoding) the name on the "begin" line. A part may
// carry other names as well (see Filenames).
func (p *Part) Filename() string {
	name := ""
	if cd := p.Header.Get("Content-Disposition"); cd != "" {
		_, params, err := mime.ParseMediaType(cd)
		if err != nil {
			params = looseParams(cd)
		}
		name = unescapedParam(cd, "filename", params)
	}
	if name == "" {
		_, params := p.MediaType()
		name = unescapedParam(p.Header.Get("Content-Type"), "name", params)
	}
	if n := cleanFilename(name); n != "" {
		return n
	}
	// RFC 2231 continuations only a lenient reader joins (name*00).
	for _, f := range [...]struct{ field, key string }{{"Content-Disposition", "filename"}, {"Content-Type", "name"}} {
		if cs, b, ok := rfc2231Value(looseParams(p.Header.Get(f.field)), f.key); ok && len(b) <= maxRawFilenameBytes {
			if n := SanitizeFilename(string(headerToUTF8(cs, b))); n != "" {
				return n
			}
		}
	}
	return SanitizeFilename(p.uuTransferName())
}

// unescapedParam is params[key] with its quoted pairs resolved ("evil.e\xe"
// is evil.exe), which mime.ParseMediaType does not do as senders put unescaped
// Windows paths there; a value that looks like one stays as it is.
func unescapedParam(v, key string, params map[string]string) string {
	s := params[key]
	if !strings.Contains(s, `\`) || strings.HasPrefix(s, `\\`) || len(s) > 2 && s[1] == ':' && s[2] == '\\' {
		return s
	}
	if u := looseParams(v)[key]; u != "" {
		return u
	}
	return s
}

// Filenames returns every distinct non-empty sanitised name a client could
// show or save the part under, Filename first: the Content-Disposition
// filename and the Content-Type name, each as a strict parser reads it
// (RFC 2231 decoded) and as a lenient one does (raw filename* / name*
// values, RFC 2231 continuations and charsets, the last of repeated
// parameters), and every reading of their encoded words and RFC 2231
// bytes (the declared charset, CharsetFree and the plain readings, see
// plainReadings), every other reading of the parameters (comments, quoted
// pairs, odd RFC 2231 forms, see nameReadings), plus the "begin" line name of a uuencoded transfer
// encoding. A part with any of them is an attachment, and file-type checks
// must consider all of them: a client may prefer the Content-Type name
// (e.g. when the disposition's filename is empty or sanitises to nothing).
func (p *Part) Filenames() []string {
	var out []string
	add := func(n string) {
		if n == "" {
			return
		}
		for _, o := range out {
			if o == n {
				return
			}
		}
		out = append(out, n)
	}
	addRaw := func(raw string) {
		if raw == "" {
			return
		}
		add(cleanFilename(raw))
		if strings.Contains(raw, "=?") {
			for _, wd := range inspectWordDecoders {
				add(cleanFilenameWith(raw, wd))
			}
		}
	}
	addBytes := func(charset string, b []byte) {
		if len(b) > maxRawFilenameBytes {
			b = append(append([]byte(nil), b[:maxRawFilenameBytes/2]...), b[len(b)-maxRawFilenameBytes/2:]...)
		}
		add(SanitizeFilename(string(headerToUTF8(charset, b))))
		add(SanitizeFilename(CharsetFree(b)))
		for _, r := range plainReadings(b) {
			add(SanitizeFilename(r))
		}
	}
	add(p.Filename())
	for _, f := range [...]struct{ field, key string }{{"Content-Disposition", "filename"}, {"Content-Type", "name"}} {
		for _, v := range p.Header.Values(f.field) {
			if _, params, err := mime.ParseMediaType(v); err == nil {
				addRaw(params[f.key])
			}
			loose := looseParams(v)
			addRaw(loose[f.key])
			if v := loose[f.key+"*"]; v != "" {
				// RFC 2231 charset'lang'value: keep the value part.
				if i := strings.LastIndexByte(v, '\''); i >= 0 {
					v = v[i+1:]
				}
				addRaw(v)
				if u, err := url.PathUnescape(v); err == nil {
					addRaw(u)
				}
			}
			if cs, b, ok := rfc2231Value(loose, f.key); ok {
				addBytes(cs, b)
			}
		}
	}
	for _, k := range []string{"Content-Disposition", "Content-Type"} {
		names, _, _ := nameReadings(p.rawValue(k))
		for _, n := range names {
			addRaw(n)
		}
	}
	if n := p.uuTransferName(); n != "" {
		addBytes("", []byte(n))
	}
	return out
}

// maxRFC2231Sections bounds the continuation sections rfc2231Value joins
// (the joined value is cut to its head and tail by Filenames).
const maxRFC2231Sections = 256

// rfc2231Value reads the RFC 2231 form of parameter key from loosely
// parsed params as a lenient client does: key* (extended) or the
// continuations key*0, key*0*, key*1 ... joined, percent-decoded where
// extended (invalid escapes kept as they are), with the charset of the
// first extended section. It reports false when there is none.
func rfc2231Value(params map[string]string, key string) (charset string, val []byte, ok bool) {
	ext := func(v string, first bool) []byte {
		if first {
			if parts := strings.SplitN(v, "'", 3); len(parts) == 3 {
				charset, v = parts[0], parts[2]
			}
		}
		return percentDecodeLenient(v)
	}
	if v, ok := params[key+"*"]; ok {
		b := ext(v, true)
		return charset, b, true
	}
	for i := 0; i < maxRFC2231Sections; i++ {
		k := key + "*" + strconv.Itoa(i)
		if v, ok := params[k+"*"]; ok {
			val = append(val, ext(v, i == 0)...)
		} else if v, ok := params[k]; ok {
			val = append(val, v...)
		} else {
			break
		}
		ok = true
	}
	return charset, val, ok
}

// percentDecodeLenient decodes %XX escapes, keeping invalid ones as is.
func percentDecodeLenient(v string) []byte {
	out := make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		if v[i] == '%' && i+2 < len(v) && isHex(v[i+1]) && isHex(v[i+2]) {
			out = append(out, unhex(v[i+1])<<4|unhex(v[i+2]))
			i += 2
			continue
		}
		out = append(out, v[i])
	}
	return out
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'f'
}

func unhex(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return (c | 0x20) - 'a' + 10
}

// cleanFilename decodes and sanitises a raw filename parameter.
func cleanFilename(name string) string {
	return cleanFilenameWith(name, wordDecoder)
}

// cleanFilenameWith is cleanFilename with the encoded words read by wd.
func cleanFilenameWith(name string, wd *mime.WordDecoder) string {
	if name == "" {
		return ""
	}
	if len(name) > maxRawFilenameBytes {
		// Keep the head and the tail (extension): truncating an encoded-word
		// may leave it undecoded, which is harmless (shown raw).
		name = name[:maxRawFilenameBytes/2] + name[len(name)-maxRawFilenameBytes/2:]
	}
	return SanitizeFilename(decodeHeader(name, wd))
}

// Disposition returns the lower-cased Content-Disposition value.
func (p *Part) Disposition() string {
	cd := p.Header.Get("Content-Disposition")
	if cd == "" {
		return ""
	}
	d, _, err := mime.ParseMediaType(cd)
	if err != nil {
		d = stripComments(SplitParams(cd)[0])
	}
	return strings.ToLower(strings.TrimSpace(d))
}

// SanitizeFilename strips directories and control characters so that the
// name is safe to show and to use in Content-Disposition.
func SanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = path.Base(name)
	name = strings.Map(func(r rune) rune {
		// Control (NULs included, e.g. a QP "=00") and format characters
		// (bidi controls, zero-width characters) are invisible or cut the
		// name short in some consumer.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '"' || r == '/' {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	name = strings.TrimLeft(name, ".")
	// Strip trailing dots/spaces: Windows and many mail clients drop them on
	// save, so "evil.exe." becomes "evil.exe". Normalizing here means every
	// consumer (storage, banner, analyzer, download Content-Disposition, the
	// blocked-extension gate) sees the name the OS will actually resolve.
	for {
		t := strings.TrimRight(strings.TrimSpace(name), ". ")
		if t == name {
			break
		}
		name = t
	}
	if name == "" || name == "." {
		return ""
	}
	if len(name) > maxFilenameBytes {
		// Truncate once (the old rune-at-a-time loop was quadratic), on a
		// UTF-8 boundary, keeping a short extension.
		ext := path.Ext(name)
		if len(ext) > 20 {
			ext = ""
		}
		name = truncateUTF8(name[:len(name)-len(ext)], maxFilenameBytes-len(ext)) + ext
	}
	return name
}

// maxFilenameBytes is the longest sanitised filename, in bytes.
const maxFilenameBytes = 200

// maxRawFilenameBytes caps a raw filename parameter before it is decoded:
// RFC 2231 continuations let a sender build an arbitrarily long value, and
// nothing much longer than maxFilenameBytes survives sanitising anyway. The
// tail (with the extension) is kept, since that is what the type checks use.
const maxRawFilenameBytes = 4096

// truncateUTF8 cuts s to at most n bytes without splitting a rune.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
