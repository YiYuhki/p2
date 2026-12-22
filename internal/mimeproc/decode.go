package mimeproc

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/url"
	"path"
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
	cte := strings.ToLower(strings.TrimSpace(p.Header.Get("Content-Transfer-Encoding")))
	switch cte {
	case "base64":
		return decodeBase64Lenient(p.Body)
	case "quoted-printable":
		out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(p.Body)))
		if err != nil && len(out) == 0 {
			return p.Body
		}
		return out
	default:
		return p.Body
	}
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
// A UTF-8/UTF-16 BOM wins over a declared charset.
func ToUTF8(charset string, b []byte) ([]byte, error) {
	cs := strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(charset), `"`)))
	switch cs {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		return b, nil
	}
	if hasUTF16BOM(b) || bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		return []byte(CharsetFree(b)), nil // a BOM wins
	}
	enc, err := htmlindex.Get(cs)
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

// DecodeText decodes a text body in its declared charset (ToUTF8), or
// charset-independently (CharsetFree) when the charset is unknown or does
// not fit, and adds the CharsetFree reading when it differs (AddReading):
// what inspection must read, so a declared charset cannot hide content a
// recipient's viewer shows.
func DecodeText(charset string, b []byte) string {
	free := CharsetFree(b)
	out, err := ToUTF8(charset, b)
	if err != nil {
		return free
	}
	return AddReading(string(out), free)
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

var wordDecoder = &mime.WordDecoder{
	CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		b, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		// Unknown or unfitting charsets read charset-independently
		// (an error would leave the whole header undecoded).
		out, err := ToUTF8(charset, b)
		if err != nil {
			out = []byte(CharsetFree(b))
		}
		return bytes.NewReader(out), nil
	},
}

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

// DecodeHeaderAll is DecodeHeader for inspection: it adds the reading of
// the encoded words that ignores their declared charsets (CharsetFree)
// when it differs (see AddReading).
func DecodeHeaderAll(v string) string {
	d := DecodeHeader(v)
	if !strings.Contains(v, "=?") {
		return d
	}
	return AddReading(d, decodeHeader(v, charsetFreeWordDecoder))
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
// Content-Disposition filename, else the Content-Type name. A part may carry
// other names as well (see Filenames).
func (p *Part) Filename() string {
	name := ""
	if cd := p.Header.Get("Content-Disposition"); cd != "" {
		_, params, err := mime.ParseMediaType(cd)
		if err != nil {
			params = looseParams(cd)
		}
		name = params["filename"]
	}
	if name == "" {
		_, params := p.MediaType()
		name = params["name"]
	}
	return cleanFilename(name)
}

// Filenames returns every distinct non-empty sanitised name a client could
// show or save the part under, Filename first: the Content-Disposition
// filename and the Content-Type name, each as a strict parser reads it
// (RFC 2231 decoded) and as a lenient one does (raw filename* / name*
// values, the last of repeated parameters). A part with any of them is an
// attachment, and file-type checks must consider all of them: a client may
// prefer the Content-Type name (e.g. when the disposition's filename is
// empty or sanitises to nothing).
func (p *Part) Filenames() []string {
	var out []string
	add := func(raw string) {
		n := cleanFilename(raw)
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
	add(p.Filename())
	for _, f := range [...]struct{ field, key string }{{"Content-Disposition", "filename"}, {"Content-Type", "name"}} {
		for _, v := range p.Header.Values(f.field) {
			if _, params, err := mime.ParseMediaType(v); err == nil {
				add(params[f.key])
			}
			loose := looseParams(v)
			add(loose[f.key])
			if v := loose[f.key+"*"]; v != "" {
				// RFC 2231 charset'lang'value: keep the value part.
				if i := strings.LastIndexByte(v, '\''); i >= 0 {
					v = v[i+1:]
				}
				add(v)
				if u, err := url.PathUnescape(v); err == nil {
					add(u)
				}
			}
		}
	}
	return out
}

// cleanFilename decodes and sanitises a raw filename parameter.
func cleanFilename(name string) string {
	if name == "" {
		return ""
	}
	if len(name) > maxRawFilenameBytes {
		// Keep the head and the tail (extension): truncating an encoded-word
		// may leave it undecoded, which is harmless (shown raw).
		name = name[:maxRawFilenameBytes/2] + name[len(name)-maxRawFilenameBytes/2:]
	}
	return SanitizeFilename(DecodeHeader(name))
}

// Disposition returns the lower-cased Content-Disposition value.
func (p *Part) Disposition() string {
	cd := p.Header.Get("Content-Disposition")
	if cd == "" {
		return ""
	}
	d, _, err := mime.ParseMediaType(cd)
	if err != nil {
		d = strings.SplitN(cd, ";", 2)[0]
	}
	return strings.ToLower(strings.TrimSpace(d))
}

// SanitizeFilename strips directories and control characters so that the
// name is safe to show and to use in Content-Disposition.
func SanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = path.Base(name)
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '"' || r == '/' || r == 0x202E || r == 0x202D {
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
	name = strings.TrimRight(name, ". ")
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
