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
	"unicode/utf8"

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
func ToUTF8(charset string, b []byte) ([]byte, error) {
	cs := strings.ToLower(strings.TrimSpace(charset))
	switch cs {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		return b, nil
	}
	enc, err := htmlindex.Get(cs)
	if err != nil {
		return nil, fmt.Errorf("unsupported charset %q", charset)
	}
	out, _, err := transform.Bytes(enc.NewDecoder(), b)
	return out, err
}

var wordDecoder = &mime.WordDecoder{
	CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		enc, err := htmlindex.Get(strings.ToLower(charset))
		if err != nil {
			return nil, err
		}
		return transform.NewReader(input, enc.NewDecoder()), nil
	},
}

// DecodeHeader decodes RFC 2047 encoded-words and repairs raw 8-bit values.
// Raw non-UTF-8 bytes are assumed to be EUC-KR (CP949), the most common
// legacy charset in Korean mail.
func DecodeHeader(v string) string {
	if !utf8.ValidString(v) {
		if dec, _, err := transform.String(korean.EUCKR.NewDecoder(), v); err == nil {
			v = dec
		} else {
			v = strings.ToValidUTF8(v, "�")
		}
	}
	if d, err := wordDecoder.DecodeHeader(v); err == nil {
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
