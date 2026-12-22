package mimeproc

import (
	"bytes"
	"errors"
	"image"
	_ "image/gif" // decoders for keepInlineImage
	_ "image/jpeg"
	_ "image/png"
	"mime"
	"mime/quotedprintable"
	"path"
	"strings"

	_ "golang.org/x/image/bmp"
	_ "golang.org/x/image/webp"
)

// Options mirrors config.Rewrite*.
type Options struct {
	// KeepInlineImages keeps genuine raster images referenced by Content-ID
	// (see keepInlineImage for what counts as genuine).
	KeepInlineImages bool
	// SignedPassthrough leaves structurally valid multipart/signed messages
	// untouched.
	SignedPassthrough bool
	// EncryptedReject rejects messages containing an encrypted part, at any
	// depth, instead of passing them.
	EncryptedReject bool
	// Blocked reports whether a filename has a blocked extension. A blocked
	// name anywhere in a message disables signed/encrypted passthrough, so
	// those policies can never carry a blocked file type past the gateway.
	// nil blocks nothing.
	Blocked func(name string) bool
}

var (
	ErrEncrypted = errors.New("mimeproc: encrypted message rejected by policy")
	// ErrConflictingHeaders means the message's own (top-level) entity has
	// duplicate Content-Type / Content-Transfer-Encoding / Content-Disposition
	// fields with different values: parsers disagree on which one wins, so
	// the caller must quarantine the message as a whole.
	ErrConflictingHeaders = errors.New("mimeproc: conflicting duplicate Content-* header fields")
)

// Extracted is an attachment removed from the tree.
type Extracted struct {
	Filename    string
	ContentType string
	Data        []byte
}

// Result describes what Extract did.
type Result struct {
	Attachments []*Extracted
	// SignatureRemoved is set when a multipart/signed wrapper was dropped
	// because its content had to be modified (or it was malformed).
	SignatureRemoved bool
	// Skipped is set when the message was left untouched by policy
	// (signed passthrough / encrypted passthrough).
	Skipped string
}

// Extract removes attachment parts from root in place.
func Extract(root *Part, opts Options) (*Result, error) {
	res := &Result{}
	if opts.EncryptedReject && containsEncrypted(root) {
		return nil, ErrEncrypted
	}
	if conflictingContentHeaders(root) {
		return nil, ErrConflictingHeaders
	}
	mt, _ := root.MediaType()

	// Passthrough is only for genuine signed/encrypted structures with nothing
	// suspicious anywhere inside (blocked names, ambiguous headers).
	if !anyBlockedOrConflicting(root, opts) {
		if validEncrypted(root) {
			res.Skipped = "encrypted"
			return res, nil
		}
		if mt == "multipart/signed" && opts.SignedPassthrough && validSigned(root) {
			res.Skipped = "signed"
			return res, nil
		}
	}

	if !root.IsMultipart() {
		if isAttachment(root, opts) {
			res.Attachments = append(res.Attachments, extractLeaf(root))
			// The whole body was the attachment: turn the message into an
			// empty multipart/mixed; the banner is added later.
			clearContentHeaders(root)
			root.Header.Set("Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": NewBoundary()}))
			root.Body = nil
		}
		return res, nil
	}
	walk(root, opts, res)
	if len(root.Children) == 0 {
		// Keep root a (temporarily empty) multipart/mixed container.
		clearContentHeaders(root)
		root.Header.Set("Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": NewBoundary()}))
	}
	return res, nil
}

// isEncrypted reports an encrypted (or opaque) container type, whatever its
// structure: it is what EncryptedReject refuses.
func isEncrypted(mt string, _ map[string]string) bool {
	if mt == "multipart/encrypted" {
		return true
	}
	if mt == "application/pkcs7-mime" || mt == "application/x-pkcs7-mime" {
		// enveloped-data (encrypted) and opaque signed-data: both are opaque
		// blobs we cannot rewrite without breaking the message.
		return true
	}
	return false
}

func containsEncrypted(p *Part) bool {
	if mt, params := p.MediaType(); isEncrypted(mt, params) {
		return true
	}
	for _, c := range p.Children {
		if containsEncrypted(c) {
			return true
		}
	}
	return false
}

// anyBlockedOrConflicting reports a blocked filename or a part with
// conflicting Content-* headers anywhere in the subtree.
func anyBlockedOrConflicting(p *Part, opts Options) bool {
	return blockedOrConflicting(p, opts, 0)
}

// maxNestedMessageDepth bounds how deep anyBlockedOrConflicting unpacks
// attached messages (message/rfc822 inside message/rfc822 ...).
const maxNestedMessageDepth = 8

func blockedOrConflicting(p *Part, opts Options, msgDepth int) bool {
	if conflictingContentHeaders(p) {
		return true
	}
	if !p.IsMultipart() {
		if n := p.Filename(); n != "" && opts.Blocked != nil && opts.Blocked(n) {
			return true
		}
		mt, _ := p.MediaType()
		if !strings.HasPrefix(mt, "message/") || reportMessageType[mt] {
			return false
		}
		// An attached message is not a leaf: a blocked file inside it must
		// disable passthrough as well. One that is too deep or cannot be
		// parsed is treated as suspicious.
		if msgDepth >= maxNestedMessageDepth {
			return true
		}
		inner, err := Parse(p.DecodeBody())
		if err != nil {
			return true
		}
		return blockedOrConflicting(inner, opts, msgDepth+1)
	}
	for _, c := range p.Children {
		if blockedOrConflicting(c, opts, msgDepth) {
			return true
		}
	}
	return false
}

// conflictingContentHeaders reports duplicate Content-Type,
// Content-Transfer-Encoding or Content-Disposition fields whose values differ,
// or a field that repeats a parameter with different values.
// The parser uses the first; other MUAs use the last, so such a part could
// look harmless here and carry an attachment to the recipient.
func conflictingContentHeaders(p *Part) bool {
	for _, k := range []string{"Content-Type", "Content-Transfer-Encoding", "Content-Disposition"} {
		vals := p.Header.Values(k)
		for _, v := range vals[min(1, len(vals)):] {
			if strings.TrimSpace(v) != strings.TrimSpace(vals[0]) {
				return true
			}
		}
		// One field repeating a parameter with different values
		// (boundary="A"; boundary="Z") is just as ambiguous.
		if len(vals) > 0 && repeatedParams(vals[0]) {
			return true
		}
	}
	return false
}

// validSigned reports whether p is a well-formed multipart/signed: exactly a
// content part and one genuine detached signature (see IsDetachedSignature).
func validSigned(p *Part) bool {
	if mt, _ := p.MediaType(); mt != "multipart/signed" || len(p.Children) != 2 {
		return false
	}
	return IsDetachedSignature(p.Children[1])
}

// validEncrypted reports a structurally valid encrypted entity that may be
// passed through uninspected: PGP/MIME (RFC 3156: protocol
// application/pgp-encrypted, a "Version: 1" control part and an armored
// application/octet-stream whose packets really are an encrypted message)
// or an S/MIME blob whose CMS ContentInfo is enveloped-data or
// authEnveloped-data. Anything else labelled encrypted is processed as
// ordinary parts.
func validEncrypted(p *Part) bool {
	mt, params := p.MediaType()
	switch mt {
	case "multipart/encrypted":
		if !strings.EqualFold(strings.TrimSpace(params["protocol"]), "application/pgp-encrypted") || len(p.Children) != 2 {
			return false
		}
		ctl, data := p.Children[0], p.Children[1]
		if ctl.IsMultipart() || data.IsMultipart() || conflictingContentHeaders(ctl) || conflictingContentHeaders(data) {
			return false
		}
		if !IsPGPControlPart(ctl) {
			return false
		}
		if dmt, _ := data.MediaType(); dmt != "application/octet-stream" {
			return false
		}
		b := data.DecodeBody()
		return HasPGPArmor(b) && ClassifyPGP(b) == PGPEncrypted
	case "application/pkcs7-mime", "application/x-pkcs7-mime":
		switch strings.ToLower(strings.TrimSpace(params["smime-type"])) {
		case "", "enveloped-data", "authenveloped-data":
		default:
			return false // signed-data / certs-only carry readable content
		}
		if n := strings.ToLower(p.Filename()); n != "" && !strings.HasSuffix(n, ".p7m") {
			return false
		}
		return IsSMIMEEnveloped(p.DecodeBody())
	}
	return false
}

// walk processes a multipart node and returns true if anything was removed
// in its subtree.
func walk(p *Part, opts Options, res *Result) bool {
	mt, params := p.MediaType()

	if mt == "multipart/signed" {
		if validSigned(p) {
			return walkSigned(p, opts, res)
		}
		// Malformed: the "signature" cannot be relied on to cover anything,
		// and every child must be inspected. Treat it as multipart/mixed.
		res.SignatureRemoved = true
		p.Header.Set("Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": params["boundary"]}))
		walkChildren(p, opts, res)
		return true
	}
	return walkChildren(p, opts, res)
}

// walkSigned handles a valid multipart/signed: only the content part can
// carry attachments (the signature part was validated by validSigned).
func walkSigned(p *Part, opts Options, res *Result) bool {
	content := p.Children[0]
	sub := false
	switch {
	case conflictingContentHeaders(content):
		res.Attachments = append(res.Attachments, extractRaw(content))
		content = nil
		sub = true
	case content.IsMultipart():
		cmt, _ := content.MediaType()
		if isEncrypted(cmt, nil) && validEncrypted(content) && !anyBlockedOrConflicting(content, opts) {
			return false
		}
		sub = walk(content, opts, res)
	case isAttachment(content, opts):
		res.Attachments = append(res.Attachments, extractLeaf(content))
		content = nil
		sub = true
	}
	if !sub {
		return false
	}
	// Content changed -> signature is now invalid. Unwrap so clients do
	// not display a "tampered" warning; replace this node with content.
	res.SignatureRemoved = true
	if content == nil || (content.IsMultipart() && len(content.Children) == 0) {
		p.Children = nil
		return true
	}
	replaceContent(p, content)
	return true
}

func walkChildren(p *Part, opts Options, res *Result) bool {
	changed := false
	kept := p.Children[:0]
	for _, c := range p.Children {
		if conflictingContentHeaders(c) {
			// Ambiguous part: quarantine it whole, headers included.
			res.Attachments = append(res.Attachments, extractRaw(c))
			changed = true
			continue
		}
		if c.IsMultipart() {
			cmt, _ := c.MediaType()
			if isEncrypted(cmt, nil) && validEncrypted(c) && !anyBlockedOrConflicting(c, opts) {
				kept = append(kept, c)
				continue
			}
			if walk(c, opts, res) {
				changed = true
			}
			if c.IsMultipart() && len(c.Children) == 0 {
				continue // drop now-empty container
			}
			kept = append(kept, c)
			continue
		}
		if isAttachment(c, opts) {
			res.Attachments = append(res.Attachments, extractLeaf(c))
			changed = true
			continue
		}
		kept = append(kept, c)
	}
	p.Children = kept
	return changed
}

// extractRaw quarantines a part as a whole entity (headers and raw body).
func extractRaw(p *Part) *Extracted {
	b, err := p.Bytes()
	if err != nil {
		b = p.Body
	}
	return &Extracted{Filename: "ambiguous-part.eml", ContentType: "message/rfc822", Data: b}
}

// replaceContent makes dst carry src's content while keeping dst's
// non-content headers (important when dst is the message root).
func replaceContent(dst, src *Part) {
	clearContentHeaders(dst)
	fields := src.Header.Fields()
	for fields.Next() {
		if isContentHeader(fields.Key()) {
			dst.Header.Add(fields.Key(), fields.Value())
		}
	}
	dst.Body = src.Body
	dst.Children = src.Children
	dst.Preamble = src.Preamble
}

func isContentHeader(k string) bool {
	return strings.HasPrefix(strings.ToLower(k), "content-")
}

func clearContentHeaders(p *Part) {
	fields := p.Header.Fields()
	for fields.Next() {
		if isContentHeader(fields.Key()) {
			fields.Del()
		}
	}
}

func isAttachment(p *Part, opts Options) bool {
	mt, _ := p.MediaType()
	disp := p.Disposition()
	name := p.Filename()

	switch {
	case disp == "attachment":
		return true
	case strings.HasPrefix(mt, "message/") && !reportMessageType[mt]:
		// Forwarded mails carry their own attachments; message/partial and
		// message/external-body reassemble or fetch content in the client.
		return true
	}
	if opts.KeepInlineImages && keepInlineImage(p, mt, name) {
		return false
	}
	if name != "" {
		return true
	}
	if strings.HasPrefix(mt, "text/") || reportMessageType[mt] {
		return false
	}
	// Nameless non-text leaves (application/octet-stream, etc.).
	return true
}

// reportMessageType lists the message/* types that are plain-text reports
// (DSNs, MDNs, returned headers) and stay in the message.
var reportMessageType = map[string]bool{
	"message/delivery-status":                 true,
	"message/disposition-notification":        true,
	"message/rfc822-headers":                  true,
	"message/global-delivery-status":          true,
	"message/global-disposition-notification": true,
	"message/global-headers":                  true,
}

// keepInlineImage reports a genuine inline raster image: referenced by
// Content-ID, a raster type (never SVG, which is active content), no name or
// an image extension, Content-Type / Content-Disposition values that parse
// strictly (a lenient reading of a malformed one may differ from the
// recipient's, e.g. on a quoted ';' in the name), and a body whose magic
// bytes match the declared type and that decodes as that image (a GIF
// header in front of a script is not a picture).
func keepInlineImage(p *Part, mt, name string) bool {
	if p.Header.Get("Content-Id") == "" {
		return false
	}
	magic, ok := rasterMagic[mt]
	if !ok {
		return false
	}
	if _, _, err := mime.ParseMediaType(p.Header.Get("Content-Type")); err != nil {
		return false
	}
	if cd := p.Header.Get("Content-Disposition"); cd != "" {
		if _, _, err := mime.ParseMediaType(cd); err != nil {
			return false
		}
	}
	if name != "" && !rasterExt[strings.ToLower(path.Ext(name))] {
		return false
	}
	b := p.DecodeBody()
	for _, m := range magic {
		if bytes.HasPrefix(b, m) {
			if mt == "image/webp" && (len(b) < 12 || string(b[8:12]) != "WEBP") {
				return false
			}
			return decodesAs(b, rasterFormat[mt])
		}
	}
	return false
}

// maxInlinePixels bounds the pictures keepInlineImage decodes; larger ones
// are extracted like any attachment.
const maxInlinePixels = 40 << 20

// decodesAs reports whether b is a complete image of the given format.
func decodesAs(b []byte, format string) bool {
	cfg, f, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil || f != format || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > maxInlinePixels {
		return false
	}
	_, f, err = image.Decode(bytes.NewReader(b))
	return err == nil && f == format
}

var (
	jpegMagic   = [][]byte{{0xFF, 0xD8, 0xFF}}
	rasterMagic = map[string][][]byte{
		"image/png":      {[]byte("\x89PNG\r\n\x1a\n")},
		"image/x-png":    {[]byte("\x89PNG\r\n\x1a\n")},
		"image/jpeg":     jpegMagic,
		"image/jpg":      jpegMagic,
		"image/pjpeg":    jpegMagic,
		"image/gif":      {[]byte("GIF87a"), []byte("GIF89a")},
		"image/bmp":      {[]byte("BM")},
		"image/x-ms-bmp": {[]byte("BM")},
		"image/webp":     {[]byte("RIFF")},
	}
	rasterFormat = map[string]string{
		"image/png": "png", "image/x-png": "png", "image/jpeg": "jpeg", "image/jpg": "jpeg",
		"image/pjpeg": "jpeg", "image/gif": "gif", "image/bmp": "bmp", "image/x-ms-bmp": "bmp",
		"image/webp": "webp",
	}
	rasterExt = map[string]bool{
		".png": true, ".jpg": true, ".jpeg": true, ".jpe": true, ".jfif": true,
		".gif": true, ".bmp": true, ".webp": true,
	}
)

func extractLeaf(p *Part) *Extracted {
	mt, _ := p.MediaType()
	name := p.Filename()
	if name == "" {
		switch {
		case strings.HasPrefix(mt, "message/"):
			name = "forwarded-message.eml"
		default:
			name = "attachment"
			if exts, _ := mime.ExtensionsByType(mt); len(exts) > 0 {
				name += exts[0]
			} else {
				name += ".bin"
			}
		}
	}
	return &Extracted{Filename: name, ContentType: mt, Data: p.DecodeBody()}
}

// ---- banner ----

// Banner is inserted into the text/plain and text/html bodies.
type Banner struct {
	Text string
	HTML string
}

// InsertBanner appends the banner to the first text/plain and first
// text/html body parts. If none can be modified, a new banner part is added.
func InsertBanner(root *Part, b Banner) {
	var plain, html *Part
	findBodies(root, &plain, &html)

	okPlain := plain != nil && appendToText(plain, b.Text, false)
	okHTML := html != nil && appendToText(html, b.HTML, true)
	if okPlain || okHTML {
		return
	}
	addBannerPart(root, b)
}

func findBodies(p *Part, plain, html **Part) {
	if p.IsMultipart() {
		mt, params := p.MediaType()
		if mt == "multipart/signed" || isEncrypted(mt, params) {
			return
		}
		for _, c := range p.Children {
			findBodies(c, plain, html)
		}
		return
	}
	if p.Disposition() == "attachment" {
		return
	}
	switch mt, _ := p.MediaType(); mt {
	case "text/plain":
		if *plain == nil {
			*plain = p
		}
	case "text/html":
		if *html == nil {
			*html = p
		}
	}
}

func appendToText(p *Part, banner string, isHTML bool) bool {
	mt, params := p.MediaType()
	text, err := ToUTF8(params["charset"], p.DecodeBody())
	if err != nil {
		return false
	}
	if isHTML {
		text = insertBeforeBodyEnd(text, []byte(banner))
	} else {
		text = append(bytes.TrimRight(text, "\r\n"), []byte("\r\n\r\n"+banner+"\r\n")...)
	}
	params["charset"] = "utf-8"
	delete(params, "format") // appending breaks format=flowed / delsp semantics
	delete(params, "delsp")
	ct := mime.FormatMediaType(mt, params)
	if ct == "" { // params salvaged from a malformed header may not be encodable
		ct = mt + "; charset=utf-8"
	}
	p.Header.Set("Content-Type", ct)
	p.Header.Set("Content-Transfer-Encoding", "quoted-printable")
	p.Body = encodeQP(text)
	return true
}

func insertBeforeBodyEnd(html, banner []byte) []byte {
	lower := bytes.ToLower(html)
	if i := bytes.LastIndex(lower, []byte("</body>")); i >= 0 {
		out := make([]byte, 0, len(html)+len(banner))
		out = append(out, html[:i]...)
		out = append(out, banner...)
		return append(out, html[i:]...)
	}
	return append(html, banner...)
}

func encodeQP(b []byte) []byte {
	var buf bytes.Buffer
	w := quotedprintable.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func addBannerPart(root *Part, b Banner) {
	alt := &Part{}
	alt.Header.Set("Content-Type", mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": NewBoundary()}))
	txt := &Part{Body: encodeQP([]byte(b.Text + "\r\n"))}
	txt.Header.Set("Content-Type", "text/plain; charset=utf-8")
	txt.Header.Set("Content-Transfer-Encoding", "quoted-printable")
	htm := &Part{Body: encodeQP([]byte("<html><body>" + b.HTML + "</body></html>\r\n"))}
	htm.Header.Set("Content-Type", "text/html; charset=utf-8")
	htm.Header.Set("Content-Transfer-Encoding", "quoted-printable")
	alt.Children = []*Part{txt, htm}

	mt, _ := root.MediaType()
	if mt == "multipart/mixed" {
		root.Children = append([]*Part{alt}, root.Children...)
		return
	}
	// Wrap the existing content into a new multipart/mixed root.
	inner := &Part{Body: root.Body, Children: root.Children, Preamble: root.Preamble}
	fields := root.Header.Fields()
	for fields.Next() {
		if isContentHeader(fields.Key()) {
			inner.Header.Add(fields.Key(), fields.Value())
		}
	}
	clearContentHeaders(root)
	root.Header.Set("Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": NewBoundary()}))
	root.Body, root.Preamble = nil, nil
	root.Children = []*Part{alt, inner}
}
