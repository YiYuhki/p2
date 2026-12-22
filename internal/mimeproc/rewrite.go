package mimeproc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	_ "image/gif" // header decoders for keepInlineImage
	_ "image/jpeg"
	_ "image/png"
	"mime"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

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

	// ctx ends the work on the message (set by Extract).
	ctx context.Context
	// inline is the per-message allowance of bytes keepInlineImage
	// validates (set by Extract).
	inline *inlineBudget
	// encoded is the per-message allowance of embedded-file copies
	// defangText extracts (set by Extract).
	encoded *encodedBudget
}

// ended reports that the work on the message is to stop.
func (o *Options) ended() bool { return o.ctx != nil && o.ctx.Err() != nil }

// encodedBudget is what is left of MaxEncodedFiles for one message, and the
// blob holding the undecoded text beyond it.
type encodedBudget struct {
	left     int
	overflow *Extracted
}

// OverflowEncodedName names the blob holding the text of the embedded
// files beyond MaxEncodedFiles per message (undecoded).
const OverflowEncodedName = "remaining-encoded-files.txt"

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
	Filename string
	// Names holds every name the part carries (see Part.Filenames),
	// Filename's source first, then the sections of cut ones (see
	// nameReadings); file-type policy checks all of them.
	Names       []string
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
	// Defanged counts the lines defangText changed (uuencode / yEnc /
	// BinHex begin lines in kept text parts): the message was modified even
	// when nothing was extracted.
	Defanged int

	overflow *Extracted // see MaxAttachments
}

// MaxAttachments is the most attachments extracted from one message. The last
// one holds everything beyond the others (OverflowName, uninspectable), so a
// hostile message never turns into an unbounded number of stored objects,
// rows, analysis jobs and links. The same as in the Rust mimetree.rs.
const MaxAttachments = 500

// OverflowName names the blob with everything beyond MaxAttachments.
const OverflowName = "remaining-attachments.bin"

// add records attachments, or appends them to the overflow blob.
func (r *Result) add(es ...*Extracted) {
	for _, e := range es {
		if r.overflow == nil && len(r.Attachments)+1 < MaxAttachments {
			r.Attachments = append(r.Attachments, e)
			continue
		}
		if r.overflow == nil {
			r.overflow = &Extracted{Filename: OverflowName, Names: []string{OverflowName}, ContentType: "application/octet-stream"}
		}
		r.overflow.Data = fmt.Appendf(r.overflow.Data, "\r\n----- %s (%s, %d bytes) -----\r\n", e.Filename, e.ContentType, len(e.Data))
		r.overflow.Data = append(r.overflow.Data, e.Data...)
	}
}

// Extract removes attachment parts from root in place.
func Extract(root *Part, opts Options) (*Result, error) {
	return ExtractContext(context.Background(), root, opts)
}

// ExtractContext is Extract; it stops with the error of ctx when that ends
// (root is then of no use).
func ExtractContext(ctx context.Context, root *Part, opts Options) (*Result, error) {
	opts.ctx = ctx
	opts.inline = &inlineBudget{left: maxInlineBytes}
	opts.encoded = &encodedBudget{left: MaxEncodedFiles}
	res, err := extract(root, opts)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if o := opts.encoded.overflow; o != nil {
		res.add(o)
	}
	if res.overflow != nil {
		res.Attachments = append(res.Attachments, res.overflow)
	}
	return res, nil
}

func extract(root *Part, opts Options) (*Result, error) {
	res := &Result{}
	if opts.EncryptedReject && containsEncrypted(root) {
		return nil, ErrEncrypted
	}
	if conflictingContentHeaders(root) {
		return nil, ErrConflictingHeaders
	}
	mt, _ := root.mediaType()

	// Passthrough is only for genuine signed/encrypted structures with nothing
	// suspicious anywhere inside (blocked names, ambiguous headers, a line
	// Thunderbird would open an embedded attachment at: it must be defanged,
	// which breaks the signature).
	skip := ""
	if validEncrypted(root) {
		skip = "encrypted"
	} else if mt == "multipart/signed" && opts.SignedPassthrough && validSigned(root, opts) && !root.Children[0].hasStrayDelimiter() {
		// (A new boundary inside the signed content breaks the signature; one
		// for the wrapper itself does not.)
		skip = "signed"
	}
	if skip != "" && !anyBlockedOrConflicting(root, opts) && !hasEncodedText(root) {
		res.Skipped = skip
		return res, nil
	}

	if !root.IsMultipart() {
		switch {
		case isAttachment(root, opts):
			res.add(extractLeaves(root, opts.encoded)...)
		case defangText(root, opts, res) == textQuarantine:
			// Only the content headers go with the body.
			ent := &Part{Body: root.Body}
			fields := root.Header.Fields()
			for fields.Next() {
				if isContentHeader(fields.Key()) {
					ent.Header.Add(fields.Key(), fields.Value())
				}
			}
			res.add(extractRaw(ent))
		default:
			return res, nil
		}
		// The whole body was the attachment: turn the message into an
		// empty multipart/mixed; the banner is added later.
		clearContentHeaders(root)
		root.Header.Set("Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": NewBoundary()}))
		root.Body = nil
		return res, nil
	}
	walk(root, opts, res)
	// (A signed wrapper around a defanged text leaf is replaced by the leaf.)
	if root.IsMultipart() && len(root.Children) == 0 {
		// Keep root a (temporarily empty) multipart/mixed container.
		clearContentHeaders(root)
		root.Header.Set("Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": NewBoundary()}))
	}
	return res, nil
}

// hasEncodedText reports a text/plain leaf (also the type of a part
// without a Content-Type; attachments included) with a line at which
// Thunderbird would open a uuencode, yEnc or BinHex attachment in one of
// its readings (see textHasEncodedReading), or with a uuencode transfer
// encoding, or a multipart preamble or epilogue with such a line or with a
// part (see defangFrames). Attached messages are attachments themselves and not
// descended.
func hasEncodedText(p *Part) bool {
	if p.IsMultipart() {
		if HasEncodedLine(p.Preamble) || HasEncodedLine(p.Epilogue) || frameHasPart(p.Preamble) || frameHasPart(p.Epilogue) {
			return true // see defangFrames
		}
		for _, c := range p.Children {
			if hasEncodedText(c) {
				return true
			}
		}
		return false
	}
	if mt, _ := p.mediaType(); mt != "text/plain" {
		return false
	}
	return isUUTransferEncoding(p) || textHasEncodedReading(p)
}

// textHasEncodedReading reports a line at which Thunderbird would open a
// uuencode, yEnc or BinHex attachment (see HasEncodedLine) in a leaf's
// body as transmitted (Thunderbird ignores the transfer encoding of an
// untyped body), its decoded body, or its decoded body read in the
// declared charset (CharsetReading: UTF-16, say, whatever ToUTF8 would
// make of it).
func textHasEncodedReading(p *Part) bool {
	if HasEncodedLine(p.Body) {
		return true
	}
	body := p.DecodeBody()
	if HasEncodedLine(body) {
		return true
	}
	_, params := p.mediaType()
	cs := CharsetReading(params["charset"], body)
	return cs != nil && HasEncodedLine(cs)
}

// transferEncoded reports a base64 or quoted-printable leaf: its body as
// transmitted differs from its decoded body.
func transferEncoded(p *Part) bool {
	switch transferEncoding(p) {
	case "base64", "quoted-printable":
		return true
	}
	return false
}

// textAction is what defangText did with a text part.
type textAction int

const (
	textKept     textAction = iota // unchanged
	textDefanged                   // body rewritten
	// textQuarantine: the part must be quarantined whole (extractRaw),
	// its begin lines could not be defanged safely.
	textQuarantine
)

// defangText defangs a text/plain leaf that stays in the message (also a
// part without a Content-Type: Thunderbird looks for embedded files there,
// not in text/html): every line Thunderbird would open a uuencode, yEnc or
// BinHex attachment at gets DefangPrefix in front of it (see
// DefangEncodedLines), the rest of the text is left as it is, and the body
// is re-encoded in its own transfer encoding and charset. Thunderbird also
// reads the begin lines of an untyped body as transmitted, whatever its
// transfer encoding: those of a base64 or quoted-printable body as
// transmitted are defanged too (a space in front of a line changes
// nothing in base64 and adds a space to the text in quoted-printable),
// and when that would leave a begin line in the decoded text the part is
// to be quarantined whole (textQuarantine). When the text read in the
// declared charset (CharsetReading, UTF-16 say) has a begin line, that
// text is what is defanged and the part is rewritten in UTF-8
// quoted-printable. The part as rewritten must have no begin line in any
// reading (textHasEncodedReading), or it is to be quarantined whole
// (inserting a space can realign UTF-16, say). A decoded copy of
// every non-empty block, in every one of those readings, is
// extracted as an attachment named from its begin line (within the
// per-message MaxEncodedFiles; the text beyond it goes undecoded into one
// OverflowEncodedName blob).
func defangText(p *Part, opts Options, res *Result) textAction {
	mt, params := p.MediaType()
	if mt != "text/plain" || isUUTransferEncoding(p) {
		return textKept
	}
	cte := transferEncoding(p)
	body := p.DecodeBody()
	prefix := DefangPrefix
	if strings.EqualFold(strings.TrimSpace(params["format"]), "flowed") {
		prefix += DefangPrefix
	}
	// Begin lines in the charset reading (UTF-16, say): the text the
	// recipient reads has them, however many the bytes as they are have
	// and however poorly the charset fits. The part is then rewritten in
	// UTF-8.
	// (Not when defanging the bytes defangs that reading too, as in an
	// ASCII-compatible charset: the part keeps its charset then.) Its
	// blocks are quarantined either way.
	text, converted := body, false
	out, n := DefangEncodedLines(body, prefix)
	conv := CharsetReading(params["charset"], body)
	convHas := conv != nil && HasEncodedLine(conv)
	if convHas && HasEncodedLine(CharsetReading(params["charset"], out)) {
		text, converted = conv, true
		cte = "quoted-printable"
		out, n = DefangEncodedLines(text, prefix)
	}
	raw := transferEncoded(p) && HasEncodedLine(p.Body)
	if n == 0 && !raw {
		return textKept
	}
	hdr := p.Header
	if converted {
		hdr = p.Header.Copy()
		params["charset"] = "utf-8"
		ct := mime.FormatMediaType(mt, params)
		if ct == "" {
			ct = mt + "; charset=utf-8"
		}
		hdr.Set("Content-Type", ct)
		hdr.Set("Content-Transfer-Encoding", cte)
	}
	newBody := p.Body
	if n > 0 {
		switch cte {
		case "base64":
			newBody = encodeBase64Lines(out)
		case "quoted-printable":
			newBody = encodeQP(out)
		default:
			newBody = out // 7bit, 8bit, binary, none: the decoded body is the body
		}
	}
	m := 0
	if cte == "base64" || cte == "quoted-printable" {
		// The body as transmitted (the original's begin lines).
		newBody, m = DefangEncodedLines(newBody, prefix)
	}
	// No reading of the part as rewritten may open an attachment.
	if textHasEncodedReading(&Part{Header: hdr, Body: newBody}) {
		return textQuarantine
	}
	// Decoded copies of the blocks of every reading, each file once.
	srcs := [][]byte{text}
	switch {
	case converted:
		srcs = append(srcs, body)
	case convHas:
		srcs = append(srcs, conv)
	}
	if raw {
		srcs = append(srcs, p.Body)
	}
	var seen map[[sha256.Size]byte]bool
	if len(srcs) > 1 {
		seen = map[[sha256.Size]byte]bool{}
	}
	for i, src := range srcs {
		quarantineEncoded(src, opts, res, seen, i > 0)
	}
	p.Header = hdr
	p.Body = newBody
	res.Defanged += n + m
	return textDefanged
}

// quarantineEncoded extracts a decoded copy of every non-empty embedded
// file in text b, within what is left of the message's MaxEncodedFiles
// (empty blocks do not count); the text from the first block beyond it is
// appended undecoded to the OverflowEncodedName blob. The files copied are
// recorded in seen (when not nil); with skipSeen, one already there (the
// same block read in the decoded body and in the body as transmitted) is
// not copied again, nor counted against the budget.
func quarantineEncoded(b []byte, opts Options, res *Result, seen map[[sha256.Size]byte]bool, skipSeen bool) {
	budget := opts.encoded
	if budget == nil {
		budget = &encodedBudget{left: MaxEncodedFiles}
	}
	var keep func(*EncodedFile) bool
	if seen != nil {
		keep = func(f *EncodedFile) bool {
			h := sha256.New()
			h.Write([]byte{byte(f.Kind)})
			h.Write([]byte(f.Name + "\x00"))
			h.Write(f.Data)
			var k [sha256.Size]byte
			h.Sum(k[:0])
			if skipSeen && seen[k] {
				return false
			}
			seen[k] = true
			return true
		}
	}
	files, more := encodedBlocksKeep(b, budget.left, keep)
	for _, f := range files {
		if len(f.Data) == 0 {
			continue
		}
		budget.left--
		res.add(encodedCopy(f))
	}
	if more >= 0 {
		budget.addOverflow(b[more:])
	}
}

// addOverflow appends text holding embedded files beyond the message's
// MaxEncodedFiles to its OverflowEncodedName blob (one per message).
func (budget *encodedBudget) addOverflow(text []byte) {
	if budget.overflow == nil {
		budget.overflow = &Extracted{Filename: OverflowEncodedName, Names: []string{OverflowEncodedName},
			ContentType: "application/octet-stream"}
	} else {
		budget.overflow.Data = append(budget.overflow.Data, "\r\n----- remaining encoded text -----\r\n"...)
	}
	budget.overflow.Data = append(budget.overflow.Data, text...)
}

// encodedCopy is the quarantined copy of an embedded file, named from its
// begin line (sanitised like any filename, so "invoice.exe ." is
// invoice.exe for the blocked-extension check).
func encodedCopy(f EncodedFile) *Extracted {
	name := SanitizeFilename(f.Name)
	ct := "application/octet-stream"
	switch {
	case f.Kind == EncodedBinHex:
		name, ct = "attachment.hqx", "application/mac-binhex40"
	case name == "":
		name = "attachment.bin"
	}
	return &Extracted{Filename: name, Names: []string{name}, ContentType: ct, Data: f.Data}
}

// encodeBase64Lines is base64 in CRLF-terminated lines of 76 characters.
func encodeBase64Lines(b []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(b)
	out := make([]byte, 0, len(enc)+len(enc)/76*2+2)
	for len(enc) > 76 {
		out = append(out, enc[:76]...)
		out = append(out, '\r', '\n')
		enc = enc[76:]
	}
	out = append(out, enc...)
	return append(out, '\r', '\n')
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
	if mt, params := p.mediaType(); isEncrypted(mt, params) {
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
	if opts.Blocked != nil && slices.ContainsFunc(p.blockedNames(), opts.Blocked) {
		return true
	}
	if !p.IsMultipart() {
		if _, ok := p.nameParts(); !ok || p.hasInvalidType() || p.hidesParts() {
			return true // whoever reads it as a multipart sees other parts
		}
		if r, ok := p.headerlessReading(); !ok || r != nil && (msgDepth >= maxNestedMessageDepth || suspiciousReading(r, opts, msgDepth+1)) {
			return true
		}
		mt, _ := p.mediaType()
		if !strings.HasPrefix(mt, "message/") || reportMessageType[mt] {
			return false
		}
		// An attached message is not a leaf: a blocked file inside it must
		// disable passthrough as well. One that is too deep or cannot be
		// parsed is treated as suspicious.
		if msgDepth >= maxNestedMessageDepth {
			return true
		}
		decoded := p.DecodeBody()
		if p.suspiciousMessage(decoded, opts, msgDepth+1) {
			return true
		}
		// Software that ignores the transfer encoding (Dovecot) reads the
		// body as it is (without a colon, as base64, it holds no header).
		return !bytes.Equal(decoded, p.Body) && bytes.IndexByte(p.Body, ':') >= 0 && p.suspiciousMessage(p.Body, opts, msgDepth+1)
	}
	for _, c := range p.Children {
		if opts.ended() || blockedOrConflicting(c, opts, msgDepth) {
			return true
		}
	}
	return false
}

// suspiciousReading is blockedOrConflicting for an entity parsed from a leaf's
// body (an attached message, a headerlessReading), which must also have no
// boundary collision (whoever opens it may see other parts), no embedded files
// in its text and no part in a preamble or epilogue.
func suspiciousReading(r *Part, opts Options, msgDepth int) bool {
	return blockedOrConflicting(r, opts, msgDepth) || r.hasStrayDelimiter() || hasEncodedText(r)
}

// suspiciousMessage is suspiciousReading for an attached message, which must
// also parse.
func (p *Part) suspiciousMessage(raw []byte, opts Options, msgDepth int) bool {
	inner, err := p.parseInside(raw)
	return err != nil || suspiciousReading(inner, opts, msgDepth)
}

// conflictingContentHeaders reports duplicate Content-Type,
// Content-Transfer-Encoding or Content-Disposition fields whose values differ,
// or a field that repeats a parameter with different values or has an
// ambiguous boundary (see boundaryConflict), or a header with
// a NUL (some parsers drop it: "Content-Type\x00:" is a Content-Type field to
// Dovecot).
// The parser uses the first; other MUAs use the last, so such a part could
// look harmless here and carry an attachment to the recipient.
func conflictingContentHeaders(p *Part) bool {
	fields := p.Header.Fields()
	for fields.Next() {
		if b, err := fields.Raw(); err == nil && bytes.IndexByte(b, 0) >= 0 {
			return true
		}
	}
	return once(&p.cached().conflict, p.conflictingFields)
}

func (p *Part) conflictingFields() bool {
	for _, k := range []string{"Content-Type", "Content-Transfer-Encoding", "Content-Disposition"} {
		vals := p.Header.Values(k)
		for _, v := range vals[min(1, len(vals)):] {
			if !sameFieldValue(k, strings.TrimSpace(v), strings.TrimSpace(vals[0])) {
				return true
			}
		}
		// One field repeating a parameter with different values
		// (boundary="A"; boundary="Z") is just as ambiguous.
		if len(vals) > 0 && repeatedParams(vals[0]) {
			return true
		}
	}
	return boundaryConflict(p)
}

// sameFieldValue reports values a and b of field k that differ in nothing but
// the case of what is not case-sensitive ("8BIT", charset=UTF-8).
func sameFieldValue(k, a, b string) bool {
	if a == b {
		return true
	}
	if asciiLower(a) != asciiLower(b) {
		return false
	}
	if k == "Content-Transfer-Encoding" {
		return true
	}
	pa, pb := SplitParams(a)[1:], SplitParams(b)[1:]
	return slices.EqualFunc(pa, pb, func(a, b string) bool {
		ka, va, _ := ParamPair(a)
		kb, vb, _ := ParamPair(b)
		switch ka {
		case "charset", "format", "delsp":
			return ka == kb
		}
		return ka == kb && va == vb
	})
}

// asciiLower is s with its ASCII letters in lower case.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// validSigned reports whether p is a well-formed multipart/signed: exactly a
// content part and one genuine detached signature (see IsDetachedSignature)
// without a blocked name.
func validSigned(p *Part, opts Options) bool {
	if mt, _ := p.mediaType(); mt != "multipart/signed" || len(p.Children) != 2 {
		return false
	}
	sig := p.Children[1]
	return IsDetachedSignature(sig) && (opts.Blocked == nil || !slices.ContainsFunc(sig.blockedNames(), opts.Blocked))
}

// validEncrypted reports a structurally valid encrypted entity that may be
// passed through uninspected: PGP/MIME (RFC 3156: protocol
// application/pgp-encrypted, a "Version: 1" control part and an armored
// application/octet-stream whose packets really are an encrypted message)
// or an S/MIME blob whose CMS ContentInfo is enveloped-data or
// authEnveloped-data. Anything else labelled encrypted is processed as
// ordinary parts.
func validEncrypted(p *Part) bool {
	mt, params := p.mediaType()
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
		if dmt, _ := data.mediaType(); dmt != "application/octet-stream" {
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
		for _, n := range p.Filenames() {
			if !strings.HasSuffix(strings.ToLower(n), ".p7m") {
				return false
			}
		}
		return IsSMIMEEnveloped(p.DecodeBody())
	}
	return false
}

// walk processes a multipart node and returns true if anything was removed
// in its subtree.
func walk(p *Part, opts Options, res *Result) bool {
	framed := defangFrames(p, opts, res)
	changed := walkFrom(p, opts, res)
	return changed || framed
}

// defangFrames treats the preamble and epilogue of multipart p (relayed
// as they are) like the text of a kept text/plain body (see defangText):
// every line Thunderbird would open a uuencode, yEnc or BinHex
// attachment at gets DefangPrefix in front of it and a decoded copy of
// each block is quarantined; when the text as defanged would still have
// such a line, or it looks like a part (frameHasPart), it is quarantined whole (as "preamble.txt" /
// "epilogue.txt") and removed. It reports whether it changed p.
func defangFrames(p *Part, opts Options, res *Result) bool {
	changed := false
	for _, fr := range []struct {
		b    *[]byte
		name string
	}{{&p.Preamble, "preamble.txt"}, {&p.Epilogue, "epilogue.txt"}} {
		b := *fr.b
		part := frameHasPart(b)
		if !part && !HasEncodedLine(b) {
			continue
		}
		changed = true
		quarantineEncoded(b, opts, res, nil, false)
		out, n := DefangEncodedLines(b, DefangPrefix)
		if part || HasEncodedLine(out) {
			names := []string{fr.name}
			raw, parts, _ := nameReadings(b, p.limits())
			for _, r := range append(raw, parts...) {
				if r := cleanFilename(r); r != "" {
					names = append(names, r)
				}
			}
			res.add(&Extracted{Filename: fr.name, Names: names, ContentType: "text/plain", Data: append([]byte(nil), b...)})
			*fr.b = nil
			continue
		}
		*fr.b = out
		res.Defanged += n
	}
	return changed
}

// walkFrom is walk after the preamble and epilogue.
func walkFrom(p *Part, opts Options, res *Result) bool {
	mt, params := p.mediaType()

	if mt == "multipart/signed" {
		if validSigned(p, opts) {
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
		res.add(extractRaw(content))
		content = nil
		sub = true
	case content.IsMultipart():
		cmt, _ := content.mediaType()
		if !(isEncrypted(cmt, nil) && validEncrypted(content) && !anyBlockedOrConflicting(content, opts) && !hasEncodedText(content)) {
			sub = walk(content, opts, res)
		}
		// Content that cannot be written as it was signed (its boundary is
		// regenerated, see prepareBoundaries) counts as changed.
		sub = sub || content.hasStrayDelimiter()
	case isAttachment(content, opts):
		res.add(extractLeaves(content, opts.encoded)...)
		content = nil
		sub = true
	default:
		switch defangText(content, opts, res) {
		case textDefanged:
			sub = true
		case textQuarantine:
			res.add(extractRaw(content))
			content = nil
			sub = true
		}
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
		if opts.ended() {
			return true
		}
		if conflictingContentHeaders(c) {
			// Ambiguous part: quarantine it whole, headers included.
			res.add(extractRaw(c))
			changed = true
			continue
		}
		if c.IsMultipart() {
			cmt, _ := c.mediaType()
			if isEncrypted(cmt, nil) && validEncrypted(c) && !anyBlockedOrConflicting(c, opts) && !hasEncodedText(c) {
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
			res.add(extractLeaves(c, opts.encoded)...)
			changed = true
			continue
		}
		switch defangText(c, opts, res) {
		case textDefanged:
			changed = true
		case textQuarantine:
			res.add(extractRaw(c))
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
	return &Extracted{Filename: "ambiguous-part.eml", Names: p.blockedNames(), ContentType: "message/rfc822", Data: b}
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
	if dst.Header.Len() == 0 && src.defaultType == "" {
		// Never a part without a header (see headerlessReading).
		dst.Header.Set("Content-Type", "text/plain; charset=us-ascii")
	}
	dst.Body = src.Body
	dst.Children = src.Children
	dst.Preamble = src.Preamble
	dst.Epilogue = src.Epilogue
	// src's body as parsed goes with it: unmodified, it is written as it was.
	dst.Raw, dst.Boundary, dst.closeTail, dst.nl, dst.orig = src.Raw, src.Boundary, src.closeTail, src.nl, src.orig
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
	mt, _ := p.mediaType()
	names := p.Filenames()

	switch {
	case p.isAttachmentDisposition(), p.hidesParts(), strings.HasPrefix(mt, "multipart/"): // (of a headerlessReading)
		return true
	case strings.HasPrefix(mt, "message/") && !reportMessageType[mt]:
		// Forwarded mails carry their own attachments; message/partial and
		// message/external-body reassemble or fetch content in the client.
		return true
	}
	if r, ok := p.headerlessReading(); !ok || r != nil && (conflictingContentHeaders(r) || isAttachment(r, opts)) {
		return true
	}
	if opts.KeepInlineImages && keepInlineImage(p, mt, names, opts) {
		return false
	}
	// Any name, in either header, makes the part an attachment: a client
	// may show it under the Content-Type name even when the disposition is
	// inline with an empty filename.
	if len(names) > 0 || p.mayHaveName() {
		return true
	}
	// A uuencode transfer encoding is a file whatever the type says, even
	// without a name on its begin line.
	if (strings.HasPrefix(mt, "text/") || reportMessageType[mt]) && !isUUTransferEncoding(p) {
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
// bytes match the declared type and whose structure is that of a complete
// image of that type, of at most maxInlinePixels (a GIF header in front of
// a script is not a picture). The picture is never decoded (see
// validImage), and at most maxInlineBytes are validated per message (budget;
// nil: no message context, one allowance for this part); anything else is
// extracted like any attachment.
func keepInlineImage(p *Part, mt string, names []string, opts Options) bool {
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
	for _, name := range names {
		if !rasterExt[strings.ToLower(path.Ext(name))] || opts.Blocked != nil && opts.Blocked(name) {
			return false
		}
	}
	// A section of a cut name says nothing by itself, unless it reads as the
	// name of a program (filename*0="evil.exe"; filename*1=".png").
	parts, ok := p.nameParts()
	if !ok || slices.ContainsFunc(parts, func(n string) bool {
		return programExt[strings.ToLower(path.Ext(n))] || opts.Blocked != nil && opts.Blocked(n)
	}) {
		return false
	}
	// A uuencode transfer encoding decodes to the first file of the body
	// only; any other file in it would pass unvalidated.
	if files, more := UUTransferExtraFiles(p); len(files) > 0 || more >= 0 {
		return false
	}
	b := p.DecodeBody()
	budget := opts.inline
	if budget == nil {
		budget = &inlineBudget{left: maxInlineBytes}
	}
	if int64(len(b)) > budget.left {
		return false
	}
	budget.left -= int64(len(b))
	for _, m := range magic {
		if bytes.HasPrefix(b, m) {
			return validImage(b, rasterFormat[mt])
		}
	}
	return false
}

// programExt lists the extensions no section of an inline image's name may
// end in, whatever the configured list of blocked ones.
var programExt = map[string]bool{".exe": true, ".scr": true, ".com": true, ".pif": true, ".bat": true, ".cmd": true, ".ps1": true,
	".js": true, ".jse": true, ".vbs": true, ".vbe": true, ".wsf": true, ".wsh": true, ".hta": true, ".msi": true, ".lnk": true,
	".cpl": true, ".jar": true}

const (
	// maxInlinePixels bounds the pictures keepInlineImage keeps; larger
	// ones are extracted like any attachment.
	maxInlinePixels = 16 << 20
	// maxInlineBytes bounds the bytes keepInlineImage validates per
	// message; pictures past it are extracted.
	maxInlineBytes = 32 << 20
)

// inlineBudget is what is left of maxInlineBytes for one message.
type inlineBudget struct{ left int64 }

// validImage reports whether b is a complete image of the given format
// within maxInlinePixels. The dimensions come from the header
// (image.DecodeConfig); the rest of the file is checked by walking its
// structure (chunks, markers, blocks) without decoding a pixel, so a small
// file declaring a huge or deep picture costs no more than its own size.
func validImage(b []byte, format string) bool {
	cfg, f, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil || f != format || cfg.Width <= 0 || cfg.Height <= 0 ||
		int64(cfg.Width)*int64(cfg.Height) > maxInlinePixels {
		return false
	}
	switch format {
	case "png":
		return validPNG(b)
	case "jpeg":
		return validJPEG(b)
	case "gif":
		return validGIF(b)
	case "webp":
		return validWebP(b)
	case "bmp":
		return validBMP(b, cfg.Width, cfg.Height)
	}
	return false
}

// validPNG walks the chunks from IHDR to IEND, checking every CRC; nothing
// may follow IEND.
func validPNG(b []byte) bool {
	p := b[8:]
	first, idat := true, false
	for len(p) >= 12 {
		n := binary.BigEndian.Uint32(p)
		if n > 0x7fffffff || uint64(n)+12 > uint64(len(p)) {
			return false
		}
		typ := p[4:8]
		for _, c := range typ {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
				return false
			}
		}
		if crc32.ChecksumIEEE(p[4:8+n]) != binary.BigEndian.Uint32(p[8+n:]) {
			return false
		}
		if first != (string(typ) == "IHDR") {
			return false
		}
		first = false
		switch string(typ) {
		case "IDAT":
			idat = true
		case "IEND":
			return idat && n == 0 && len(p) == 12
		}
		p = p[12+n:]
	}
	return false
}

// validJPEG walks the markers from SOI to EOI (through the entropy-coded
// data of every scan, so progressive files with many scans are fine). Data
// after EOI is allowed: cameras and editors append trailers there.
func validJPEG(b []byte) bool {
	if len(b) < 4 || b[0] != 0xFF || b[1] != 0xD8 {
		return false
	}
	sof, sos := false, false
	for i := 2; i < len(b); {
		if b[i] != 0xFF {
			return false
		}
		for i < len(b) && b[i] == 0xFF { // fill bytes
			i++
		}
		if i >= len(b) {
			return false
		}
		m := b[i]
		i++
		switch {
		case m == 0xD9:
			return sof && sos
		case m >= 0xD0 && m <= 0xD7, m == 0x01:
			continue // no length
		case m == 0x00 || m == 0xD8:
			return false
		}
		if i+2 > len(b) {
			return false
		}
		l := int(binary.BigEndian.Uint16(b[i:]))
		if l < 2 || i+l > len(b) {
			return false
		}
		if m >= 0xC0 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC {
			sof = true
		}
		i += l
		if m != 0xDA {
			continue
		}
		if !sof {
			return false
		}
		sos = true
		// Entropy-coded data runs to the next marker other than a
		// stuffed 0xFF00 or a restart marker.
		for {
			j := bytes.IndexByte(b[i:], 0xFF)
			if j < 0 || i+j+1 >= len(b) {
				return false
			}
			i += j
			if nx := b[i+1]; nx == 0x00 || (nx >= 0xD0 && nx <= 0xD7) {
				i += 2
				continue
			}
			break
		}
	}
	return false
}

// validGIF walks the blocks (extensions and images with their colour
// tables and data sub-blocks) up to the trailer; at least one image, and
// nothing but NUL padding after the trailer.
func validGIF(b []byte) bool {
	if len(b) < 14 {
		return false
	}
	i := 13
	if f := b[10]; f&0x80 != 0 {
		i += 3 << (f&7 + 1)
	}
	subBlocks := func() bool {
		for {
			if i >= len(b) {
				return false
			}
			n := int(b[i])
			i++
			if n == 0 {
				return true
			}
			if i += n; i > len(b) {
				return false
			}
		}
	}
	frames := 0
	for i < len(b) {
		switch b[i] {
		case 0x21: // extension: introducer, label, sub-blocks
			if i += 2; i > len(b) || !subBlocks() {
				return false
			}
		case 0x2C: // image descriptor, local colour table, LZW code size, data
			if i+10 > len(b) {
				return false
			}
			f := b[i+9]
			i += 10
			if f&0x80 != 0 {
				i += 3 << (f&7 + 1)
			}
			if i++; i > len(b) || !subBlocks() {
				return false
			}
			frames++
		case 0x3B:
			return frames > 0 && len(bytes.Trim(b[i+1:], "\x00")) == 0
		default:
			return false
		}
	}
	return false
}

// validWebP walks the RIFF chunks: the RIFF size must cover the file
// exactly and the first chunk must be an image (VP8, VP8L) or the extended
// header (VP8X).
func validWebP(b []byte) bool {
	if len(b) < 20 || string(b[:4]) != "RIFF" || string(b[8:12]) != "WEBP" {
		return false
	}
	if uint64(binary.LittleEndian.Uint32(b[4:]))+8 != uint64(len(b)) {
		return false
	}
	p := b[12:]
	first := true
	for len(p) > 0 {
		if len(p) < 8 {
			return false
		}
		id := string(p[:4])
		n := uint64(binary.LittleEndian.Uint32(p[4:]))
		if first && id != "VP8 " && id != "VP8L" && id != "VP8X" {
			return false
		}
		first = false
		padded := n + n&1
		switch {
		case 8+padded <= uint64(len(p)):
			p = p[8+padded:]
		case 8+n == uint64(len(p)): // unpadded last chunk
			p = nil
		default:
			return false
		}
	}
	return !first
}

// validBMP checks the headers and that the declared file size and the
// pixel array fit the file.
func validBMP(b []byte, w, h int) bool {
	if len(b) < 26 {
		return false
	}
	size := uint64(binary.LittleEndian.Uint32(b[2:]))
	off := uint64(binary.LittleEndian.Uint32(b[10:]))
	dib := uint64(binary.LittleEndian.Uint32(b[14:]))
	switch dib {
	case 12, 40, 52, 56, 64, 108, 124:
	default:
		return false
	}
	if size != 0 && size != uint64(len(b)) || off < 14+dib || off > uint64(len(b)) {
		return false
	}
	if dib >= 40 && len(b) >= 34 {
		bpp := uint64(binary.LittleEndian.Uint16(b[28:]))
		if comp := binary.LittleEndian.Uint32(b[30:]); comp == 0 || comp == 3 {
			stride := (uint64(w)*bpp + 31) / 32 * 4
			if off+stride*uint64(h) > uint64(len(b)) {
				return false
			}
		}
	}
	return true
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

// extractLeaves quarantines an attachment leaf (extractLeaf) and, for a
// uuencode transfer encoding, a decoded copy of every other non-empty
// file in its body (see UUTransferExtraFiles) within what is left of the
// message's MaxEncodedFiles (budget; nil: no message context, one
// allowance for this part); the text from the first block beyond it is
// appended undecoded to the message's OverflowEncodedName blob. The leaf
// itself (the file DecodeBody returns) is always extracted and does not
// count against the budget.
func extractLeaves(p *Part, budget *encodedBudget) []*Extracted {
	out := []*Extracted{extractLeaf(p)}
	if !isUUTransferEncoding(p) {
		return out
	}
	all, allMore := UUTransferExtraFiles(p)
	if len(all) == 0 && allMore < 0 {
		return out
	}
	local := budget == nil
	if local {
		budget = &encodedBudget{left: MaxEncodedFiles}
	}
	// The file DecodeBody returns (firstUU: the first non-empty uuencode
	// block among the first MaxEncodedFiles non-empty ones) is the leaf.
	seen, primary := 0, false
	keep := func(f *EncodedFile) bool {
		seen++
		if !primary && f.Kind == EncodedUU && seen <= MaxEncodedFiles {
			primary = true
			return false
		}
		return true
	}
	files, more := encodedBlocksKeep(p.Body, budget.left, keep)
	taken := 0
	for _, f := range files {
		if len(f.Data) == 0 {
			continue
		}
		budget.left--
		taken++
		out = append(out, encodedCopy(f))
	}
	// more may point at a begin line although every extra file was
	// copied (an empty block, or the leaf's own one): only text that
	// still holds one goes to the overflow blob.
	if more >= 0 && (taken < len(all) || allMore >= 0) {
		budget.addOverflow(p.Body[more:])
	}
	if local && budget.overflow != nil {
		out = append(out, budget.overflow)
	}
	return out
}

func extractLeaf(p *Part) *Extracted {
	mt, _ := p.mediaType()
	name, names := p.Filename(), p.Filenames()
	if name == "" && len(names) > 0 {
		name = names[0]
		if i := slices.IndexFunc(names, func(n string) bool { return path.Ext(n) != "" }); i >= 0 {
			name = names[i]
		}
	}
	if name == "" {
		switch {
		case strings.HasPrefix(mt, "message/") && !isUUTransferEncoding(p):
			name = "forwarded-message.eml"
		case isUUTransferEncoding(p):
			name = "attachment.bin" // the declared type says nothing of the file
		default:
			name = "attachment"
			if exts, _ := mime.ExtensionsByType(mt); len(exts) > 0 {
				name += exts[0]
			} else {
				name += ".bin"
			}
		}
	}
	return &Extracted{Filename: name, Names: p.blockedNames(), ContentType: mt, Data: p.DecodeBody()}
}

// ---- banner ----

// Banner is inserted into the text/plain and text/html bodies.
type Banner struct {
	Text string
	HTML string
}

// InsertBanner appends the banner to the text/plain and text/html bodies a
// client displays (see findBody). A body it cannot be appended to
// without changing its text (see bannerText), or that is signed content,
// while the other one takes it is wrapped in place (wrapWithBanner, see
// bannerWrapTarget), so every view shows the banner; so is the
// alternative a view displays that has no body of its type (an HTML client
// shows alternative[text/plain, multipart/mixed[text/calendar,
// text/html]]'s mixed), unless the other view's banner is inside it. If no
// displayed body is found, or none can be modified, a new banner part is
// added: a text part no view displays (an inline text/plain beside the
// body, say) never gets the banner, which would show it a second time.
func InsertBanner(root *Part, b Banner) {
	plain, plainBody := findBody(root, nil, "text/plain")
	html, htmlBody := findBody(root, nil, "text/html")

	okPlain := plainBody && signedAncestor(root, plain) == nil && appendToText(nodeAt(root, plain), b.Text, false)
	okHTML := htmlBody && signedAncestor(root, html) == nil && appendToText(nodeAt(root, html), b.HTML, true)
	if !okPlain && !okHTML {
		addBannerPart(root, b)
		return
	}
	// At most one of the two is refused (or has no body) here, and its
	// wrap target holds no other body, so the paths stay valid. An
	// alternative without a body of the view's type that holds the other
	// view's (bannered) body already shows the banner.
	if plain != nil && !okPlain && (plainBody || !hasPathPrefix(html, plain)) {
		wrapWithBanner(nodeAt(root, bannerWrapTarget(root, plain)), bannerLeaf(b, false))
	}
	if html != nil && !okHTML && (htmlBody || !hasPathPrefix(plain, html)) {
		wrapWithBanner(nodeAt(root, bannerWrapTarget(root, html)), bannerLeaf(b, true))
	}
}

// hasPathPrefix reports whether path is prefix itself or a path inside it.
func hasPathPrefix(path, prefix []int) bool {
	if path == nil || len(path) < len(prefix) {
		return false
	}
	for i, v := range prefix {
		if path[i] != v {
			return false
		}
	}
	return true
}

func nodeAt(root *Part, path []int) *Part {
	n := root
	for _, i := range path {
		n = n.Children[i]
	}
	return n
}

// relatedRootIndex is the index of the root of multipart/related p (RFC
// 2387): the child whose Content-ID the start parameter names, else the
// first one.
func relatedRootIndex(p *Part) int {
	_, params := p.mediaType()
	if start := trimContentID(params["start"]); start != "" {
		for i, c := range p.Children {
			if trimContentID(c.Header.Get("Content-ID")) == start {
				return i
			}
		}
	}
	return 0
}

func trimContentID(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	return strings.TrimSpace(s)
}

// displayedNode lifts the path of a body through every multipart/related
// it is the root of: that related is what its parent displays.
func displayedNode(root *Part, path []int) []int {
	for len(path) > 0 {
		parent := nodeAt(root, path[:len(path)-1])
		if mt, _ := parent.mediaType(); mt != "multipart/related" || relatedRootIndex(parent) != path[len(path)-1] {
			break
		}
		path = path[:len(path)-1]
	}
	return path
}

// signedAncestor is the path of the outermost multipart/signed the node at
// path is inside, or nil.
func signedAncestor(root *Part, path []int) []int {
	n := root
	for k, i := range path {
		if mt, _ := n.mediaType(); mt == "multipart/signed" {
			return path[:k:k]
		}
		n = n.Children[i]
	}
	return nil
}

// bannerWrapTarget is the node to wrap with a banner of its own for the
// refused displayed body at path body (see findBody): the body, or the
// outermost multipart/signed it is the content of (which stays intact),
// lifted through the multipart/related it is the root of (so the related
// keeps its root, start and type). The parent displays that node, so it
// displays the banner beside it.
func bannerWrapTarget(root *Part, body []int) []int {
	t := body
	if s := signedAncestor(root, body); s != nil {
		t = s
	}
	return displayedNode(root, t)
}

// bannerLeaf is a banner body of its own: text/plain or text/html, UTF-8.
func bannerLeaf(b Banner, isHTML bool) *Part {
	if isHTML {
		htm := &Part{Body: encodeQP([]byte("<html><body>" + b.HTML + "</body></html>\r\n"))}
		htm.Header.Set("Content-Type", "text/html; charset=utf-8")
		htm.Header.Set("Content-Transfer-Encoding", "quoted-printable")
		return htm
	}
	txt := &Part{Body: encodeQP([]byte(b.Text + "\r\n"))}
	txt.Header.Set("Content-Type", "text/plain; charset=utf-8")
	txt.Header.Set("Content-Transfer-Encoding", "quoted-printable")
	return txt
}

// wrapWithBanner turns p (a leaf, or a multipart/related whose root is the
// body), in place, into a multipart/mixed of the original entity (its
// content headers, body or children byte-identical) and banner; p keeps
// its non-content headers (p may be the message root).
func wrapWithBanner(p *Part, banner *Part) {
	inner := &Part{Body: p.Body, Children: p.Children, Preamble: p.Preamble, Epilogue: p.Epilogue, Raw: p.Raw, Boundary: p.Boundary,
		closeTail: p.closeTail, nl: p.nl, orig: p.orig, defaultType: p.defaultType}
	fields := p.Header.Fields()
	for fields.Next() {
		if isContentHeader(fields.Key()) {
			inner.Header.Add(fields.Key(), fields.Value())
		}
	}
	clearContentHeaders(p)
	p.Header.Set("Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": NewBoundary()}))
	p.Body, p.Preamble, p.Epilogue, p.Raw, p.Boundary, p.closeTail, p.nl, p.orig = nil, nil, nil, nil, "", nil, "", nil
	p.Children = []*Part{inner, banner}
}

// findBody returns the path of the leaf of type want (text/plain or
// text/html) a client preferring that type displays and that is not an
// attachment, with isBody true. A leaf is displayed when every step from
// the root to it is one a client shows: the first child of a
// multipart/mixed (or of any other multipart, multipart/signed included),
// the root of a multipart/related (relatedRootIndex) or the alternative of
// a multipart/alternative the client picks: an HTML-preferring client
// displays the last displayable alternative (see displayableAlternative),
// a plain-preferring one the last that has a text/plain body (see
// hasTextBody). When the alternative picked has no displayed leaf of the
// type, its path is returned with isBody false: the view shows that
// alternative, so a banner goes beside it. Encrypted content is not looked
// into.
func findBody(p *Part, path []int, want string) (found []int, isBody bool) {
	if p.IsMultipart() {
		mt, params := p.mediaType()
		if isEncrypted(mt, params) || len(p.Children) == 0 {
			return nil, false
		}
		next := func(i int) ([]int, bool) {
			return findBody(p.Children[i], append(path[:len(path):len(path)], i), want)
		}
		switch mt {
		case "multipart/alternative":
			for i := len(p.Children) - 1; i >= 0; i-- {
				c := p.Children[i]
				if want == "text/html" && !displayableAlternative(c) || want != "text/html" && !hasTextBody(c, want) {
					continue
				}
				if got, ok := next(i); got != nil {
					return got, ok
				}
				return append(path[:len(path):len(path)], i), false
			}
			return nil, false
		case "multipart/related":
			return next(relatedRootIndex(p))
		default:
			return next(0)
		}
	}
	if p.isAttachmentDisposition() {
		return nil, false
	}
	if mt, _ := p.mediaType(); mt == want {
		return append([]int{}, path...), true
	}
	return nil, false
}

// displayableAlternative reports an alternative an HTML-preferring client
// can display: a text/plain or text/html leaf that is not an attachment,
// or any multipart that is not encrypted (text/calendar, say, is shown as
// an invitation beside the body, not instead of it).
func displayableAlternative(p *Part) bool {
	mt, params := p.mediaType()
	if strings.HasPrefix(mt, "multipart/") {
		return !isEncrypted(mt, params) && len(p.Children) > 0
	}
	return (mt == "text/plain" || mt == "text/html") && !p.isAttachmentDisposition()
}

// hasTextBody reports a leaf of type want that is not an attachment anywhere
// in p (encrypted content not looked into).
func hasTextBody(p *Part, want string) bool {
	mt, params := p.mediaType()
	if strings.HasPrefix(mt, "multipart/") {
		if isEncrypted(mt, params) {
			return false
		}
		for _, c := range p.Children {
			if hasTextBody(c, want) {
				return true
			}
		}
		return false
	}
	return mt == want && !p.isAttachmentDisposition()
}

func appendToText(p *Part, banner string, isHTML bool) bool {
	mt, params := p.MediaType()
	text, ok := bannerText(params["charset"], p.DecodeBody(), isHTML)
	if !ok {
		return false // left byte-identical; the banner goes in its own part
	}
	if isHTML {
		// The text is UTF-8 now: a <meta> naming its old charset would
		// make a client read it in that one.
		text = metaCharsetUTF8(text)
		text = insertBeforeBodyEnd(text, []byte(banner))
	} else {
		// The text as rewritten (in UTF-8) must not open an attachment
		// either; defangText has quarantined copies of what it reads
		// (the same conversion), so this only ever moves lines.
		text, _ = DefangEncodedLines(text, DefangPrefix)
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

// bannerText is a text body as UTF-8 for rewriting with a banner, when it
// can be read without changing what it says: in its declared charset
// with no decoding errors (an unknown charset, a WHATWG "replacement"
// label, invalid bytes or a charset that does not fit are refused); with
// no charset, a body that is valid UTF-8 (ASCII included) as it is, and
// HTML in the charset of a <meta> in its first 1024 bytes. Anything else
// is refused: the part is kept as it is.
func bannerText(charset string, b []byte, isHTML bool) ([]byte, bool) {
	if strings.TrimSpace(strings.Trim(strings.TrimSpace(charset), `"`)) == "" {
		if utf8.Valid(b) {
			return b, true
		}
		if !isHTML {
			return nil, false
		}
		if charset = metaCharset(b[:min(len(b), 1024)]); charset == "" {
			return nil, false
		}
	}
	out, err := ToUTF8(charset, b)
	if err != nil || !utf8.Valid(out) ||
		bytes.Count(out, []byte("\uFFFD")) > bytes.Count(b, []byte("\uFFFD")) {
		return nil, false
	}
	return out, true
}

var metaCharsetRE = regexp.MustCompile(`(?i)<meta\b[^>]*?\bcharset\s*=\s*["']?\s*([a-z0-9_.:\-]+)`)

// metaCharset is the charset an HTML <meta charset> or <meta
// http-equiv="Content-Type" content="...; charset=..."> in head names, or "".
func metaCharset(head []byte) string {
	if m := metaCharsetRE.FindSubmatch(head); m != nil {
		return string(m[1])
	}
	return ""
}

// metaCharsetUTF8 is html with every <meta> charset declaration (see
// metaCharset) starting in its first 1024 bytes naming utf-8.
func metaCharsetUTF8(html []byte) []byte {
	// A little past 1024 bytes, so a label across the limit is replaced
	// whole.
	ms := metaCharsetRE.FindAllSubmatchIndex(html[:min(len(html), 1024+256)], -1)
	if len(ms) == 0 {
		return html
	}
	out := make([]byte, 0, len(html)+8)
	last := 0
	for _, m := range ms {
		if m[0] >= 1024 {
			break
		}
		if strings.EqualFold(string(html[m[2]:m[3]]), "utf-8") {
			continue
		}
		out = append(out, html[last:m[2]]...)
		out = append(out, "utf-8"...)
		last = m[3]
	}
	return append(out, html[last:]...)
}

func insertBeforeBodyEnd(html, banner []byte) []byte {
	// ASCII case only: ToLower changes the length of some letters.
	const tag = "</body>"
	i := len(html) - len(tag)
	for i >= 0 && !(html[i] == '<' && strings.EqualFold(string(html[i:i+len(tag)]), tag)) {
		i = bytes.LastIndexByte(html[:i], '<')
	}
	if i >= 0 {
		out := make([]byte, 0, len(html)+len(banner))
		out = append(out, html[:i]...)
		out = append(out, banner...)
		return append(out, html[i:]...)
	}
	return append(html, banner...)
}

// encodeQP is quoted-printable in CRLF lines of at most 76 characters
// (CR, LF and CRLF in b are line breaks). A line of the encoding that
// would start with '-' (a boundary delimiter of an enclosing multipart,
// "--M", may be what the text has there after a charset conversion) or
// that Thunderbird would open an attachment at (a soft line break in
// front of "begin") gets its first character encoded instead: the text is
// the same, the encoding has no such line.
func encodeQP(b []byte) []byte {
	const max = 75 // characters before a soft break's '='
	out := make([]byte, 0, len(b)+len(b)/8+16)
	forEachLine(b, func(line []byte, start int) bool {
		esc := func(i int) bool {
			c := line[i]
			if c == ' ' || c == '\t' {
				return i == len(line)-1 // trailing white space
			}
			return c == '=' || c < ' ' || c > '~'
		}
		width := func(i int) int {
			if esc(i) {
				return 3
			}
			return 1
		}
		emit := func(from, to int, escFirst bool) {
			for i := from; i < to; i++ {
				if c := line[i]; esc(i) || (i == from && escFirst) {
					out = append(out, '=', upperhex[c>>4], upperhex[c&15])
				} else {
					out = append(out, c)
				}
			}
		}
		for i := 0; i < len(line); {
			j, w := i, 0
			for j < len(line) && w+width(j) <= max {
				w += width(j)
				j++
			}
			at := len(out)
			emit(i, j, false)
			if !esc(i) && (line[i] == '-' || func() bool { k, _ := encodedBegin(out[at:]); return k != 0 }()) {
				out = out[:at]
				for w += 2; w > max; j-- {
					w -= width(j - 1)
				}
				emit(i, j, true)
			}
			if j < len(line) {
				out = append(out, '=', '\r', '\n')
			}
			i = j
		}
		if start+len(line) < len(b) {
			out = append(out, '\r', '\n')
		}
		return true
	})
	return out
}

const upperhex = "0123456789ABCDEF"

func addBannerPart(root *Part, b Banner) {
	alt := &Part{}
	alt.Header.Set("Content-Type", mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": NewBoundary()}))
	alt.Children = []*Part{bannerLeaf(b, false), bannerLeaf(b, true)}

	mt, _ := root.mediaType()
	if mt == "multipart/mixed" {
		root.Children = append([]*Part{alt}, root.Children...)
		return
	}
	// Wrap the existing content into a new multipart/mixed root.
	inner := &Part{Body: root.Body, Children: root.Children, Preamble: root.Preamble, Epilogue: root.Epilogue,
		Raw: root.Raw, Boundary: root.Boundary, closeTail: root.closeTail, nl: root.nl, orig: root.orig, defaultType: root.defaultType}
	fields := root.Header.Fields()
	for fields.Next() {
		if isContentHeader(fields.Key()) {
			inner.Header.Add(fields.Key(), fields.Value())
		}
	}
	clearContentHeaders(root)
	root.Header.Set("Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": NewBoundary()}))
	root.Body, root.Preamble, root.Epilogue, root.Raw, root.Boundary, root.closeTail, root.nl, root.orig = nil, nil, nil, nil, "", nil, "", nil
	root.Children = []*Part{alt, inner}
}
