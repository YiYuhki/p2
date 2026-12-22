package dlp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"mime"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/emersion/go-message/textproto"

	"github.com/yiyuhki/p2/internal/mimeproc"
)

// Rule is a user-defined detector from the configuration.
type Rule struct {
	ID       string   `yaml:"id"`
	Name     string   `yaml:"name"`
	Pattern  string   `yaml:"pattern"`
	Severity string   `yaml:"severity"`
	Category string   `yaml:"category"`
	MinCount int      `yaml:"min_count"`
	Context  []string `yaml:"context"`
}

type Options struct {
	// Disabled lists built-in detector IDs to turn off.
	Disabled []string
	// MinCounts overrides a detector's bulk threshold.
	MinCounts map[string]int
	Rules     []Rule
	// ScanAttachments enables attachment text extraction.
	ScanAttachments bool
	Limits          Limits
	// CombinePII escalates identity-revealing datasets (see escalate).
	CombinePII    bool
	CombineMinPII int // distinct PII types in one location (default 2)
	CombineBulk   int // count of one PII type that alone counts as bulk (default 20)
	// OCR, when OCR.Engine is set, reads text in images (image
	// attachments, inline images, pictures in documents, scanned PDFs).
	OCR OCROptions
	// Converter handles HEIC/AVIF and PDFs the built-in decoders cannot
	// read (JBIG2/JPEG2000 images, password-restricted files). Optional.
	Converter *Converter
}

type Scanner struct {
	detectors []*Detector
	opts      Options
	// overlap is the overlap between chunks of long extracted texts (see
	// chunkOverlapFor).
	overlap int
}

func NewScanner(opts Options) (*Scanner, error) {
	off := map[string]bool{}
	for _, id := range opts.Disabled {
		off[id] = true
	}
	var ds []*Detector
	for _, d := range Builtin() {
		if off[d.ID] {
			continue
		}
		if n, ok := opts.MinCounts[d.ID]; ok {
			d.MinCount = n
		}
		ds = append(ds, d)
	}
	for _, r := range opts.Rules {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("dlp rule %q: %w", r.ID, err)
		}
		if re.NumSubexp() > 1 {
			return nil, fmt.Errorf("dlp rule %q: at most one capture group allowed", r.ID)
		}
		sev, ok := ParseSeverity(r.Severity)
		if !ok {
			return nil, fmt.Errorf("dlp rule %q: severity must be low, medium or high", r.ID)
		}
		cat := r.Category
		if cat == "" {
			cat = CategoryPII
		}
		name := r.Name
		if name == "" {
			name = r.ID
		}
		var ctx []string
		for _, c := range r.Context {
			ctx = append(ctx, strings.ToLower(c))
		}
		ds = append(ds, &Detector{ID: r.ID, Name: name, Category: cat, Severity: sev, Re: re,
			MinCount: r.MinCount, Context: ctx, Mask: maskMiddle(2, 2)})
	}
	if opts.Limits.MaxDepth == 0 {
		opts.Limits = DefaultLimits()
	}
	if opts.Limits.MaxMessageInflate <= 0 {
		opts.Limits.MaxMessageInflate = DefaultMaxMessageInflate
	}
	if opts.Limits.MaxImageInflate <= 0 {
		opts.Limits.MaxImageInflate = DefaultMaxImageInflate
	}
	opts.OCR.defaults()
	return &Scanner{detectors: ds, opts: opts, overlap: chunkOverlapFor(ds)}, nil
}

// detectorWindow is the window ScanText searches around a hint of d.
func detectorWindow(d *Detector) (back, ahead int) {
	back, ahead = d.Back, d.Ahead
	if ahead == 0 {
		ahead = 512
		if back == 0 {
			back = 32
		}
	}
	return back, ahead
}

// maxNumberSpan bounds a value found in a number token (19 digits with
// separators, plus the guard bytes).
const maxNumberSpan = 64

// chunkOverlapFor is the overlap between chunks of a long text: twice the
// longest span a detector looks at (hint window plus keyword context on
// both sides), and at least minChunkOverlap. A chunk owns the matches that
// start before the middle of its trailing overlap, so each match is seen
// with half the overlap of context on either side. (Custom rules without
// hints match over the whole chunk; their values are assumed shorter.)
func chunkOverlapFor(ds []*Detector) int {
	span := maxNumberSpan
	for _, d := range ds {
		if len(d.Hints) > 0 || len(d.HintsFold) > 0 {
			back, ahead := detectorWindow(d)
			span = max(span, back+ahead)
		}
	}
	return max(minChunkOverlap, 2*(span+2*contextWindow))
}

// builtinOverlap is chunkOverlapFor(Builtin()), used by Extract. (Not worked
// out at startup: parser children do without the detectors.)
var builtinOverlap = sync.OnceValue(func() int { return chunkOverlapFor(Builtin()) })

// Finding aggregates matches of one detector in one location.
type Finding struct {
	Detector string   `json:"detector"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Severity string   `json:"severity"`
	Location string   `json:"location"`
	Count    int      `json:"count"`   // distinct values
	Samples  []string `json:"samples"` // masked, at most 3
	sev      Severity
	// spans identifies the distinct values found by an identity detector
	// (see spanKey; at most maxSpanKeys), so pii_combination counts a
	// value several detectors match once.
	spans []uint64
}

func (f Finding) Sev() Severity {
	if f.sev != SeverityNone {
		return f.sev
	}
	s, _ := ParseSeverity(f.Severity)
	return s
}

type Report struct {
	Findings []Finding `json:"findings"`
	// Uninspectable lists parts that could not be scanned (unsupported
	// formats, parse failures).
	Uninspectable []string `json:"uninspectable,omitempty"`
	// Encrypted lists parts that need a password to open. They are separated
	// so the policy can apply a distinct action (dlp.actions.encrypted).
	Encrypted []string `json:"encrypted,omitempty"`
	// Escalated is set when the scan could not cover the whole message
	// (the ambiguous-header budget ran out, an attachment limit left content
	// unread, the MIME structure could not be parsed, or the scan was
	// cancelled). The policy then applies the stricter of dlp.actions.high
	// and dlp.actions.uninspectable: an attacker who exhausts the budget
	// with decoys must not get a milder outcome than a detected leak.
	// Uninspectable always holds an entry saying why.
	Escalated bool `json:"escalated,omitempty"`
}

// HasEncrypted reports whether any part needed a password.
func (r *Report) HasEncrypted() bool { return len(r.Encrypted) > 0 }

// noteUnreadable records loc as encrypted when the reason mentions a
// password (암호), otherwise as uninspectable.
func noteUnreadable(rep *Report, loc, reason string) {
	if strings.Contains(reason, "암호") {
		rep.Encrypted = append(rep.Encrypted, loc+": "+reason)
	} else {
		rep.Uninspectable = append(rep.Uninspectable, loc+": "+reason)
	}
}

func (r *Report) MaxSeverity() Severity {
	m := SeverityNone
	for _, f := range r.Findings {
		if s := f.Sev(); s > m {
			m = s
		}
	}
	return m
}

// Summary is a short one-line description, e.g. "주민등록번호 3건, AWS Access Key 1건".
func (r *Report) Summary() string {
	tot := map[string]int{}
	var names []string
	for _, f := range r.Findings {
		if _, ok := tot[f.Name]; !ok {
			names = append(names, f.Name)
		}
		tot[f.Name] += f.Count
	}
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, fmt.Sprintf("%s %d건", n, tot[n]))
	}
	return strings.Join(parts, ", ")
}

// ScanText runs every detector over one piece of text.
func (s *Scanner) ScanText(loc, text string) []Finding {
	return s.scanText(loc, text, func() bool { return false })
}

// scanText is ScanText until stop. Long text is scanned in overlapping
// chunks, as textWriter makes them.
func (s *Scanner) scanText(loc, text string, stop func() bool) []Finding {
	ts := s.newTextScan(loc)
	size := max(s.opts.Limits.MaxTextPerFile, 2*s.overlap)
	from, lo := 0, 0 // the chunk, and the first byte it owns
	for len(text)-from > size && !stop() {
		hi := from + size - s.overlap/2
		ts.feed(text[from:from+size], lo-from, hi-from)
		from += size - s.overlap
		for from > 0 && !utf8.RuneStart(text[from]) {
			from--
		}
		lo = hi
	}
	if !stop() {
		ts.feed(text[from:], lo-from, len(text)-from)
	}
	return ts.findings()
}

// maxTrackedValues bounds the distinct values remembered per detector and
// location; past it further values are counted without deduplication.
const maxTrackedValues = 1 << 16

// textScan accumulates the findings of one location whose text arrives in
// overlapping chunks: distinct values are counted across chunks (bulk
// thresholds apply to the whole text), and a match is only counted by the
// chunk that owns its start offset, so the overlap does not count twice.
type textScan struct {
	s    *Scanner
	loc  string
	seed maphash.Seed
	dets []detectorScan // parallel to s.detectors
	cols *columnScan    // the same text read as tables
}

type detectorScan struct {
	seen    map[uint64]struct{}
	extra   int
	samples []sample
	spans   []uint64 // identity detectors: spanKey of each distinct value
	// Detectors with a Check: how many confirmed values have a shape, and the
	// values nothing around them confirmed (see ctxPending).
	shapes      map[string]int
	pending     []string
	pendingSeen map[uint64]struct{}
	// headed are the values that need their column's header (ctxHeaded).
	headed map[string]struct{}
}

type sample struct {
	key    uint64
	masked string
}

// maxSpanKeys bounds the values remembered per identity detector and
// location for pii_combination; a detector with more values counts as a
// kind of its own.
const maxSpanKeys = 1024

// spanSeed is shared by every scan, so span keys compare across locations
// scanned separately.
var spanSeed = maphash.MakeSeed()

// spanKey identifies a matched value across detectors: the digits of a
// number written with separators (so "214-86-18758" matched as a business
// registration number and as an account number is one value), else the
// value itself.
func spanKey(v string) uint64 {
	numeric := true
	for i := 0; i < len(v) && numeric; i++ {
		c := v[i]
		numeric = c >= '0' && c <= '9' || c == '-' || c == ' ' || c == '.'
	}
	if numeric {
		return maphash.String(spanSeed, "#"+digits(v))
	}
	return maphash.String(spanSeed, v)
}

func (s *Scanner) newTextScan(loc string) *textScan {
	ts := &textScan{s: s, loc: loc, seed: maphash.MakeSeed(), dets: make([]detectorScan, len(s.detectors))}
	mobile, account := -1, -1
	for i, d := range s.detectors {
		switch {
		case d.ID == "kr_mobile" && d.Find != nil:
			mobile = i
		case d.ID == "bank_account" && d.Check != nil:
			account = i
		}
	}
	ts.cols = newColumnScan(func(v string) {
		if mobile >= 0 {
			ts.count(mobile, mobileKey(v))
		}
	}, func(v string) {
		if account >= 0 {
			ts.count(account, v)
		}
	})
	return ts
}

// count adds one value (its key) to the findings of detector di.
func (ts *textScan) count(di int, key string) {
	d, ds := ts.s.detectors[di], &ts.dets[di]
	h := maphash.String(ts.seed, key)
	if _, dup := ds.seen[h]; dup {
		return
	}
	if ds.seen == nil {
		ds.seen = map[uint64]struct{}{}
	}
	if len(ds.seen) < maxTrackedValues {
		ds.seen[h] = struct{}{}
	} else {
		ds.extra++
	}
	if len(ds.samples) < 3 {
		ds.samples = append(ds.samples, sample{h, d.Mask(key)})
	}
	if identityDetectors[d.ID] && len(ds.spans) < maxSpanKeys {
		ds.spans = append(ds.spans, spanKey(key))
	}
	if d.Check != nil {
		if ds.shapes == nil {
			ds.shapes = map[string]int{}
		}
		ds.shapes[numberShape(key)]++
	}
}

// hold keeps a value (and its hash) for settle.
func (ds *detectorScan) hold(h uint64, key string) {
	if _, dup := ds.pendingSeen[h]; dup || len(ds.pending) >= maxTrackedValues {
		return
	}
	if ds.pendingSeen == nil {
		ds.pendingSeen = map[uint64]struct{}{}
	}
	ds.pendingSeen[h] = struct{}{}
	// (Not a part of the chunk, which it would keep in memory.)
	ds.pending = append(ds.pending, strings.Clone(key))
}

// forget takes back a counted value.
func (ds *detectorScan) forget(h uint64, v string) bool {
	if _, ok := ds.seen[h]; !ok {
		return false
	}
	delete(ds.seen, h)
	ds.samples = slices.DeleteFunc(ds.samples, func(s sample) bool { return s.key == h })
	k := spanKey(v)
	ds.spans = slices.DeleteFunc(ds.spans, func(s uint64) bool { return s == k })
	return true
}

// settle applies what the table columns and the rest of the location say
// about the values of detector di: a value from a reference column does not
// count (a resident number only without a hyphen), and a pending one does when its column is an account or licence
// column, or its shape is that of a confirmed value. A card number without
// separators does not count in a column of ids.
func (ts *textScan) settle(di int) {
	ds := &ts.dets[di]
	if ts.s.detectors[di].CheckPlain != nil {
		for _, v := range ds.pending {
			if _, id := ts.cols.ids[v]; !id {
				ts.count(di, v)
			}
		}
		ds.pending = nil
		return
	}
	if ts.s.detectors[di].ID == "kr_rrn" {
		for _, v := range ds.pending {
			_, ref := ts.cols.refResidents[v]
			if _, ok := ts.cols.residents[v]; ok || !ref {
				ts.count(di, v)
			}
		}
		for v := range ds.headed {
			if _, ok := ts.cols.residents[v]; ok {
				ts.count(di, v)
			}
		}
		ds.pending, ds.headed = nil, nil
		return
	}
	for v := range ts.cols.refs {
		if ds.forget(maphash.String(ts.seed, v), v) {
			ds.shapes[numberShape(v)]--
		}
	}
	for _, headed := range []bool{true, false} {
		for _, v := range ds.pending {
			if _, ref := ts.cols.refs[v]; ref {
				continue
			}
			_, ok := ts.cols.headed[v]
			if !headed {
				ok = ds.shapes[numberShape(v)] > 0
			}
			if ok {
				ts.count(di, v)
			}
		}
	}
	ds.pending = nil
}

// feed scans one chunk; only matches whose value starts in text[lo:hi]
// are counted.
func (ts *textScan) feed(text string, lo, hi int) {
	ts.cols.feed(text[lo:hi])
	lower := asciiLower(text) // same byte offsets as text
	var numTokens [][2]int
	numDone := false
	for di, d := range ts.s.detectors {
		var windows [][2]int
		switch {
		case d.Digits:
			if !numDone {
				numTokens, numDone = numberTokens(text), true
			}
			windows = numTokens
		case len(d.Hints) > 0 || len(d.HintsFold) > 0:
			back, ahead := detectorWindow(d)
			windows = hintWindows(text, lower, d.Hints, d.HintsFold, back, ahead)
		default:
			windows = [][2]int{{0, len(text)}}
		}
		ds := &ts.dets[di]
		consider := func(start, end int, needCtx bool) {
			if start < lo || start >= hi {
				return // owned by the neighbouring chunk
			}
			v := text[start:end]
			key := v
			if d.Key != nil {
				key = d.Key(v)
			}
			h := maphash.String(ts.seed, key)
			if _, dup := ds.seen[h]; dup || (d.Validate != nil && !d.Validate(v)) {
				return
			}
			if d.Check != nil {
				switch d.Check(d, text, lower, start, end) {
				case ctxReject:
					return
				case ctxHeaded:
					if ds.headed == nil {
						ds.headed = map[string]struct{}{}
					}
					addTracked(ds.headed, strings.Clone(key))
					return
				case ctxPending:
					ds.hold(h, key)
					return
				}
			} else if needCtx && len(d.Context) > 0 && !hasContext(text, lower, start, end, d.Context) {
				return
			}
			if d.CheckPlain != nil && digitCount([]byte(v)) == len(v) {
				switch d.CheckPlain(text, lower, start, end) {
				case ctxConfirmed:
				case ctxPending:
					ds.hold(h, key)
					return
				default:
					return
				}
			}
			ts.count(di, key)
		}
		if d.Find != nil {
			d.Find(text, consider)
			continue
		}
		if d.ID == "bank_account" && d.Check != nil {
			// Without hyphens only a label right before it counts.
			for _, w := range windows {
				start := w[0]
				for !isDigitByte(text[start]) {
					start++
				}
				if start < lo || start >= hi {
					continue
				}
				if end := directAccount(text, lower, start); end > 0 {
					ts.count(di, text[start:end])
				}
			}
		}
		for _, w := range windows {
			// A cell boundary is a hard boundary: patterns are matched
			// within the text between two of them only.
			for w0 := w[0]; w0 < w[1]; {
				w1 := w[1]
				if i := strings.IndexByte(text[w0:w1], cellSep[0]); i >= 0 {
					w1 = w0 + i
				}
				seg := text[w0:w1]
				for _, m := range findAll(d, seg) {
					start, end := m[0], m[1]
					if len(m) >= 4 && m[2] >= 0 {
						start, end = m[2], m[3]
					}
					v := seg[start:end]
					consider(start+w0, end+w0, d.NeedsContext == nil || d.NeedsContext(v))
				}
				w0 = w1 + 1
			}
		}
	}
}

// findAll returns the matches of d in seg. The space after a number is also
// the one before the next ("1801013456784 900101-1234567"), which
// FindAllStringSubmatchIndex skips.
func findAll(d *Detector, seg string) [][]int {
	ms := d.Re.FindAllStringSubmatchIndex(seg, -1)
	if !d.Digits || len(ms) == 0 {
		return ms
	}
	var out [][]int
	for from := 0; ; {
		m := d.Re.FindStringSubmatchIndex(seg[from:])
		if m == nil {
			return out
		}
		for i := range m {
			m[i] += from
		}
		out = append(out, m)
		if from = m[1]; m[3] < len(seg) && seg[m[3]] == ' ' {
			from = m[3]
		}
	}
}

// findings reports the detectors whose distinct values reached their
// threshold over everything fed.
func (ts *textScan) findings() []Finding {
	var out []Finding
	ts.cols.finish()
	for di, d := range ts.s.detectors {
		ds := &ts.dets[di]
		if d.Check != nil || d.CheckPlain != nil {
			ts.settle(di)
		}
		if d.ID == "kr_mobile" && d.Find != nil {
			for v := range ts.cols.refMobiles {
				if _, phone := ts.cols.colMobiles[v]; !phone {
					ds.forget(maphash.String(ts.seed, v), v)
				}
			}
		}
		n := len(ds.seen) + ds.extra
		if n > 0 && n >= max(d.MinCount, 1) {
			samples := make([]string, 0, len(ds.samples))
			for _, s := range ds.samples {
				samples = append(samples, s.masked)
			}
			out = append(out, Finding{Detector: d.ID, Name: d.Name, Category: d.Category,
				Severity: d.Severity.String(), sev: d.Severity, Location: ts.loc, Count: n, Samples: samples, spans: ds.spans})
		}
	}
	return out
}

// asciiLower lower-cases ASCII letters only, preserving byte offsets.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// hintWindows returns merged [start,end) byte ranges around every hint
// occurrence. Window edges are moved to UTF-8 boundaries.
func hintWindows(text, lower string, hints, fold []string, back, ahead int) [][2]int {
	var pos []int
	find := func(hay, needle string) {
		for i := 0; ; {
			j := strings.Index(hay[i:], needle)
			if j < 0 {
				return
			}
			pos = append(pos, i+j)
			i += j + len(needle)
		}
	}
	for _, h := range hints {
		find(text, h)
	}
	for _, h := range fold {
		find(lower, h)
	}
	if len(pos) == 0 {
		return nil
	}
	sort.Ints(pos)
	var out [][2]int
	for _, p := range pos {
		lo, hi := max(0, p-back), min(len(text), p+ahead)
		for lo > 0 && !utf8.RuneStart(text[lo]) {
			lo--
		}
		for hi < len(text) && !utf8.RuneStart(text[hi]) {
			hi++
		}
		if n := len(out); n > 0 && lo <= out[n-1][1] {
			out[n-1][1] = max(out[n-1][1], hi)
			continue
		}
		out = append(out, [2]int{lo, hi})
	}
	return out
}

// numberTokens finds runs of digits joined by single '-', ' ' or '.'
// separators (a '-' or cellJoin with up to two spaces on either side, too) that contain at least 10 digits, padded by one byte on each
// side so the detectors' non-digit guards still see the neighbours.
func numberTokens(text string) [][2]int {
	var out [][2]int
	n := len(text)
	for i := 0; i < n; {
		if text[i] < '0' || text[i] > '9' {
			i++
			continue
		}
		start, digitsN, j := i, 0, i
		for j < n {
			c := text[j]
			if c >= '0' && c <= '9' {
				digitsN++
				j++
				continue
			}
			if (c == '-' || c == ' ' || c == '.') && j+1 < n && text[j+1] >= '0' && text[j+1] <= '9' {
				j++
				continue
			}
			k := j
			for k < n && k-j < 2 && text[k] == ' ' {
				k++
			}
			if k < n && (text[k] == '-' || text[k] == cellJoin[0]) {
				k++
				for m := k; k < n && k-m < 2 && text[k] == ' '; {
					k++
				}
				if k < n && isDigitByte(text[k]) {
					j = k
					continue
				}
			}
			break
		}
		if digitsN >= 10 {
			lo, hi := max(0, start-1), min(n, j+1)
			for hi < n && !utf8.RuneStart(text[hi]) {
				hi++
			}
			out = append(out, [2]int{lo, hi})
		}
		i = j
	}
	return out
}

// hasContext reports whether a keyword occurs near lower[start:end] (text is
// the original, same byte offsets). Every ASCII keyword must start at a word
// boundary in the raw text: no ASCII letter right before it, or a
// lowercase→Uppercase (camelCase) transition at its first letter
// ("debitCard", "DebitCard", "giftCardNo", "Mastercard" match; "discard",
// "postmaster", "accredited", "envisaged" do not). A short ASCII keyword
// (≤ 3 bytes: pan, exp, cvv, cvc, jcb) must also end at a boundary: no ASCII
// letter right after it, or an Uppercase letter after a lowercase end
// ("panNo", "cardPan" match; "company", "japan", "panel" do not). Longer
// keywords may run on ("cards", "expiry", "creditCard"). Boundaries are
// checked against the whole text, not the window, so a window edge never
// fakes one. Non-ASCII keywords (Hangul) match anywhere, as Korean attaches
// particles to words.
func hasContext(text, lower string, start, end int, kws []string) bool {
	lo, hi := max(0, start-contextWindow), min(len(lower), end+contextWindow)
	for lo > 0 && !utf8.RuneStart(lower[lo]) {
		lo--
	}
	for hi < len(lower) && !utf8.RuneStart(lower[hi]) {
		hi++
	}
	for _, k := range kws {
		if containsKeyword(text, lower, lo, hi, k) {
			return true
		}
	}
	return false
}

// shortKeyword is the length up to which an ASCII keyword must also end on a
// word boundary.
const shortKeyword = 3

// containsKeyword reports whether k occurs within lower[lo:hi] under the
// boundary rules of hasContext; raw is the original text, same offsets.
func containsKeyword(raw, lower string, lo, hi int, k string) bool {
	win := lower[lo:hi]
	if k == "" || !isASCII(k) {
		return strings.Contains(win, k)
	}
	isLower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	isUpper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	for i := 0; ; {
		j := strings.Index(win[i:], k)
		if j < 0 {
			return false
		}
		a := lo + i + j // global offsets
		b := a + len(k)
		startOK := a == 0 || !isASCIILetter(raw[a-1]) || (isLower(raw[a-1]) && isUpper(raw[a]))
		endOK := len(k) > shortKeyword || b == len(raw) || !isASCIILetter(raw[b]) ||
			(isLower(raw[b-1]) && isUpper(raw[b]))
		if startOK && endOK {
			return true
		}
		i += j + 1
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func isASCIILetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// ScanMessage scans subject, bodies and (optionally) attachments and images.
func (s *Scanner) ScanMessage(ctx context.Context, raw []byte) *Report {
	rep := &Report{}
	mem := scanMemory.lease()
	defer mem.close()
	ctx = withLease(ctx, mem)
	if !mem.acquire(ctx, messageCopies*int64(len(raw))) {
		rep.Uninspectable = append(rep.Uninspectable, "검사 메모리 대기 시간 초과: 미검사 (엄격한 조치 적용)")
		rep.Escalated = true
		return rep
	}
	root, err := mimeproc.Parse(raw)
	if err != nil {
		// Encoded parts (base64, quoted-printable) are not decoded by a raw
		// text scan, so this is not a full inspection: escalate.
		rep.Uninspectable = append(rep.Uninspectable, "메일 구조 해석 실패: 원문 전체를 텍스트로 검사 (엄격한 조치 적용)")
		rep.Escalated = true
		rep.Findings = append(rep.Findings, s.scanText("메일 원문", decodeText(raw), func() bool { return ctx.Err() != nil })...)
		return rep
	}
	st := newScanState(ctx, len(raw))
	st.inflateLeft = s.opts.Limits.MaxMessageInflate
	s.scanEntity(rep, root, "", 0, st)
	if st.truncated {
		rep.Uninspectable = append(rep.Uninspectable, "모호한 MIME 헤더 해석 한도 초과: 일부 해석 미검사 (엄격한 조치 적용)")
		rep.Escalated = true
	}
	if st.malformed {
		rep.Uninspectable = append(rep.Uninspectable, "모호한 MIME 헤더의 다른 해석을 구조 해석할 수 없음: 원문 텍스트로만 검사 (엄격한 조치 적용)")
		rep.Escalated = true
	}
	if st.limited {
		rep.Uninspectable = append(rep.Uninspectable, "첨부 검사 한도(중첩·파일 수·압축 해제) 초과: 일부 내용 미검사 (엄격한 조치 적용)")
		rep.Escalated = true
	}
	if st.stopped {
		rep.Uninspectable = append(rep.Uninspectable, "검사 시간 초과 또는 취소: 일부 파트 미검사 (엄격한 조치 적용)")
		rep.Escalated = true
	}
	s.ocrImages(ctx, rep, st.images)
	s.escalate(rep)
	sort.SliceStable(rep.Findings, func(i, j int) bool { return rep.Findings[i].Sev() > rep.Findings[j].Sev() })
	return rep
}

// messageCopies are the copies of a message a scan makes at a time: decoded
// parts, and the readings of a body.
const messageCopies = 4

// TestRule compiles a candidate dlp.rules pattern and reports what it would
// match in sample text, masked, to help an operator tune a custom rule. It
// enforces the same one-capture-group limit as the rules engine and returns at
// most max (default 50) distinct masked matches.
func TestRule(pattern, text string, max int) ([]string, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	if re.NumSubexp() > 1 {
		return nil, fmt.Errorf("at most one capture group allowed")
	}
	if max <= 0 {
		max = 50
	}
	mask := maskMiddle(2, 2)
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		v := m[0]
		if len(m) > 1 && m[1] != "" {
			v = m[1]
		}
		mv := mask(v)
		if seen[mv] {
			continue
		}
		seen[mv] = true
		if out = append(out, mv); len(out) >= max {
			break
		}
	}
	return out, nil
}

// identityDetectors are PII types that identify a person or an
// organisation; a location combining several of these (or a bulk list of
// one) can be an identity-revealing dataset and is escalated to high
// severity (see escalate). identityStrength orders them: a value several
// of them match counts as the strongest.
var identityDetectors = map[string]bool{
	"kr_rrn": true, "kr_passport": true, "kr_driver_license": true, "credit_card": true,
	"kr_biz_reg": true, "kr_corp_reg": true, "bank_account": true, "iban": true,
	"kr_mobile": true, "email_address": true,
}

// identityStrength ranks identityDetectors (lower is stronger).
var identityStrength = map[string]int{
	"kr_rrn": 0, "kr_passport": 1, "kr_driver_license": 2, "credit_card": 3, "kr_corp_reg": 4,
	"kr_biz_reg": 5, "iban": 6, "kr_mobile": 7, "bank_account": 8, "email_address": 9,
}

// personalIdentifiers identify a natural person by themselves (a mobile
// number once it is a bulk finding, see its MinCount): a combination
// needs at least one of them; bank accounts, IBANs and email addresses
// only count beside one.
var personalIdentifiers = map[string]bool{
	"kr_rrn": true, "kr_passport": true, "kr_driver_license": true, "credit_card": true, "kr_mobile": true,
}

// businessIdentifiers identify a company (they are in every B2B
// signature, and lists of them are ordinary accounting mail): they count
// toward neither a combination nor bulk.
var businessIdentifiers = map[string]bool{"kr_biz_reg": true, "kr_corp_reg": true}

// emailBulk is the number of distinct addresses that counts as bulk (or
// CombineBulk, if that is higher): a quoted thread or a Cc list easily holds
// 20, a customer list hundreds.
const emailBulk = 200

// minCombineMobiles is the number of distinct mobile numbers from which
// they make a combination without another personal identifier: a few are
// the signatures of a quoted thread.
const minCombineMobiles = 10

// escalate adds a synthetic high-severity "pii_combination" finding for each
// location that holds several distinct personal-data types, at least one
// of them a personal identifier, or a bulk list of one. A spreadsheet of
// names+resident numbers+phones is far riskier than an isolated match, so
// it should trigger the high-severity action. Each distinct value counts
// once, as the strongest kind matching it (see spanKey); business
// registration numbers count toward neither a combination nor bulk, email
// addresses are bulk from emailBulk, and mobile numbers are the personal
// identifier of a combination from minCombineMobiles.
func (s *Scanner) escalate(rep *Report) {
	if !s.opts.CombinePII {
		return
	}
	minPII := s.opts.CombineMinPII
	if minPII <= 0 {
		minPII = 2
	}
	bulk := s.opts.CombineBulk
	if bulk <= 0 {
		bulk = 20
	}
	type agg struct {
		findings []*Finding
		max      int // the largest bulk list
	}
	byLoc := map[string]*agg{}
	var order []string
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if !identityDetectors[f.Detector] {
			continue
		}
		a := byLoc[f.Location]
		if a == nil {
			a = &agg{}
			byLoc[f.Location] = a
			order = append(order, f.Location)
		}
		a.findings = append(a.findings, f)
		from := bulk
		if f.Detector == "email_address" {
			from = max(bulk, emailBulk)
		}
		if !businessIdentifiers[f.Detector] && f.Count >= from {
			a.max = max(a.max, f.Count)
		}
	}
	var out []Finding
	for _, loc := range order {
		a := byLoc[loc]
		// The strongest kind of every value.
		best := map[uint64]string{}
		for _, f := range a.findings {
			for _, k := range f.spans {
				if b, ok := best[k]; !ok || identityStrength[f.Detector] < identityStrength[b] {
					best[k] = f.Detector
				}
			}
		}
		kinds := map[string]bool{}
		personal := false
		for _, f := range a.findings {
			if businessIdentifiers[f.Detector] {
				continue
			}
			own := f.Count > len(f.spans) // values beyond those remembered
			for _, k := range f.spans {
				own = own || best[k] == f.Detector
			}
			if own {
				kinds[f.Detector] = true
				personal = personal || personalIdentifiers[f.Detector] &&
					(f.Detector != "kr_mobile" || f.Count >= minCombineMobiles)
			}
		}
		var reason string
		switch {
		case len(kinds) >= minPII && personal:
			reason = fmt.Sprintf("서로 다른 개인정보 %d종이 함께 있음", len(kinds))
		case a.max > 0:
			reason = fmt.Sprintf("동일 개인정보 %d건 이상 대량", a.max)
		default:
			continue
		}
		out = append(out, Finding{
			Detector: "pii_combination", Name: "개인정보 결합·대량(신원 식별 가능)",
			Category: CategoryPII, Severity: SeverityHigh.String(), sev: SeverityHigh,
			Location: loc, Count: len(kinds), Samples: []string{reason},
		})
	}
	rep.Findings = append(rep.Findings, out...)
}

// scanState is shared by every entity of one ScanMessage call, nested
// attached messages included, so the work spent on ambiguous parts is
// bounded per message rather than per entity.
type scanState struct {
	ctx    context.Context
	images []Image
	// altLeft and altBytes bound the alternative interpretations of
	// ambiguous parts (count, and bytes re-scanned) across the message.
	altLeft  int
	altBytes int
	// Once that budget is spent, the last-value interpretation of each
	// further ambiguous part is still scanned from this smaller reserve.
	lastLeft  int
	lastBytes int
	// noted holds ambiguous parts already reported, so a part re-walked
	// under an enclosing part's alternative interpretation is reported
	// once.
	noted map[ambiguousKey]bool
	// interp caches contentInterpretations per part, for the same reason.
	interp map[ambiguousKey]interpretations
	// truncated is set when an interpretation was skipped for lack of
	// budget, stopped when ctx ended the scan early, limited when an
	// attachment was left partly unread by a limit (nesting, entries,
	// inflate allowance), malformed when an interpretation of an
	// ambiguous part could not be parsed.
	truncated, stopped, limited, malformed bool
	// inflateLeft is what remains of Limits.MaxMessageInflate; size is the
	// size of the message.
	inflateLeft int64
	size        int
}

type ambiguousKey struct {
	prefix string
	data   *byte
	n      int
}

const (
	// maxAmbiguousInterpretations bounds how many alternative header
	// interpretations of ambiguous parts are scanned per message.
	maxAmbiguousInterpretations = 32
	// ambiguousFloorBytes is the re-scan allowance on top of twice the
	// message size, so small messages are never truncated needlessly.
	ambiguousFloorBytes = 256 << 10
	// ambiguousWalkCost is charged per interpretation on top of its size,
	// so tiny parts cannot be re-scanned without limit.
	ambiguousWalkCost = 1 << 10
)

func newScanState(ctx context.Context, size int) *scanState {
	budget := 2*size + ambiguousFloorBytes
	return &scanState{ctx: ctx, size: size,
		altLeft: maxAmbiguousInterpretations, altBytes: budget,
		lastLeft: maxAmbiguousInterpretations, lastBytes: budget,
		noted: map[ambiguousKey]bool{}, interp: map[ambiguousKey]interpretations{}}
}

// done reports whether the scan must stop because ctx ended.
func (st *scanState) done() bool {
	if !st.stopped && st.ctx.Err() != nil {
		st.stopped = true
	}
	return st.stopped
}

// take charges one interpretation of a part of n bytes to the main budget
// or, for the last-value interpretation, to the reserve. It reports false
// (and marks the scan truncated) when neither can pay.
func (st *scanState) take(n int, last bool) bool {
	cost := n + ambiguousWalkCost
	if st.altLeft > 0 && st.altBytes >= cost {
		st.altLeft--
		st.altBytes -= cost
		return true
	}
	if last && st.lastLeft > 0 && st.lastBytes >= cost {
		st.lastLeft--
		st.lastBytes -= cost
		return true
	}
	st.truncated = true
	return false
}

func (s *Scanner) scanEntity(rep *Report, root *mimeproc.Part, prefix string, depth int, st *scanState) {
	if st.done() {
		return
	}
	if subj := root.Header.Get("Subject"); subj != "" {
		rep.Findings = append(rep.Findings, s.scanText(prefix+"제목", stripCellSep(mimeproc.DecodeHeaderAll(subj)), st.done)...)
	}
	bodyN := 0
	var walk func(p *mimeproc.Part)
	walk = func(p *mimeproc.Part) {
		if st.done() {
			return
		}
		if mimeproc.ConflictingContentHeaders(p) {
			// Duplicate Content-Type / -Transfer-Encoding / -Disposition
			// fields with different values: the recipient's client may pick
			// any of them. Scan every distinct interpretation (the first
			// values are the parse below), and report the part as ambiguous
			// so the uninspectable policy applies as well.
			k := ambiguousKey{prefix: prefix, n: len(p.Raw)}
			if len(p.Raw) > 0 {
				k.data = &p.Raw[0]
			}
			if !st.noted[k] {
				st.noted[k] = true
				rep.Uninspectable = append(rep.Uninspectable, prefix+"모호한 MIME 헤더 (Content-* 중복 값 불일치): 모든 해석으로 검사")
			}
			in, ok := st.interp[k]
			if !ok {
				in = contentInterpretations(p, st)
				st.interp[k] = in
			}
			if !in.complete {
				st.truncated = true
			}
			for i, h := range in.alts {
				if st.done() || !st.take(len(p.Raw), in.last && i == 0) {
					break // the others cost as much (take marked the scan truncated)
				}
				ap, err := p.Reparse(h)
				if err != nil {
					// Another client may read the part this way, but it
					// cannot be parsed here: what it would show (e.g.
					// encoded subparts) is not inspected.
					st.malformed = true
					rep.Findings = append(rep.Findings, s.scanText(prefix+"모호한 파트", decodeText(p.Raw), st.done)...)
					continue
				}
				walk(ap)
			}
		}
		if p.IsMultipart() {
			s.scanFrame(rep, st, prefix, p)
			mt, _ := p.MediaType()
			if mt == "multipart/signed" && len(p.Children) == 2 && mimeproc.IsDetachedSignature(p.Children[1]) {
				// A genuine detached signature is not reported as
				// uninspectable, but it still carries data the signer
				// chose (CMS certificates, CRLs and attributes, PGP
				// subpackets and armor headers): scan the strings inside
				// it and the part as transmitted.
				walk(p.Children[0])
				sig := p.Children[1]
				rep.Findings = append(rep.Findings, s.scanText(prefix+"서명", mimeproc.SignatureText(sig.DecodeBody()), st.done)...)
				rep.Findings = append(rep.Findings, s.scanText(prefix+"서명 (원문)", decodeText(sig.Body), st.done)...)
				return
			}
			for _, c := range p.Children {
				walk(c)
			}
			return
		}
		if mimeproc.IsPGPControlPart(p) {
			return // PGP/MIME "Version: 1" control part
		}
		mt, params := p.MediaType()
		name := p.Filename()
		isBody := name == "" && p.Disposition() != "attachment" && (mt == "text/plain" || mt == "text/html") &&
			!mimeproc.IsUUTransferEncoding(p) // a uuencoded body is a file
		switch {
		case isBody:
			body := p.DecodeBody()
			text := mimeproc.JoinReadings(textReadings(mt, params, body, mt == "text/html"))
			bodyN++
			rep.Findings = append(rep.Findings, s.scanText(prefix+"본문", text, st.done)...)
			notePGPBlocks(rep, prefix+"본문", []byte(text))
			// uuencoded / yEnc files in the text, decoded as leniently as
			// Thunderbird decodes them (clients show them as
			// attachments; also those in an untyped body as transmitted,
			// whose transfer encoding Thunderbird ignores): text (or a
			// few bytes) is scanned as text, anything else as a file.
			s.scanEncodedFiles(rep, st, prefix+"본문 내장 첨부 ", bodyEncodedFiles(p, body))
			if s.opts.ScanAttachments && (mimeproc.HasBinHex(body) || mimeproc.HasBinHex(p.Body)) {
				// Shown as an attachment by Thunderbird, not decoded here.
				rep.Uninspectable = append(rep.Uninspectable, prefix+"본문: BinHex로 인코딩된 파일이 포함되어 검사할 수 없음")
			}
		case strings.HasPrefix(mt, "message/") && isMessageData(p.DecodeBody()):
			if !s.opts.ScanAttachments {
				return
			}
			label := name
			if label == "" {
				label = "첨부된 메일"
			}
			if depth >= 3 {
				// Too deep to unpack: scan it as text rather than skip it,
				// and say it was not fully inspected.
				rep.Uninspectable = append(rep.Uninspectable, prefix+label+": 첨부 메일 중첩이 너무 깊음 (본문만 텍스트로 검사)")
				rep.Findings = append(rep.Findings, s.scanText(prefix+"첨부 "+label, decodeText(p.DecodeBody()), st.done)...)
				return
			}
			inner, err := mimeproc.Parse(p.DecodeBody())
			if err != nil {
				rep.Uninspectable = append(rep.Uninspectable, prefix+label+": 해석 실패")
				rep.Findings = append(rep.Findings, s.scanText(prefix+"첨부 "+label, decodeText(p.DecodeBody()), st.done)...)
				return
			}
			s.scanEntity(rep, inner, prefix+"첨부 "+label+" > ", depth+1, st)
		default:
			if !s.opts.ScanAttachments {
				return
			}
			// The declared type (video/*, audio/*, image/*) is chosen by the
			// sender and decides nothing: Extract classifies the part by its
			// magic bytes and filename, and anything it cannot read is
			// reported as uninspectable instead of being skipped silently.
			loc := prefix + "첨부 " + name
			switch {
			case name == "" && strings.HasPrefix(mt, "image/"):
				loc = prefix + "본문 삽입 이미지"
			case name == "":
				loc = prefix + "첨부 (이름 없음)"
			}
			s.scanFile(rep, st, loc, name, mt, params, p.DecodeBody())
			// A uuencode transfer encoding: the other files of the body
			// (the recipient's gateway quarantines them too).
			extra, _ := mimeproc.UUTransferExtraFiles(p)
			for _, f := range extra {
				if f.Kind == mimeproc.EncodedBinHex {
					continue
				}
				fname := mimeproc.SanitizeFilename(f.Name)
				s.scanFileAs(rep, st, loc+" 내장 첨부 "+fname, fname, "", nil, f.Data, f.WellFormed)
			}
		}
	}
	walk(root)
	// Bodies may appear twice (text + html alternative): merge duplicates.
	if bodyN > 1 {
		rep.Findings = mergeSameLocation(rep.Findings, prefix+"본문")
	}
}

// scanFile inspects the data of one attachment (or of a file embedded in a
// text body) at loc: encrypted content is reported, everything else is
// extracted and its text scanned within the message's limits. mt and
// params are the declared Content-Type ("" and nil for none).
func (s *Scanner) scanFile(rep *Report, st *scanState, loc, name, mt string, params map[string]string, data []byte) {
	s.scanFileAs(rep, st, loc, name, mt, params, data, true)
}

// scanFileAs is scanFile; reportUnknown false leaves data of no known
// format unreported (only problems found inside a known one are).
func (s *Scanner) scanFileAs(rep *Report, st *scanState, loc, name, mt string, params map[string]string, data []byte, reportUnknown bool) {
	// Encrypted content cannot be inspected: report it as encrypted
	// (dlp.actions.encrypted) rather than scanning ciphertext or
	// armor as if it were text.
	if mimeproc.IsSMIMEEnveloped(data) {
		rep.Encrypted = append(rep.Encrypted, loc+": S/MIME 암호화 메시지")
		return
	}
	switch mimeproc.ClassifyPGP(data) {
	case mimeproc.PGPEncrypted:
		rep.Encrypted = append(rep.Encrypted, loc+": PGP 암호화 메시지")
		return
	case mimeproc.PGPOther:
		rep.Uninspectable = append(rep.Uninspectable, loc+": 해석할 수 없는 PGP 메시지")
	}
	// Text is scanned chunk by chunk as it is extracted (only the
	// findings are kept), within the message's inflate allowance.
	sink := func(tloc string) func(string, int, int, bool) {
		ts := s.newTextScan(tloc)
		return func(text string, lo, hi int, last bool) {
			if !st.done() {
				ts.feed(text, lo, hi)
			}
			if last {
				rep.Findings = append(rep.Findings, ts.findings()...)
			}
		}
	}
	budget := attachmentBudget(s.opts.Limits, len(data), st.inflateLeft)
	img := pdfImageOpts{ocr: s.opts.OCR.Engine != nil, max: s.opts.OCR.MaxImages, minPixels: s.opts.OCR.MinPixels}
	ex := extractTyped(st.ctx, loc, name, mt, params, data, s.opts.Limits, budget, s.overlap, img, sink)
	st.inflateLeft -= ex.Inflated
	rep.Uninspectable = append(rep.Uninspectable, ex.Problems...)
	// A cancelled extraction is reported as stopped by done(). Every
	// other truncation (nesting or entry limits, the attachment's or
	// the message's inflate allowance running out with content
	// unread) escalates: the limits are far above ordinary mail, so
	// reaching one is a sign of evasion, and spending the message
	// allowance on padding must not hide a later attachment.
	st.limited = st.limited || ((ex.Truncated || ex.OverBudget) && !st.done())
	rep.Encrypted = append(rep.Encrypted, ex.Encrypted...)
	st.images = append(st.images, ex.Images...)
	if ex.Unknown && len(data) > 0 && reportUnknown {
		rep.Uninspectable = append(rep.Uninspectable, loc+": 검사할 수 없는 형식 ("+mt+")")
	}
}

// maxDistinctFieldValues bounds the distinct effective values kept per
// Content-* field of one ambiguous part: the first, the last and the
// earliest others. With three fields the combinations examined are at most
// maxDistinctFieldValues^3 = 64, each a few string comparisons.
const maxDistinctFieldValues = 4

// interpretations is the result of contentInterpretations for one part.
type interpretations struct {
	alts     []textproto.Header
	last     bool
	complete bool
}

// fieldValue is one distinct effective value of a Content-* field: the raw
// value to put in an alternative header, and what the scanner derives from
// it (compared by contentInterpretations).
type fieldValue struct {
	raw  string
	key  string // per-field effective key
	name string // Content-Type name / Content-Disposition filename parameter
}

// contentFieldKeys are the fields whose duplicates make a part ambiguous.
var contentFieldKeys = [3]string{"Content-Type", "Content-Transfer-Encoding", "Content-Disposition"}

// effectiveValue parses one value of field i once and returns what the
// scanner uses from it.
func effectiveValue(i int, v string) fieldValue {
	var h textproto.Header
	if v != "" {
		h.Set(contentFieldKeys[i], v)
	}
	p := &mimeproc.Part{Header: h}
	switch i {
	case 0:
		mt, params := p.MediaType()
		return fieldValue{raw: v, key: mt + "\x00" + params["boundary"] + "\x00" +
			strings.ToLower(strings.TrimSpace(params["charset"])), name: params["name"]}
	case 1:
		return fieldValue{raw: v, key: strings.ToLower(strings.TrimSpace(v))}
	default:
		_, params, err := mime.ParseMediaType(v)
		if err != nil {
			params = looseParamsFirst(v, false)
		}
		return fieldValue{raw: v, key: p.Disposition(), name: params["filename"]}
	}
}

// contentInterpretations returns one header per distinct interpretation of
// the Content-Type, Content-Transfer-Encoding and Content-Disposition values
// of p, except the one the parser already used (the first values).
// Interpretations are compared by what the scanner actually uses (media
// type, boundary, charset, transfer encoding, disposition type and
// filename), so variants that differ only in other parameters count once.
// A value with a repeated parameter (boundary="A"; boundary="Z") is read
// both ways: the parser keeps the last, other clients the first.
//
// Each field value is parsed once and deduplicated on its effective key;
// at most maxDistinctFieldValues are kept per field (the first, the last
// and the earliest others), and only those are combined. When the
// last-value interpretation (what many other clients use) differs from the
// first, it comes first and last is true. complete is false when values
// were dropped or more than maxAmbiguousInterpretations interpretations
// exist: the caller must treat the scan as truncated. The alternative
// headers hold only the three fields, which is all the scanner reads from
// a part's header.
func contentInterpretations(p *mimeproc.Part, st *scanState) interpretations {
	res := interpretations{complete: true}
	var vals [3][]fieldValue
	var lastIdx [3]int
	for i, k := range contentFieldKeys {
		pos := map[string]int{}
		add := func(fv fieldValue) int {
			if x, ok := pos[fv.key+"\x00"+fv.name]; ok {
				return x
			}
			if len(vals[i]) >= maxDistinctFieldValues-1 {
				res.complete = false // dropped (one slot stays free for the last value)
				return -1
			}
			pos[fv.key+"\x00"+fv.name] = len(vals[i])
			vals[i] = append(vals[i], fv)
			return len(vals[i]) - 1
		}
		var lastFV fieldValue
		for n, v := range p.Header.Values(k) {
			if n%256 == 255 && st.done() {
				res.complete = false
				return res
			}
			v = strings.TrimSpace(v)
			lastFV = effectiveValue(i, v)
			lastIdx[i] = add(lastFV)
			if alt, ok := firstParamValue(v); ok {
				add(effectiveValue(i, alt))
			}
		}
		if lastIdx[i] < 0 {
			// The last value was not kept: give it the reserved slot.
			vals[i] = append(vals[i], lastFV)
			lastIdx[i] = len(vals[i]) - 1
		}
		if len(vals[i]) == 0 {
			vals[i] = []fieldValue{effectiveValue(i, "")}
		}
	}
	keyOf := func(ct, cte, cd fieldValue) string {
		name := cd.name
		if name == "" {
			name = ct.name
		}
		return ct.key + "\x00" + cte.key + "\x00" + cd.key + "\x00" + name
	}
	comboKey := func(idx [3]int) string {
		return keyOf(vals[0][idx[0]], vals[1][idx[1]], vals[2][idx[2]])
	}
	build := func(idx [3]int) textproto.Header {
		var h textproto.Header
		for i, k := range contentFieldKeys {
			if v := vals[i][idx[i]].raw; v != "" {
				h.Set(k, v)
			}
		}
		return h
	}
	// The interpretation the parser used is the first value of each field
	// (index 0, before any repeated-parameter variant), except that it
	// reports the boundary it actually split the body on: with a repeated
	// boundary parameter it falls back to the first value when the last
	// one does not parse, and then the last-value reading is the one that
	// still has to be scanned (and reported if it cannot be parsed).
	ct := vals[0][0]
	if b := p.Boundary; b != "" {
		if k := strings.SplitN(ct.key, "\x00", 3); len(k) == 3 && k[1] != b {
			k[1] = b
			ct.key = strings.Join(k, "\x00")
		}
	}
	seen := map[string]bool{keyOf(ct, vals[1][0], vals[2][0]): true}
	add := func(idx [3]int) bool {
		k := comboKey(idx)
		if seen[k] {
			return true
		}
		if len(res.alts) >= maxAmbiguousInterpretations {
			return false
		}
		seen[k] = true
		res.alts = append(res.alts, build(idx))
		return true
	}
	add(lastIdx)
	res.last = len(res.alts) == 1
	for a := range vals[0] {
		for b := range vals[1] {
			for c := range vals[2] {
				if !add([3]int{a, b, c}) {
					res.complete = false
					return res
				}
			}
		}
	}
	return res
}

// firstParamValue returns v rewritten with the first value of every
// repeated parameter, when v repeats a parameter with different values (the
// parser keeps the last one; other clients the first).
func firstParamValue(v string) (string, bool) {
	if !strings.Contains(v, ";") {
		return "", false
	}
	if _, _, err := mime.ParseMediaType(v); err == nil {
		return "", false // no repeated parameter
	}
	first, last := looseParamsFirst(v, true), looseParamsFirst(v, false)
	differs := false
	for k, fv := range first {
		if last[k] != fv {
			differs = true
		}
	}
	if !differs {
		return "", false
	}
	mt := strings.TrimSpace(mimeproc.SplitParams(v)[0])
	out := mime.FormatMediaType(mt, first)
	if out == "" {
		// Not representable canonically: write it out loosely.
		var b strings.Builder
		b.WriteString(mt)
		keys := make([]string, 0, len(first))
		for k := range first {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString("; " + k + "=\"" + strings.ReplaceAll(first[k], "\"", "") + "\"")
		}
		out = b.String()
	}
	return out, true
}

// looseParamsFirst splits "type; k=v; k=v" like mimeproc's lenient parser
// (quote-aware), keeping the first (or the last) value of a repeated
// parameter.
func looseParamsFirst(v string, first bool) map[string]string {
	out := map[string]string{}
	for _, s := range mimeproc.SplitParams(v)[1:] {
		k, val, ok := mimeproc.ParamPair(s)
		if !ok {
			continue
		}
		if _, dup := out[k]; dup && first {
			continue
		}
		out[k] = val
	}
	return out
}

// notePGPBlocks records inline ASCII-armored PGP messages in a text body:
// encrypted ones as encrypted, unreadable ones as uninspectable.
func notePGPBlocks(rep *Report, loc string, body []byte) {
	begin, end := []byte("-----BEGIN PGP MESSAGE-----"), []byte("-----END PGP MESSAGE-----")
	for n := 0; n < 16; n++ {
		i := bytes.Index(body, begin)
		if i < 0 {
			return
		}
		body = body[i:]
		switch mimeproc.ClassifyPGP(body) {
		case mimeproc.PGPEncrypted:
			rep.Encrypted = append(rep.Encrypted, loc+": PGP 암호화 메시지 (본문 삽입)")
		default:
			rep.Uninspectable = append(rep.Uninspectable, loc+": 해석할 수 없는 PGP 메시지 (본문 삽입)")
		}
		j := bytes.Index(body, end)
		if j < 0 {
			return
		}
		body = body[j+len(end):]
	}
}

// bodyEncodedFiles is the embedded files of a body part: those of its
// decoded text, of that text read in its declared charset (see
// mimeproc.CharsetReading: begin lines a UTF-16 reading shows) and of its
// text as transmitted (see mimeproc.RawEncodedFiles) that are not the
// same file again.
func bodyEncodedFiles(p *mimeproc.Part, body []byte) []mimeproc.EncodedFile {
	fs := mimeproc.EncodedFiles(body)
	add := func(more []mimeproc.EncodedFile) {
		n := len(fs)
	next:
		for _, r := range more {
			for _, f := range fs[:n] {
				if f.Kind == r.Kind && f.Name == r.Name && bytes.Equal(f.Data, r.Data) {
					continue next
				}
			}
			fs = append(fs, r)
		}
	}
	_, params := p.MediaType()
	if cs := mimeproc.CharsetReading(params["charset"], body); cs != nil {
		add(mimeproc.EncodedFiles(cs))
	}
	add(mimeproc.RawEncodedFiles(p))
	return fs
}

// scanEncodedFiles scans the uuencoded / yEnc files found in a text
// (BinHex is not decoded): text (or a few bytes) as text, anything else
// as a file, at locPrefix + the file name.
func (s *Scanner) scanEncodedFiles(rep *Report, st *scanState, locPrefix string, files []mimeproc.EncodedFile) {
	for _, f := range files {
		if f.Kind == mimeproc.EncodedBinHex {
			continue
		}
		fname := mimeproc.SanitizeFilename(f.Name)
		loc := locPrefix + fname
		switch {
		case decodedIsText(f.Data):
			rep.Findings = append(rep.Findings, s.scanText(loc, decodeText(f.Data), st.done)...)
		case s.opts.ScanAttachments:
			// A block that is not encoder output (prose after a
			// line that looks like "begin") is inspected all the
			// same (Thunderbird decodes it), but data of no known
			// format in it is not reported as uninspectable.
			s.scanFileAs(rep, st, loc, fname, "", nil, f.Data, f.WellFormed)
		}
	}
}

// scanFrame scans the preamble and epilogue of multipart p, which are
// relayed as they are (and which some clients show), when they hold more
// than white space: as body text, with the files encoded in them.
func (s *Scanner) scanFrame(rep *Report, st *scanState, prefix string, p *mimeproc.Part) {
	for _, fr := range []struct {
		label string
		b     []byte
	}{{"프리앰블", p.Preamble}, {"에필로그", p.Epilogue}} {
		if len(bytes.TrimSpace(fr.b)) == 0 {
			continue
		}
		loc := prefix + "본문 (" + fr.label + ")"
		text := decodeText(fr.b)
		rep.Findings = append(rep.Findings, s.scanText(loc, text, st.done)...)
		notePGPBlocks(rep, loc, []byte(text))
		s.scanEncodedFiles(rep, st, loc+" 내장 첨부 ", mimeproc.EncodedFiles(fr.b))
		if s.opts.ScanAttachments && mimeproc.HasBinHex(fr.b) {
			rep.Uninspectable = append(rep.Uninspectable, loc+": BinHex로 인코딩된 파일이 포함되어 검사할 수 없음")
		}
	}
}

// isMessageData reports whether a message/* body actually looks like a
// message (header lines first). A part merely labelled message/* with other
// content is treated as a file and classified by its bytes.
func isMessageData(b []byte) bool {
	head := b[:min(len(b), 1024)]
	i := bytes.IndexByte(head, ':')
	if i <= 0 {
		return len(b) == 0
	}
	for _, c := range head[:i] {
		if c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

func mergeSameLocation(fs []Finding, loc string) []Finding {
	idx := map[string]int{}
	out := fs[:0]
	for _, f := range fs {
		if f.Location != loc {
			out = append(out, f)
			continue
		}
		if i, ok := idx[f.Detector]; ok {
			if f.Count > out[i].Count {
				out[i] = f
			}
			continue
		}
		idx[f.Detector] = len(out)
		out = append(out, f)
	}
	return out
}

// ocrImages OCRs distinct, reasonably sized images within the configured
// limits and scans the recognised text. Anything skipped because of limits
// or errors is reported as uninspectable.
func (s *Scanner) ocrImages(ctx context.Context, rep *Report, images []Image) {
	o := s.opts.OCR
	if len(images) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, o.TotalTimeout)
	defer cancel()
	images = s.convertImages(ctx, rep, images)
	if len(images) == 0 {
		return
	}
	if o.Engine == nil {
		// OCR is off: an image large enough to hold text is not inspected,
		// so say so (icons and spacers are skipped as they are with OCR on).
		for _, im := range images {
			w, h, err := imageSize(im.Data)
			if err == nil && (w*h < o.MinPixels || w < 40 || h < 16) {
				continue
			}
			rep.Uninspectable = append(rep.Uninspectable, im.Location+": 이미지 (OCR 비활성화로 검사 불가)")
		}
		return
	}
	seen := map[[32]byte]bool{}
	var todo []Image
	for _, im := range images {
		k := imageKey(im.Data)
		if seen[k] { // signature logos, repeated screenshots
			continue
		}
		seen[k] = true
		w, h, err := imageSize(im.Data)
		if err != nil {
			rep.Uninspectable = append(rep.Uninspectable, im.Location+": 이미지 해석 실패")
			continue
		}
		if w*h < o.MinPixels || w < 40 || h < 16 {
			continue // icons, bullets, spacer images
		}
		if tooManyPixels(w, h, o.MaxPixels) {
			rep.Uninspectable = append(rep.Uninspectable, im.Location+": 이미지가 너무 큼 (OCR 생략)")
			continue
		}
		todo = append(todo, im)
	}
	if len(todo) > o.MaxImages {
		rep.Uninspectable = append(rep.Uninspectable,
			fmt.Sprintf("이미지 %d개 중 %d개만 OCR 검사 (한도 초과)", len(todo), o.MaxImages))
		todo = todo[:o.MaxImages]
	}
	if len(todo) == 0 {
		return
	}

	type result struct {
		text string
		err  error
	}
	results := make([]result, len(todo))
	sem := make(chan struct{}, o.Concurrency)
	var wg sync.WaitGroup
	for i, im := range todo {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[i].err = ctx.Err()
				return
			}
			defer func() { <-sem }()
			ictx, icancel := context.WithTimeout(ctx, o.Timeout)
			defer icancel()
			results[i].text, results[i].err = o.Engine.Recognize(ictx, im.Data)
		}()
	}
	wg.Wait()

	for i, r := range results {
		loc := todo[i].Location + " (OCR)"
		if r.err != nil {
			why := "OCR 실패"
			if errors.Is(r.err, context.DeadlineExceeded) || errors.Is(r.err, context.Canceled) {
				why = "OCR 시간 한도 초과"
			}
			var dead errChild
			if errors.As(r.err, &dead) {
				// Not an image that cannot be read, but one that took too much.
				why += " (" + dead.why + ", 엄격한 조치 적용)"
				rep.Escalated = true
			}
			rep.Uninspectable = append(rep.Uninspectable, todo[i].Location+": "+why)
			continue
		}
		rep.Findings = append(rep.Findings, s.ScanText(loc, NormalizeOCR(r.text))...)
	}
}

// convertImages turns HEIC/AVIF files and PDFs that need poppler into raster
// page images (and scans recovered PDF text layers). Raster images pass
// through unchanged.
func (s *Scanner) convertImages(ctx context.Context, rep *Report, images []Image) []Image {
	o, conv := s.opts.OCR, s.opts.Converter
	// PDFs that will be rendered page by page make their individually
	// extracted images redundant (same pixels, duplicate findings).
	rendered := map[string]bool{}
	if o.Engine != nil && conv != nil && conv.PDFToPPMCmd != "" {
		for _, im := range images {
			if im.Kind == KindPDF {
				rendered[im.Location] = true
			}
		}
	}
	var out []Image
	for _, im := range images {
		if im.Kind == KindRaster {
			if i := strings.Index(im.Location, " > 이미지 "); i >= 0 && rendered[im.Location[:i]] {
				continue
			}
		}
		switch im.Kind {
		case KindRaster:
			out = append(out, im)

		case KindHEIF:
			if o.Engine == nil {
				continue // photos only matter for OCR
			}
			if conv == nil || conv.HEIFCmd == "" {
				rep.Uninspectable = append(rep.Uninspectable, im.Location+": "+im.Reason)
				continue
			}
			cctx, cancel := context.WithTimeout(ctx, o.Timeout)
			pngs, err := conv.HEIF(cctx, im.Data)
			cancel()
			if err != nil || !holdAll(ctx, pngs) {
				rep.Uninspectable = append(rep.Uninspectable, im.Location+": HEIC/AVIF 변환 실패")
				continue
			}
			for i, p := range pngs {
				loc := im.Location
				if len(pngs) > 1 {
					loc = fmt.Sprintf("%s #%d", im.Location, i+1)
				}
				out = append(out, Image{Location: loc, Data: p})
			}

		case KindPDF:
			if conv == nil || conv.PDFToPPMCmd == "" {
				noteUnreadable(rep, im.Location, im.Reason)
				continue
			}
			if o.Engine == nil && !im.NeedText {
				// Only images were unreadable and OCR is off: nothing to gain.
				noteUnreadable(rep, im.Location, im.Reason)
				continue
			}
			cctx, cancel := context.WithTimeout(ctx, 2*o.Timeout)
			pages, text, err := conv.PDF(cctx, im.Data, im.NeedText)
			cancel()
			if text != "" {
				rep.Findings = append(rep.Findings, s.scanText(im.Location, text, func() bool { return ctx.Err() != nil })...)
			}
			if errors.Is(err, errToolOutput) {
				rep.Uninspectable = append(rep.Uninspectable, im.Location+": PDF 텍스트 한도 초과 (일부 미검사)")
				rep.Escalated = true
				continue
			}
			if err == nil && !holdAll(ctx, pages) {
				err = ctx.Err()
			}
			if err != nil {
				if text == "" {
					reason := im.Reason
					if strings.Contains(strings.ToLower(err.Error()), "password") {
						reason = "암호가 설정된 PDF"
					}
					noteUnreadable(rep, im.Location, reason)
				}
				continue
			}
			if o.Engine == nil {
				continue
			}
			for i, p := range pages {
				out = append(out, Image{Location: fmt.Sprintf("%s > 페이지 %d", im.Location, i+1), Data: p})
			}
			if len(pages) >= conv.maxPages() {
				rep.Uninspectable = append(rep.Uninspectable,
					fmt.Sprintf("%s: 앞 %d페이지만 렌더링하여 검사", im.Location, conv.maxPages()))
			}
		}
	}
	return out
}

// holdAll takes memory for converted images until the end of the scan.
func holdAll(ctx context.Context, images [][]byte) bool {
	n := 0
	for _, b := range images {
		n += len(b)
	}
	return leaseFrom(ctx).acquire(ctx, int64(n))
}
